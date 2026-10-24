"""ShopEasy business logic. Every action writes to the database and reports what it did to Sentinel."""
from __future__ import annotations

import hashlib
import hmac
import logging
import random
import re
import secrets
import time

from . import telemetry as T
from .db import CITIES, DAY, SYNTH_NAMES, DB

log = logging.getLogger("shopeasy")

PARTNER_URL = "https://collect.unvetted-tracker.io/v2/events"   # simulated vendor: no request is ever made to it
# Which tables hold customer data, and what Sentinel should be told about their columns.
SCHEMA_META = {
    "customers": {"service": "customer-db", "encrypted": {"aadhaar_token": True}, "pii": {}},
    "orders": {"service": "customer-db", "encrypted": {}, "pii": {"ship_address": True}},
    "analytics_customers": {"service": "data-platform", "encrypted": {}, "pii": {}},
    "search_index": {"service": "data-platform", "encrypted": {}, "pii": {"text": True}},
}


class Conflict(Exception):
    pass


class NotFound(Exception):
    pass


class Invalid(Exception):
    pass


class Shop:
    def __init__(self, db: DB, tel: T.Telemetry, secret: str):
        self.db, self.t, self._secret = db, tel, secret.encode()

    # ------------------------------------------------------------------ plumbing
    def logline(self, service: str, level: str, message: str, sink: str = "log_store") -> None:
        """Write to the app's own log AND ship the identical line to Sentinel, like a log forwarder would."""
        log.log(getattr(logging, level, logging.INFO), "%s", f"[{service}] {message}")
        self.t.emit(T.ev_log(service, level, message, sink))

    def audit(self, actor: str | None, role: str | None, action: str, detail: str = "") -> None:
        self.db.run("INSERT INTO audit_log(at, actor, role, action, detail) VALUES(?,?,?,?,?)",
                    (int(time.time()), actor, role, action, detail))
        self.logline("staff-console", "INFO", f"audit actor={actor or '-'} role={role or '-'} action={action} {detail}".strip())

    def _token(self, value: str) -> str:
        return hmac.new(self._secret, value.encode(), hashlib.sha256).hexdigest()[:24]

    def _partner(self, service: str, categories: list[str]) -> None:
        if self.db.fault("share_with_analytics_partner"):
            self.t.emit(T.ev_transfer(service, PARTNER_URL, categories))

    # ------------------------------------------------------------------ customers
    def create_customer(self, name: str, email: str, phone: str, newsletter: bool,
                        dob: str | None = None, aadhaar: str | None = None) -> int:
        email = email.strip().lower()
        if self.db.one("SELECT 1 FROM customers WHERE email=?", (email,)):
            raise Conflict("an account with this email already exists")
        kyc = self.db.fault("collect_kyc_on_signup")
        dob, aadhaar = (dob or None, aadhaar or None) if kyc else (None, None)
        now = int(time.time())
        with self.db.tx():
            cid = self.db.run(
                "INSERT INTO customers(name, email, phone, dob, aadhaar_token, newsletter, created_at, retention_expiry) "
                "VALUES(?,?,?,?,?,?,?,?)",
                (name, email, phone, dob, self._token(aadhaar) if aadhaar else None, int(newsletter), now,
                 now + 1095 * DAY)).lastrowid
            self.db.run("INSERT INTO analytics_customers(customer_id, email, city, signup_at, newsletter) VALUES(?,?,?,?,?)",
                        (cid, email, None, now, int(newsletter)))
            self.db.run("INSERT INTO search_index(customer_id, text) VALUES(?,?)", (cid, f"{name} {email}"))
            if newsletter:
                self.db.run("INSERT INTO consents(customer_id, purpose, state, updated_at) VALUES(?,?,?,?)",
                            (cid, "newsletter", "granted", now))
        principal = f"cust_{cid}"
        collected = ["name", "email", "phone"] + (["dob"] if dob else []) + (["aadhaar"] if aadhaar else [])
        self.t.emit(T.ev_api("signup-service", "/api/signup", "account_creation", collected, principal))
        self.t.emit(T.ev_db_write("signup-service", "customers", "account_creation", collected, principal))  # what the INSERT wrote
        if newsletter:
            self.t.emit(T.ev_consent("signup-service", principal, "newsletter", "granted"))
            self.t.emit(T.ev_api("signup-service", "/api/signup", "newsletter", ["name", "email"], principal))
        self.logline("signup-service", "INFO", f"signup completed customer_id={principal} newsletter={int(newsletter)}")
        if self.db.fault("debug_logging"):  # the mistake: the whole request is logged, raw values included
            self.logline("signup-service", "DEBUG", f"signup request body name={name} email={email} phone={phone}",
                         sink="third_party")
        self._partner("signup-service", ["email", "phone"])
        return cid

    def unsubscribe(self, email: str) -> bool:
        row = self.db.one("SELECT id FROM customers WHERE email=? AND erased_at IS NULL", (email.strip().lower(),))
        if not row:
            return False
        cid, now = row["id"], int(time.time())
        with self.db.tx():
            self.db.run("UPDATE customers SET newsletter=0 WHERE id=?", (cid,))
            self.db.run("INSERT INTO consents(customer_id, purpose, state, updated_at) VALUES(?,?,?,?) "
                        "ON CONFLICT(customer_id, purpose) DO UPDATE SET state=excluded.state, updated_at=excluded.updated_at",
                        (cid, "newsletter", "withdrawn", now))
            if not self.db.fault("stale_marketing_list"):  # the bug: the analytics copy is never updated
                self.db.run("UPDATE analytics_customers SET newsletter=0 WHERE customer_id=?", (cid,))
        self.t.emit(T.ev_consent("signup-service", f"cust_{cid}", "newsletter", "withdrawn"))
        self.logline("signup-service", "INFO", f"newsletter consent withdrawn customer_id=cust_{cid}")
        return True

    # ------------------------------------------------------------------ orders
    def place_order(self, email: str, items: list[tuple[int, int]], address: str, pincode: str,
                    pay_method: str, pay_ref: str) -> dict:
        cust = self.db.one("SELECT * FROM customers WHERE email=? AND erased_at IS NULL", (email.strip().lower(),))
        if not cust:
            raise NotFound("no account for this email; sign up first")
        lines, total = [], 0
        for pid, qty in items:
            p = self.db.one("SELECT * FROM products WHERE id=?", (pid,))
            if not p:
                raise Invalid(f"unknown product {pid}")
            if p["stock"] < qty:
                raise Invalid(f"only {p['stock']} of {p['name']} left")
            lines.append((p, qty))
            total += p["price"] * qty
        now = int(time.time())
        n = (self.db.one("SELECT COUNT(*) c FROM orders")["c"]) + 1001
        oid, pay = f"ORD-{n}", "PAY-" + secrets.token_hex(5).upper()
        with self.db.tx():
            self.db.run("INSERT INTO orders(id, customer_id, total, status, payment_ref, ship_address, ship_pincode, created_at, retention_expiry)"
                        " VALUES(?,?,?,?,?,?,?,?,?)", (oid, cust["id"], total, "paid", pay, address, pincode, now, now + 2555 * DAY))
            for p, qty in lines:
                self.db.run("INSERT INTO order_items(order_id, product_id, qty, price) VALUES(?,?,?,?)", (oid, p["id"], qty, p["price"]))
                self.db.run("UPDATE products SET stock=stock-? WHERE id=?", (qty, p["id"]))
            self.db.run("UPDATE customers SET address=?, pincode=? WHERE id=?", (address, pincode, cust["id"]))
        principal = f"cust_{cust['id']}"
        self.t.emit(T.ev_api("order-service", "/api/orders", "order_fulfilment",
                             ["email", "items", "address", "pincode", "phone"], principal))
        self.t.emit(T.ev_db_write("order-service", "orders", "order_fulfilment", ["order_id", "address", "pincode"], principal))
        self.t.emit(T.ev_api("payment-service", "/api/payments", "payment_processing",
                             ["name", "email", "amount", "currency", "card_token" if pay_method == "card" else "upi_id"], principal))
        self.logline("order-service", "INFO", f"order created order_id={oid} customer_id={principal} total={total} items={len(lines)}")
        if self.db.fault("debug_logging"):
            self.logline("order-service", "DEBUG",
                         f"order request email={cust['email']} phone={cust['phone']} ship_to={address} {pincode}",
                         sink="third_party")
        self._partner("order-service", ["email", "phone", "address"])
        return {"order_id": oid, "total": total, "payment_ref": pay}

    # ------------------------------------------------------------------ erasure
    def request_erasure(self, customer_id: int) -> int:
        if not self.db.one("SELECT 1 FROM customers WHERE id=? AND erased_at IS NULL", (customer_id,)):
            raise NotFound("customer not found")
        open_req = self.db.one("SELECT id FROM erasure_requests WHERE customer_id=? AND status='pending'", (customer_id,))
        if open_req:
            return open_req["id"]
        rid = self.db.run("INSERT INTO erasure_requests(customer_id, requested_at, status) VALUES(?,?,?)",
                          (customer_id, int(time.time()), "pending")).lastrowid
        self.logline("privacy-service", "INFO", f"erasure requested request_id={rid} customer_id=cust_{customer_id}")
        return rid

    def request_erasure_by_email(self, email: str) -> None:
        row = self.db.one("SELECT id FROM customers WHERE email=? AND erased_at IS NULL", (email.strip().lower(),))
        if row:  # the caller always gets the same answer, so this cannot be used to discover who has an account
            self.request_erasure(row["id"])

    def _probe(self, cid: int) -> list[dict]:
        """Ask each store whether it still holds this person's data. This is the real basis for the erasure verdict."""
        primary = self.db.one(
            "SELECT (SELECT COUNT(*) FROM customers WHERE id=? AND (email IS NOT NULL OR phone IS NOT NULL OR address IS NOT NULL"
            " OR dob IS NOT NULL OR aadhaar_token IS NOT NULL)) + (SELECT COUNT(*) FROM orders WHERE customer_id=? "
            "AND (ship_address IS NOT NULL AND ship_address != '')) AS n", (cid, cid))["n"]
        analytics = self.db.one("SELECT COUNT(*) n FROM analytics_customers WHERE customer_id=?", (cid,))["n"]
        search = self.db.one("SELECT COUNT(*) n FROM search_index WHERE customer_id=?", (cid,))["n"]
        return [{"name": name, "status": "residual" if n else "cleared", **({"residual_records": n} if n else {})}
                for name, n in (("primary_db", primary), ("analytics_warehouse", analytics), ("search_index", search))]

    def execute_erasure(self, request_id: int) -> dict:
        req = self.db.one("SELECT * FROM erasure_requests WHERE id=?", (request_id,))
        if not req:
            raise NotFound("request not found")
        if req["status"] != "pending":
            raise Conflict(f"request is already {req['status']}")
        cid, now = req["customer_id"], int(time.time())
        with self.db.tx():
            self.db.run("UPDATE customers SET name='[erased]', email=NULL, phone=NULL, address=NULL, city=NULL, pincode=NULL, "
                        "dob=NULL, aadhaar_token=NULL, newsletter=0, erased_at=? WHERE id=?", (now, cid))
            # Order records are kept for tax law, but stripped of anything that identifies the person.
            self.db.run("UPDATE orders SET ship_address='', ship_pincode='' WHERE customer_id=?", (cid,))
            self.db.run("DELETE FROM search_index WHERE customer_id=?", (cid,))
            self.db.run("UPDATE consents SET state='withdrawn', updated_at=? WHERE customer_id=?", (now, cid))
            if not self.db.fault("erasure_skips_analytics"):
                self.db.run("DELETE FROM analytics_customers WHERE customer_id=?", (cid,))
        stores = self._probe(cid)
        complete = all(s["status"] == "cleared" for s in stores)
        status = "completed" if complete else "incomplete"
        self.db.run("UPDATE erasure_requests SET status=?, completed_at=?, result=? WHERE id=?",
                    (status, now, ",".join(f"{s['name']}={s['status']}" for s in stores), request_id))
        principal = f"cust_{cid}"
        self.t.emit(T.ev_consent("privacy-service", principal, "newsletter", "withdrawn"))
        self.t.emit(T.ev_erasure("privacy-service", principal, req["requested_at"], stores))
        self.logline("privacy-service", "INFO", f"erasure {status} request_id={request_id} customer_id={principal}")
        return {"status": status, "stores": stores}

    # ------------------------------------------------------------------ marketing
    def send_newsletter(self) -> dict:
        if self.db.fault("stale_marketing_list"):
            rows = self.db.all("SELECT customer_id AS id FROM analytics_customers WHERE newsletter=1")
            source = "analytics copy (stale)"
        else:
            rows = self.db.all("SELECT id FROM customers WHERE newsletter=1 AND erased_at IS NULL")
            source = "customers table"
        for r in rows:
            self.t.emit(T.ev_api("signup-service", "/internal/newsletter/send", "newsletter", ["name", "email"], f"cust_{r['id']}"))
        self.logline("signup-service", "INFO", f"newsletter job finished recipients={len(rows)} source={source}")
        return {"recipients": len(rows), "source": source}

    # ------------------------------------------------------------------ schema reporting
    def emit_schema(self) -> int:
        count = 0
        for table, meta in SCHEMA_META.items():
            cols = []
            for c in self.db.all(f"PRAGMA table_info({table})"):  # table names come from SCHEMA_META, never from users
                col = {"name": c["name"]}
                if c["name"] in meta["encrypted"]:
                    col["encrypted"] = meta["encrypted"][c["name"]]
                if c["name"] in meta["pii"]:
                    col["pii"] = True
                cols.append(col)
            ttl = self.db.one("SELECT ttl_days FROM retention_policy WHERE table_name=?", (table,))
            retention = {"ttl_days": ttl["ttl_days"]} if ttl else None
            if table == "analytics_customers" and not self.db.fault("analytics_copy_has_retention"):
                retention = None
            self.t.emit(T.ev_schema(meta["service"], table, cols, retention))
            count += 1
        return count

    # ------------------------------------------------------------------ synthetic shoppers (clearly fake data)
    def demo_traffic(self, customers: int, orders: int) -> dict:
        rng = random.Random()
        made, placed = [], 0
        for _ in range(customers):
            name = rng.choice(SYNTH_NAMES)
            slug = re.sub(r"[^a-z]", "", name.lower())
            email = f"{slug}.{secrets.token_hex(3)}@example.com"
            phone = str(rng.randint(6, 9)) + "".join(str(rng.randint(0, 9)) for _ in range(9))
            try:
                made.append(self.create_customer(name, email, phone, rng.random() < 0.5,
                                                 "1992-04-17" if rng.random() < 0.5 else None,
                                                 "".join(str(rng.randint(0, 9)) for _ in range(12)) if rng.random() < 0.5 else None))
            except Conflict:
                continue
        pool = [r["email"] for r in self.db.all("SELECT email FROM customers WHERE erased_at IS NULL AND email IS NOT NULL")]
        pids = [r["id"] for r in self.db.all("SELECT id FROM products WHERE stock > 5")]
        for _ in range(orders):
            if not pool or not pids:
                break
            city, pin = rng.choice(CITIES)
            try:
                self.place_order(rng.choice(pool), [(rng.choice(pids), rng.randint(1, 2))], f"{rng.randint(1, 99)}, MG Road, {city}",
                                 pin, rng.choice(["upi", "card"]), "demo-token")
                placed += 1
            except (Invalid, NotFound):
                continue
        return {"customers_created": len(made), "orders_placed": placed}
