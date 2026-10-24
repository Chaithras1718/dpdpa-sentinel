"""ShopEasy database: SQLite schema, seed data and fault-injection switches."""
from __future__ import annotations

import random
import sqlite3
import threading
import time
from contextlib import contextmanager
from pathlib import Path

DAY = 86400

SCHEMA = """
CREATE TABLE IF NOT EXISTS staff (
  id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL UNIQUE, full_name TEXT NOT NULL,
  role TEXT NOT NULL, pw_salt BLOB NOT NULL, pw_hash BLOB NOT NULL, active INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS customers (
  id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, email TEXT UNIQUE, phone TEXT, address TEXT, city TEXT,
  pincode TEXT, dob TEXT, aadhaar_token TEXT, newsletter INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL, retention_expiry INTEGER, erased_at INTEGER
);
CREATE TABLE IF NOT EXISTS products (
  id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, price INTEGER NOT NULL, stock INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS orders (
  id TEXT PRIMARY KEY, customer_id INTEGER NOT NULL, total INTEGER NOT NULL, status TEXT NOT NULL,
  payment_ref TEXT, ship_address TEXT, ship_pincode TEXT, created_at INTEGER NOT NULL, retention_expiry INTEGER
);
CREATE TABLE IF NOT EXISTS order_items (
  order_id TEXT NOT NULL, product_id INTEGER NOT NULL, qty INTEGER NOT NULL, price INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS consents (
  customer_id INTEGER NOT NULL, purpose TEXT NOT NULL, state TEXT NOT NULL, updated_at INTEGER NOT NULL,
  PRIMARY KEY (customer_id, purpose)
);
CREATE TABLE IF NOT EXISTS erasure_requests (
  id INTEGER PRIMARY KEY AUTOINCREMENT, customer_id INTEGER NOT NULL, requested_at INTEGER NOT NULL,
  status TEXT NOT NULL, completed_at INTEGER, result TEXT
);
-- Copies of customer data held by other systems: erasure must reach these too.
CREATE TABLE IF NOT EXISTS analytics_customers (
  customer_id INTEGER PRIMARY KEY, email TEXT, city TEXT, signup_at INTEGER, newsletter INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS search_index (customer_id INTEGER PRIMARY KEY, text TEXT);
CREATE TABLE IF NOT EXISTS retention_policy (table_name TEXT PRIMARY KEY, ttl_days INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL, actor TEXT, role TEXT, action TEXT NOT NULL, detail TEXT
);
"""

# Fault-injection switches: realistic developer mistakes that can be turned on to watch Sentinel react.
# key -> (default, title, what the mistake is, the rule(s) Sentinel should raise)
FAULTS: dict[str, tuple[bool, str, str, str]] = {
    "debug_logging": (False, "Verbose debug logging",
                      "A developer leaves DEBUG on, so signup and order handlers log the customer's raw email, phone and address.",
                      "PII-LOG-004, PII-LOG-005 (Sec. 8(5))"),
    "collect_kyc_on_signup": (False, "Signup form also collects DOB and Aadhaar",
                              "Marketing adds ID fields to the signup form that the account-creation purpose does not need.",
                              "PUR-001, PUR-002 (Sec. 6(1))"),
    "share_with_analytics_partner": (False, "Send customer data to an unvetted analytics vendor",
                                     "Signup and orders are reported to a third-party tracker with no processor contract. Simulated: no real network call is made.",
                                     "XBR-001 (Sec. 8(2))"),
    "stale_marketing_list": (False, "Marketing list not synced on withdrawal",
                             "The newsletter job reads a stale analytics copy, so people who unsubscribed are emailed again.",
                             "CON-002 (Sec. 6(6))"),
    "erasure_skips_analytics": (False, "Erasure forgets the analytics copy",
                                "The erasure job clears the main database but not the analytics warehouse copy.",
                                "ERA-001 (Sec. 8(7), 12(3))"),
    "analytics_copy_has_retention": (True, "Analytics copy has a retention label",
                                     "Turn OFF to model a warehouse table of customer emails that has no expiry policy.",
                                     "RET-001 (Sec. 8(7))"),
}

PRODUCTS = [("Cotton kurta", 899, 120), ("Running shoes", 2499, 60), ("Steel water bottle", 449, 200),
            ("Bluetooth earbuds", 1799, 80), ("Backpack 30L", 1299, 90), ("Desk lamp", 749, 150)]

SYNTH_NAMES = ["Asha Rao", "Ravi Kulkarni", "Meera Nair", "Kabir Shah", "Sneha Iyer", "Arjun Mehta",
               "Divya Menon", "Rohan Gupta", "Ishita Das", "Vikram Reddy"]
CITIES = [("Bengaluru", "560001"), ("Mumbai", "400001"), ("Delhi", "110001"), ("Chennai", "600001"), ("Pune", "411001")]


class DB:
    """Thread-safe SQLite wrapper (FastAPI runs sync handlers in a thread pool)."""

    def __init__(self, path: str):
        if path != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        self.lock = threading.RLock()
        with self.lock:
            self.conn.execute("PRAGMA journal_mode=WAL")
            self.conn.executescript(SCHEMA)

    def all(self, sql: str, args=()) -> list[sqlite3.Row]:
        with self.lock:
            return self.conn.execute(sql, args).fetchall()

    def one(self, sql: str, args=()) -> sqlite3.Row | None:
        with self.lock:
            return self.conn.execute(sql, args).fetchone()

    def run(self, sql: str, args=()) -> sqlite3.Cursor:
        with self.lock:
            return self.conn.execute(sql, args)

    @contextmanager
    def tx(self):
        with self.lock:
            self.conn.execute("BEGIN")
            try:
                yield self.conn
                self.conn.execute("COMMIT")
            except Exception:
                self.conn.execute("ROLLBACK")
                raise

    def close(self) -> None:
        with self.lock:
            self.conn.close()

    # -- settings
    def fault(self, key: str) -> bool:
        row = self.one("SELECT value FROM settings WHERE key=?", (key,))
        return (row["value"] == "1") if row else FAULTS[key][0]

    def faults(self) -> dict[str, bool]:
        return {k: self.fault(k) for k in FAULTS}

    def set_fault(self, key: str, value: bool) -> None:
        if key not in FAULTS:
            raise KeyError(key)
        self.run("INSERT INTO settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                 (key, "1" if value else "0"))


def seed(db: DB, staff_rows: list[tuple[str, str, str, bytes, bytes]], customers: int = 8) -> None:
    """Idempotent: fills an empty database with products, staff, retention policy and a few synthetic customers."""
    now = int(time.time())
    if not db.one("SELECT 1 FROM products LIMIT 1"):
        db.conn.executemany("INSERT INTO products(name, price, stock) VALUES(?,?,?)", PRODUCTS)
    for username, full_name, role, salt, pw_hash in staff_rows:
        if not db.one("SELECT 1 FROM staff WHERE username=?", (username,)):
            db.run("INSERT INTO staff(username, full_name, role, pw_salt, pw_hash, created_at) VALUES(?,?,?,?,?,?)",
                   (username, full_name, role, salt, pw_hash, now))
    for table, ttl in (("customers", 1095), ("orders", 2555), ("analytics_customers", 365), ("search_index", 365)):
        db.run("INSERT OR IGNORE INTO retention_policy(table_name, ttl_days) VALUES(?,?)", (table, ttl))
    if not db.one("SELECT 1 FROM customers LIMIT 1"):
        rng = random.Random(42)
        for i in range(customers):
            name = SYNTH_NAMES[i % len(SYNTH_NAMES)]
            city, pin = rng.choice(CITIES)
            email = f"{name.split()[0].lower()}{i}@example.com"
            phone = str(rng.randint(6, 9)) + "".join(str(rng.randint(0, 9)) for _ in range(9))
            news = int(i % 2 == 0)
            cur = db.run(
                "INSERT INTO customers(name, email, phone, address, city, pincode, newsletter, created_at, retention_expiry) "
                "VALUES(?,?,?,?,?,?,?,?,?)",
                (name, email, phone, f"{rng.randint(1, 99)}, MG Road", city, pin, news, now - i * DAY, now + 1095 * DAY))
            cid = cur.lastrowid
            db.run("INSERT INTO analytics_customers(customer_id, email, city, signup_at, newsletter) VALUES(?,?,?,?,?)",
                   (cid, email, city, now - i * DAY, news))
            db.run("INSERT INTO search_index(customer_id, text) VALUES(?,?)", (cid, f"{name} {email}"))
            if news:
                db.run("INSERT INTO consents(customer_id, purpose, state, updated_at) VALUES(?,?,?,?)",
                       (cid, "newsletter", "granted", now - i * DAY))
