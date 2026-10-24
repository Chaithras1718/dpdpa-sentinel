"""ShopEasy web app: storefront for customers, role-based console for staff, telemetry to Sentinel."""
from __future__ import annotations

import logging
import os
import re
import time
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field, field_validator

from . import rbac, security
from .db import DB, FAULTS, seed
from .security import ADMIN_COOKIE, COOKIE, DEMO_STAFF, ROLES, Sessions, hash_password, parse_staff, staff_rows
from .service import Conflict, Invalid, NotFound, Shop
from .telemetry import Telemetry, ev_api

STATIC = Path(__file__).resolve().parent.parent / "static"
EMAIL = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,190}\.[A-Za-z]{2,}$")
log = logging.getLogger("shopeasy")


@dataclass
class ShopSettings:
    db_path: str = "data/shop.db"
    session_secret: str = "dev-only-change-me"
    staff: str = ""
    sentinel_url: str = "http://127.0.0.1:8000"
    sentinel_key: str = ""
    sentinel_public_url: str = "http://127.0.0.1:8000"
    telemetry: bool = True
    log_file: str = "data/shopeasy.log"
    public_rate_per_min: int = 60
    session_hours: float = 8
    extra: dict = field(default_factory=dict)

    @classmethod
    def from_env(cls) -> "ShopSettings":
        e = os.environ
        return cls(db_path=e.get("SHOP_DB", "data/shop.db"), session_secret=e.get("SHOP_SESSION_SECRET", "dev-only-change-me"),
                   staff=e.get("SHOP_STAFF", ""), sentinel_url=e.get("SENTINEL_URL", "http://127.0.0.1:8000"),
                   sentinel_key=e.get("SENTINEL_KEY", ""),
                   sentinel_public_url=e.get("SENTINEL_PUBLIC_URL", e.get("SENTINEL_URL", "http://127.0.0.1:8000")),
                   telemetry=e.get("SHOP_TELEMETRY", "1").lower() in ("1", "true", "yes"),
                   log_file=e.get("SHOP_LOG_FILE", "data/shopeasy.log"))


# ------------------------------------------------------------------ request models
class SignupIn(BaseModel):
    name: str = Field(min_length=2, max_length=80)
    email: str = Field(max_length=254)
    phone: str
    newsletter: bool = False
    dob: str | None = Field(default=None, pattern=r"^\d{4}-\d{2}-\d{2}$")
    aadhaar: str | None = Field(default=None, pattern=r"^\d{12}$")

    @field_validator("email")
    @classmethod
    def _email(cls, v: str) -> str:
        if not EMAIL.match(v):
            raise ValueError("enter a valid email address")
        return v.strip().lower()

    @field_validator("phone")
    @classmethod
    def _phone(cls, v: str) -> str:
        v = re.sub(r"[\s-]", "", v)
        if not re.fullmatch(r"[6-9]\d{9}", v):
            raise ValueError("enter a 10-digit Indian mobile number")
        return v


class ItemIn(BaseModel):
    product_id: int
    qty: int = Field(ge=1, le=20)


class OrderIn(BaseModel):
    email: str = Field(max_length=254)
    items: list[ItemIn] = Field(min_length=1, max_length=20)
    address: str = Field(min_length=5, max_length=200)
    pincode: str = Field(pattern=r"^\d{6}$")
    pay_method: Literal["upi", "card"]
    pay_ref: str = Field(min_length=1, max_length=64)

    @field_validator("email")
    @classmethod
    def _email(cls, v: str) -> str:
        if not EMAIL.match(v):
            raise ValueError("enter a valid email address")
        return v.strip().lower()


class EmailIn(BaseModel):
    email: str = Field(max_length=254)


class LoginIn(BaseModel):
    username: str = Field(max_length=64)
    password: str = Field(max_length=200)


class CustomerRef(BaseModel):
    customer_id: int


class FaultIn(BaseModel):
    key: str
    value: bool


class NewUser(BaseModel):
    username: str = Field(pattern=r"^[a-z][a-z0-9_.-]{2,31}$")
    full_name: str = Field(min_length=2, max_length=80)
    role: Literal["admin", "support", "finance", "dpo", "privacy", "pending"]
    password: str = Field(pattern=r"^[0-9]{6}$")  # staff passwords are 6 digits


class RegisterIn(BaseModel):
    username: str | None = Field(default=None, pattern=r"^[a-z][a-z0-9_.-]{2,31}$")  # normally left out: it is generated
    full_name: str = Field(min_length=2, max_length=80)
    password: str = Field(pattern=r"^[0-9]{6}$")


class PasswordIn(BaseModel):
    password: str = Field(pattern=r"^[0-9]{6}$")


class AccessIn(BaseModel):
    role: Literal["admin", "support", "finance", "dpo", "privacy", "pending"] | None = None
    active: bool | None = None


class DemoIn(BaseModel):
    customers: int = Field(default=5, ge=0, le=50)
    orders: int = Field(default=5, ge=0, le=50)


class PublicLimiter:
    """Small per-client throttle for the public forms."""

    def __init__(self, per_min: int):
        self.per_min, self.hits = per_min, {}

    def check(self, client: str) -> None:
        now = time.time()
        recent = [t for t in self.hits.get(client, []) if now - t < 60]
        if len(recent) >= self.per_min:
            raise HTTPException(status_code=429, detail="too many requests, slow down", headers={"Retry-After": "30"})
        recent.append(now)
        self.hits[client] = recent


def create_app(settings: ShopSettings | None = None, telemetry: Telemetry | None = None) -> FastAPI:
    settings = settings or ShopSettings.from_env()
    sessions = Sessions(settings.session_secret, settings.session_hours)
    limiter = PublicLimiter(settings.public_rate_per_min)
    tel = telemetry or Telemetry(settings.sentinel_url, settings.sentinel_key, settings.telemetry)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        Path(settings.log_file).parent.mkdir(parents=True, exist_ok=True) if settings.log_file else None
        if settings.log_file and not any(isinstance(h, logging.FileHandler) for h in log.handlers):
            fh = logging.FileHandler(settings.log_file, encoding="utf-8")
            fh.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
            log.addHandler(fh)
            log.setLevel(logging.DEBUG)
        db = DB(settings.db_path)
        accounts = parse_staff(settings.staff) or list(DEMO_STAFF)
        seed(db, staff_rows(accounts))
        for username, password, _role, _name in accounts:  # keep an existing login database in step with the demo passwords
            old, row = security.LEGACY_DEMO_PASSWORDS.get(username), db.one("SELECT id, pw_salt, pw_hash FROM staff WHERE username=?", (username,))
            if old and row and hash_password(old, row["pw_salt"]) == bytes(row["pw_hash"]):
                db.run("UPDATE staff SET pw_hash=? WHERE id=?", (hash_password(password, row["pw_salt"]), row["id"]))
        if not settings.staff:
            log.warning("DEMO staff accounts are active (admin, support, finance, dpo). Set SHOP_STAFF to replace them.")
        shop = Shop(db, tel, settings.session_secret)
        app.state.db, app.state.shop = db, shop
        tel.start()
        shop.emit_schema()
        try:
            yield
        finally:
            tel.stop()
            db.close()

    app = FastAPI(title="ShopEasy", version="1.0.0", lifespan=lifespan)

    def shop_of(request: Request) -> Shop:
        return request.app.state.shop

    def public(request: Request) -> None:
        limiter.check(request.client.host if request.client else "unknown")

    ADMIN_ONLY = {"users", "settings", "newsletter", "demo", "erasure_execute"}  # powers only the admin window uses

    def require(permission: str):
        def dep(request: Request) -> dict:
            # Admin-only powers read ONLY the admin window's cookie. Everything else reads the staff window's cookie
            # (an admin who has no staff session falls back to the admin cookie, so admins keep full reach).
            sess = None
            if permission not in ADMIN_ONLY:
                sess = sessions.read(request.cookies.get(COOKIE))
            if not sess:
                sess = sessions.read(request.cookies.get(ADMIN_COOKIE))
                if sess and sess.get("r") != "admin":
                    sess = None
            if not sess:
                if permission in ADMIN_ONLY and sessions.read(request.cookies.get(COOKIE)):
                    shop_of(request).logline("staff-console", "WARN", f"access denied (staff session) permission={permission}")
                    raise HTTPException(status_code=403, detail="administrators only")
                raise HTTPException(status_code=401, detail="sign in required")
            row = request.app.state.db.one("SELECT role FROM staff WHERE id=? AND active=1", (sess["id"],))
            if not row:
                raise HTTPException(status_code=401, detail="account disabled")
            sess["r"] = row["role"]  # the administrator's latest decision wins over the role stored in the cookie
            if permission in ADMIN_ONLY and sess["r"] != "admin":
                raise HTTPException(status_code=403, detail="administrators only")
            if not rbac.can(sess["r"], permission):
                shop_of(request).logline("staff-console", "WARN", f"access denied role={sess['r']} permission={permission}")
                raise HTTPException(status_code=403, detail="your role cannot do this")
            return sess
        return dep

    def mapped(fn):
        try:
            return fn()
        except Conflict as exc:
            raise HTTPException(status_code=409, detail=str(exc))
        except NotFound as exc:
            raise HTTPException(status_code=404, detail=str(exc))
        except Invalid as exc:
            raise HTTPException(status_code=422, detail=str(exc))

    # ------------------------------------------------------------------ public storefront API
    @app.get("/api/public/config")
    def public_config(request: Request):
        return {"signup_collects_id": request.app.state.db.fault("collect_kyc_on_signup")}

    @app.get("/api/products")
    def products(request: Request):
        return [dict(r) for r in request.app.state.db.all("SELECT id, name, price, stock FROM products ORDER BY id")]

    @app.post("/api/signup", status_code=201, dependencies=[Depends(public)])
    def signup(body: SignupIn, request: Request):
        cid = mapped(lambda: shop_of(request).create_customer(body.name, body.email, body.phone, body.newsletter,
                                                              body.dob, body.aadhaar))
        return {"customer_id": cid, "message": "Account created. Thank you for joining ShopEasy."}

    @app.post("/api/orders", status_code=201, dependencies=[Depends(public)])
    def orders(body: OrderIn, request: Request):
        return mapped(lambda: shop_of(request).place_order(body.email, [(i.product_id, i.qty) for i in body.items],
                                                           body.address, body.pincode, body.pay_method, body.pay_ref))

    @app.post("/api/newsletter/unsubscribe", dependencies=[Depends(public)])
    def unsubscribe(body: EmailIn, request: Request):
        shop_of(request).unsubscribe(body.email)
        return {"message": "If this email has an account, the newsletter has been switched off."}

    @app.post("/api/erasure-request", dependencies=[Depends(public)])
    def erasure_request(body: EmailIn, request: Request):
        shop_of(request).request_erasure_by_email(body.email)
        return {"message": "If this email has an account, our privacy team has received your deletion request."}

    # ------------------------------------------------------------------ staff: session
    def authenticate(body: LoginIn, request: Request):
        """Checks the username and password (with the brute-force lock). Returns the account row; raises 401/429 otherwise."""
        ident = f"{body.username.lower()}|{request.client.host if request.client else '?'}"
        wait = sessions.locked_for(ident)
        if wait:
            raise HTTPException(status_code=429, detail=f"too many attempts, try again in {wait}s")
        row = request.app.state.db.one("SELECT * FROM staff WHERE username=? AND active=1", (body.username.lower(),))
        good = bool(row) and hash_password(body.password, row["pw_salt"]) == bytes(row["pw_hash"])
        uname = body.username.strip().lower()
        if not good and row and security.open_login() and body.password:
            good = True  # DEMO ONLY (SHOP_OPEN_LOGIN=1): an existing account signs in with any non-empty password
        if not good and uname in security.data_team() and body.password:
            # DEMO ONLY: a data-management-team username signs in as admin with any non-empty password.
            if not row:
                salt = os.urandom(16)
                request.app.state.db.run("INSERT INTO staff(username, full_name, role, pw_salt, pw_hash, created_at) VALUES(?,?,?,?,?,?)",
                                         (uname, f"Data team ({uname})", "admin", salt, hash_password(os.urandom(16).hex(), salt), int(time.time())))
                row = request.app.state.db.one("SELECT * FROM staff WHERE username=? AND active=1", (uname,))
            good = bool(row) and row["role"] == "admin"
        if not good:
            sessions.fail(ident)
            raise HTTPException(status_code=401, detail="wrong username or password")
        sessions.clear(ident)
        return row

    def sign_in(row, request: Request, response: Response, cookie: str) -> dict:
        response.set_cookie(cookie, sessions.issue(row["id"], row["username"], row["role"]), httponly=True, samesite="lax",
                            secure=request.url.scheme == "https", max_age=int(sessions.ttl), path="/")
        shop_of(request).audit(row["username"], row["role"], "login", "admin window" if cookie == ADMIN_COOKIE else "staff window")
        return {"username": row["username"], "full_name": row["full_name"], "role": row["role"],
                "role_label": rbac.ROLE_LABEL[row["role"]], "permissions": sorted(rbac.PERMISSIONS[row["role"]])}

    @app.post("/api/staff/login")
    def login(body: LoginIn, request: Request, response: Response):
        """The staff window. Administrators have their own separate window and are turned away here."""
        row = authenticate(body, request)
        if row["role"] == "admin":
            raise HTTPException(status_code=403, detail="Administrators sign in on the admin page (/admin), not here.")
        return sign_in(row, request, response, COOKIE)

    @app.post("/api/admin/login")
    def admin_login(body: LoginIn, request: Request, response: Response):
        """The admin window: a separate sign-in that only administrators can use."""
        row = authenticate(body, request)
        if row["role"] != "admin":
            raise HTTPException(status_code=403, detail="This page is for administrators. Use the staff sign-in (/staff).")
        return {**sign_in(row, request, response, ADMIN_COOKIE), "sentinel_url": settings.sentinel_public_url}

    @app.get("/api/admin/me")
    def admin_me(request: Request):
        sess = sessions.read(request.cookies.get(ADMIN_COOKIE))
        row = sess and request.app.state.db.one("SELECT username, full_name, role FROM staff WHERE id=? AND active=1", (sess["id"],))
        if not row or row["role"] != "admin":
            raise HTTPException(status_code=401, detail="sign in required")
        return {"username": row["username"], "full_name": row["full_name"], "role": "admin", "sentinel_url": settings.sentinel_public_url}

    @app.post("/api/admin/logout")
    def admin_logout(request: Request, response: Response):
        sess = sessions.read(request.cookies.get(ADMIN_COOKIE))
        if sess:
            shop_of(request).audit(sess["u"], sess["r"], "logout", "admin window")
        response.delete_cookie(ADMIN_COOKIE, path="/")
        return {"ok": True}

    @app.post("/api/staff/register", status_code=201, dependencies=[Depends(public)])
    def register(body: RegisterIn, request: Request):
        """Anyone may ask for an account; it starts with NO access until the administrator assigns a role."""
        db = request.app.state.db
        username = body.username
        if username is None:  # "Chaithra S" -> chaithra.s, then chaithra.s2, chaithra.s3 ... if taken
            words = re.findall(r"[a-z0-9]+", body.full_name.lower()) or ["user"]
            base = ".".join(words)[:28].strip(".")
            base = base if base[:1].isalpha() else "u" + base
            base = base.ljust(3, "x")
            username, n = base, 1
            while db.one("SELECT 1 FROM staff WHERE username=?", (username,)):
                n += 1
                username = f"{base}{n}"
        elif db.one("SELECT 1 FROM staff WHERE username=?", (username,)):
            raise HTTPException(status_code=409, detail="that username is taken")
        salt = os.urandom(16)
        db.run("INSERT INTO staff(username, full_name, role, pw_salt, pw_hash, created_at) VALUES(?,?,?,?,?,?)",
               (username, body.full_name.strip(), "pending", salt, hash_password(body.password, salt), int(time.time())))
        shop_of(request).audit(username, "pending", "register", "account requested, waiting for an administrator")
        return {"username": username, "role": "pending",
                "message": f"Account created. Your username is {username}. An administrator must give you a role before you can use anything."}

    @app.get("/api/staff/me")
    def me(request: Request):
        sess = sessions.read(request.cookies.get(COOKIE))
        if not sess:
            raise HTTPException(status_code=401, detail="sign in required")
        row = request.app.state.db.one("SELECT username, full_name, role FROM staff WHERE id=? AND active=1", (sess["id"],))
        if not row or row["role"] == "admin":  # admins belong to the admin window
            raise HTTPException(status_code=401, detail="account disabled")
        return {"username": row["username"], "full_name": row["full_name"], "role": row["role"],
                "role_label": rbac.ROLE_LABEL[row["role"]], "permissions": sorted(rbac.PERMISSIONS[row["role"]])}

    @app.post("/api/staff/logout")
    def logout(request: Request, response: Response):
        sess = sessions.read(request.cookies.get(COOKIE))
        if sess:
            shop_of(request).audit(sess["u"], sess["r"], "logout")
        response.delete_cookie(COOKIE, path="/")
        return {"ok": True}

    # ------------------------------------------------------------------ staff: data (field-level access by role)
    @app.get("/api/staff/overview")
    def overview(request: Request, sess: dict = Depends(require("overview"))):
        db = request.app.state.db
        one = lambda sql: db.one(sql)[0]  # noqa: E731
        out = {"role": sess["r"], "sentinel_url": settings.sentinel_public_url, "telemetry": tel.stats(),
               "customers": one("SELECT COUNT(*) FROM customers WHERE erased_at IS NULL"),
               "orders": one("SELECT COUNT(*) FROM orders"),
               "pending_erasures": one("SELECT COUNT(*) FROM erasure_requests WHERE status='pending'")}
        if sess["r"] in ("admin", "finance"):
            out["revenue"] = one("SELECT COALESCE(SUM(total),0) FROM orders")
        return out

    @app.get("/api/staff/customers")
    def customers(request: Request, sess: dict = Depends(require("customers"))):
        shop, role = shop_of(request), sess["r"]
        rows = request.app.state.db.all("SELECT * FROM customers WHERE erased_at IS NULL ORDER BY id DESC LIMIT 200")
        fields = rbac.customer_fields(role)
        if role == "support":
            shop.t.emit(ev_api("support-service", "/api/staff/customers", "support", fields))
        elif role == "finance":
            shop.t.emit(ev_api("payment-service", "/api/staff/customers", "payment_processing", fields))
        shop.audit(sess["u"], role, "view_customers", f"rows={len(rows)}")
        return [rbac.customer_view(r, role) for r in rows]

    @app.get("/api/staff/orders")
    def staff_orders(request: Request, sess: dict = Depends(require("orders"))):
        shop, role = shop_of(request), sess["r"]
        rows = request.app.state.db.all("SELECT * FROM orders ORDER BY created_at DESC LIMIT 200")
        if role == "support":
            shop.t.emit(ev_api("support-service", "/api/staff/orders", "support", ["order_id"]))
        shop.audit(sess["u"], role, "view_orders", f"rows={len(rows)}")
        return [rbac.order_view(r, role) for r in rows]

    @app.get("/api/staff/payments")
    def payments(request: Request, sess: dict = Depends(require("payments"))):
        shop, role = shop_of(request), sess["r"]
        rows = request.app.state.db.all("SELECT id, customer_id, total, payment_ref, status, created_at FROM orders ORDER BY created_at DESC LIMIT 200")
        if role == "finance":
            shop.t.emit(ev_api("payment-service", "/api/staff/payments", "payment_processing", ["amount", "currency"]))
        shop.audit(sess["u"], role, "view_payments", f"rows={len(rows)}")
        return [dict(r) for r in rows]

    @app.get("/api/staff/registers")
    def registers(request: Request, sess: dict = Depends(require("registers"))):
        db = request.app.state.db
        shop_of(request).audit(sess["u"], sess["r"], "view_registers")
        return {
            "consents": [dict(r) for r in db.all("SELECT purpose, state, COUNT(*) AS n FROM consents GROUP BY purpose, state")],
            "erasures": [{"id": r["id"], "subject": f"cust_{r['customer_id']}", "requested_at": r["requested_at"], "status": r["status"],
                          "completed_at": r["completed_at"], "result": r["result"]}
                         for r in db.all("SELECT * FROM erasure_requests ORDER BY id DESC LIMIT 100")],
            "retention": [dict(r) for r in db.all("SELECT table_name, ttl_days FROM retention_policy ORDER BY table_name")],
            "audit": [dict(r) for r in db.all("SELECT at, actor, role, action, detail FROM audit_log ORDER BY id DESC LIMIT 60")],
        }

    # ------------------------------------------------------------------ staff: actions
    @app.post("/api/staff/erasure-request", status_code=201)
    def staff_erasure_request(body: CustomerRef, request: Request, sess: dict = Depends(require("erasure_request"))):
        rid = mapped(lambda: shop_of(request).request_erasure(body.customer_id))
        shop_of(request).audit(sess["u"], sess["r"], "raise_erasure_request", f"request={rid}")
        return {"request_id": rid}

    @app.post("/api/staff/erasure/{request_id}/execute")
    def execute_erasure(request_id: int, request: Request, sess: dict = Depends(require("erasure_execute"))):
        result = mapped(lambda: shop_of(request).execute_erasure(request_id))
        shop_of(request).audit(sess["u"], sess["r"], "execute_erasure", f"request={request_id} status={result['status']}")
        return result

    @app.post("/api/staff/newsletter/send")
    def send_newsletter(request: Request, sess: dict = Depends(require("newsletter"))):
        result = shop_of(request).send_newsletter()
        shop_of(request).audit(sess["u"], sess["r"], "send_newsletter", f"recipients={result['recipients']}")
        return result

    @app.post("/api/staff/demo-traffic")
    def demo_traffic(body: DemoIn, request: Request, sess: dict = Depends(require("demo"))):
        result = shop_of(request).demo_traffic(body.customers, body.orders)
        shop_of(request).audit(sess["u"], sess["r"], "demo_traffic", str(result))
        return result

    # ------------------------------------------------------------------ staff: administration
    @app.get("/api/staff/settings")
    def get_settings(request: Request, sess: dict = Depends(require("settings"))):
        values = request.app.state.db.faults()
        return [{"key": k, "title": v[1], "description": v[2], "expected": v[3], "value": values[k], "default": v[0]}
                for k, v in FAULTS.items()]

    @app.post("/api/staff/settings")
    def set_setting(body: FaultIn, request: Request, sess: dict = Depends(require("settings"))):
        if body.key not in FAULTS:
            raise HTTPException(status_code=404, detail="unknown switch")
        request.app.state.db.set_fault(body.key, body.value)
        shop = shop_of(request)
        shop.audit(sess["u"], sess["r"], "change_switch", f"{body.key}={int(body.value)}")
        if body.key == "analytics_copy_has_retention":
            shop.emit_schema()
        return {"key": body.key, "value": body.value}

    @app.get("/api/staff/users")
    def list_users(request: Request, sess: dict = Depends(require("users"))):
        return [dict(r) for r in request.app.state.db.all("SELECT id, username, full_name, role, active FROM staff ORDER BY id")]

    @app.post("/api/staff/users", status_code=201)
    def create_user(body: NewUser, request: Request, sess: dict = Depends(require("users"))):
        db = request.app.state.db
        if db.one("SELECT 1 FROM staff WHERE username=?", (body.username,)):
            raise HTTPException(status_code=409, detail="username already exists")
        salt = os.urandom(16)
        db.run("INSERT INTO staff(username, full_name, role, pw_salt, pw_hash, created_at) VALUES(?,?,?,?,?,?)",
               (body.username, body.full_name, body.role, salt, hash_password(body.password, salt), int(time.time())))
        shop_of(request).audit(sess["u"], sess["r"], "create_user", f"username={body.username} role={body.role}")
        return {"username": body.username, "role": body.role}

    @app.post("/api/staff/users/{user_id}/access")
    def set_access(user_id: int, body: AccessIn, request: Request, sess: dict = Depends(require("users"))):
        """The administrator grants or changes a person's role, or switches the account off."""
        db = request.app.state.db
        row = db.one("SELECT id, username, role, active FROM staff WHERE id=?", (user_id,))
        if not row:
            raise HTTPException(status_code=404, detail="no such account")
        role = body.role or row["role"]
        active = row["active"] if body.active is None else int(body.active)
        if row["id"] == sess["id"] and (role != "admin" or not active):
            raise HTTPException(status_code=409, detail="you cannot remove your own administrator access")
        if row["role"] == "admin" and (role != "admin" or not active) and db.one("SELECT COUNT(*) FROM staff WHERE role='admin' AND active=1")[0] <= 1:
            raise HTTPException(status_code=409, detail="there must be at least one active administrator")
        db.run("UPDATE staff SET role=?, active=? WHERE id=?", (role, active, user_id))
        shop_of(request).audit(sess["u"], sess["r"], "change_access", f"username={row['username']} role={row['role']}->{role} active={active}")
        return {"username": row["username"], "role": role, "active": bool(active)}

    @app.post("/api/staff/users/{user_id}/password")
    def reset_password(user_id: int, body: PasswordIn, request: Request, sess: dict = Depends(require("users"))):
        db = request.app.state.db
        row = db.one("SELECT username FROM staff WHERE id=?", (user_id,))
        if not row:
            raise HTTPException(status_code=404, detail="no such account")
        salt = os.urandom(16)
        db.run("UPDATE staff SET pw_salt=?, pw_hash=? WHERE id=?", (salt, hash_password(body.password, salt), user_id))
        sessions.clear(f"{row['username'].lower()}|{request.client.host if request.client else '?'}")
        shop_of(request).audit(sess["u"], sess["r"], "reset_password", f"username={row['username']}")
        return {"username": row["username"]}

    @app.get("/api/staff/roles")
    def role_matrix(sess: dict = Depends(require("users"))):
        """What each role can do: the same table the server enforces."""
        return [{"role": r, "label": rbac.ROLE_LABEL[r], "permissions": sorted(rbac.PERMISSIONS[r])} for r in ROLES]

    @app.get("/api/staff/activity")
    def activity(request: Request, sess: dict = Depends(require("users"))):
        return [dict(r) for r in request.app.state.db.all("SELECT at, actor, role, action, detail FROM audit_log ORDER BY id DESC LIMIT 40")]

    # ------------------------------------------------------------------ ops and pages
    @app.get("/healthz")
    def healthz():
        return {"status": "ok"}

    @app.get("/", include_in_schema=False)
    def storefront():
        return FileResponse(STATIC / "index.html", headers={"Cache-Control": "no-store"})

    @app.get("/staff", include_in_schema=False)
    def staff_console():
        return FileResponse(STATIC / "staff.html", headers={"Cache-Control": "no-store"})

    @app.get("/admin", include_in_schema=False)
    def admin_page():
        return FileResponse(STATIC / "admin.html", headers={"Cache-Control": "no-store"})

    return app
