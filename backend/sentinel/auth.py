"""Dashboard login: salted password hashes, signed session cookies and brute-force throttling."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from dataclasses import dataclass

COOKIE = "sentinel_session"
ROLES = ("admin", "dpo", "viewer")
ROLE_LABELS = {"admin": "Administrator", "dpo": "Compliance officer (DPO)", "viewer": "Read-only analyst"}

# What each role may do. The server enforces this on every request; the dashboard only mirrors it.
CAPABILITIES: dict[str, str] = {
    "read": "View the dashboard, events, issues, reports and the ledger",
    "scan": "Scan pasted text or a file in the scanner (nothing is stored)",
    "triage": "Acknowledge or resolve issues",
    "import": "Send a file or pasted data to the dashboard for analysis",
    "audit": "See who did what (the access audit trail)",
    "configure": "Switch detection rules on or off",
    "simulate": "Inject simulated violations (demo scenarios)",
    "ingest": "Send events directly to the ingestion API",
    "users": "See the accounts and roles",
}
PERMISSIONS: dict[str, frozenset[str]] = {
    "viewer": frozenset({"read", "scan"}),
    "dpo": frozenset({"read", "scan", "triage", "import", "audit"}),
    "admin": frozenset(CAPABILITIES),
}
# Machine API keys (the company app's telemetry client) can do everything except list accounts.
KEY_PERMISSIONS = frozenset(CAPABILITIES) - {"users"}
# Which company-portal roles may use Sentinel, and what they become here. Every other portal role is refused.
SSO_ROLE_MAP = {"privacy": "admin", "dpo": "dpo", "admin": "admin"}  # privacy team and company admin: full engine; compliance officer (DPO): triage level
SSO_COOKIES = ("shop_session", "shop_admin")  # the portal's staff window and admin window sign-ins
_ITERATIONS = 120_000


def read_sso(token: str | None, secret: str) -> dict | None:
    """Validate a company-portal session token (base64(payload).hmac, same format the portal signs)."""
    if not token or not secret or "." not in token:
        return None
    body, _, sig = token.partition(".")
    want = base64.urlsafe_b64encode(hmac.new(secret.encode(), body.encode(), hashlib.sha256).digest()).decode().rstrip("=")
    if not hmac.compare_digest(sig, want):
        return None
    try:
        data = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
    except ValueError:
        return None
    role = SSO_ROLE_MAP.get(data.get("r"))
    if role is None or data.get("exp", 0) < time.time() or not data.get("u"):
        return None
    return {"user": str(data["u"]), "role": role}
MAX_FAILS = 5
LOCK_SECONDS = 60


def parse_users(spec: str) -> tuple[tuple[str, str, str], ...]:
    """Parse "alice:pw:admin,bob:pw2" (role defaults to admin) into (name, password, role) tuples."""
    out = []
    for entry in (e.strip() for e in spec.split(",")):
        if not entry or ":" not in entry:
            continue
        name, rest = entry.split(":", 1)
        role = "admin"
        for r in ROLES:
            if rest.endswith(":" + r):
                rest, role = rest[: -len(r) - 1], r
                break
        if name.strip() and rest:
            out.append((name.strip(), rest, role))
    return tuple(out)


@dataclass(frozen=True)
class Account:
    name: str
    role: str
    salt: bytes
    digest: bytes


def _hash(password: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, _ITERATIONS)


class Directory:
    """Holds the configured accounts (hashed in memory) and issues/validates session tokens."""

    def __init__(self, users: tuple[tuple[str, str, str], ...], secret: str = "", ttl_hours: float = 8):
        self.accounts: dict[str, Account] = {}
        for name, password, role in users:
            salt = secrets.token_bytes(16)
            self.accounts[name.lower()] = Account(name, role if role in ROLES else "viewer", salt, _hash(password, salt))
        self._secret = (secret or secrets.token_hex(32)).encode()
        self.ttl = int(ttl_hours * 3600)
        self._dummy = (secrets.token_bytes(16), _hash("x", b"0" * 16))
        self._fails: dict[str, tuple[int, float]] = {}

    @property
    def enabled(self) -> bool:
        return bool(self.accounts)

    # ------------------------------------------------------------------ throttling
    def locked_for(self, ident: str) -> int:
        n, until = self._fails.get(ident, (0, 0.0))
        return max(0, int(until - time.time())) if n >= MAX_FAILS else 0

    def _fail(self, ident: str) -> None:
        n, until = self._fails.get(ident, (0, 0.0))
        if n >= MAX_FAILS and until < time.time():
            n = 0
        n += 1
        self._fails[ident] = (n, time.time() + LOCK_SECONDS if n >= MAX_FAILS else 0.0)
        if len(self._fails) > 5000:
            self._fails.clear()

    # ------------------------------------------------------------------ login
    def verify(self, username: str, password: str, ident: str = "") -> Account | None:
        key = f"{ident}|{username.lower()}"
        acct = self.accounts.get(username.lower())
        salt, want = (acct.salt, acct.digest) if acct else self._dummy  # same cost for unknown users
        ok = hmac.compare_digest(_hash(password, salt), want) and acct is not None
        if not ok:
            self._fail(key)
            return None
        self._fails.pop(key, None)
        return acct

    # ------------------------------------------------------------------ sessions
    def issue(self, acct: Account) -> str:
        body = base64.urlsafe_b64encode(json.dumps({"u": acct.name, "r": acct.role, "e": int(time.time()) + self.ttl}).encode())
        sig = hmac.new(self._secret, body, hashlib.sha256).hexdigest()
        return f"{body.decode()}.{sig}"

    def read(self, token: str | None) -> dict | None:
        if not token or "." not in token:
            return None
        body, sig = token.rsplit(".", 1)
        if not hmac.compare_digest(hmac.new(self._secret, body.encode(), hashlib.sha256).hexdigest(), sig):
            return None
        try:
            data = json.loads(base64.urlsafe_b64decode(body.encode()))
        except (ValueError, json.JSONDecodeError):
            return None
        acct = self.accounts.get(str(data.get("u", "")).lower())
        if acct is None or data.get("e", 0) < time.time():
            return None
        return {"user": acct.name, "role": acct.role}
