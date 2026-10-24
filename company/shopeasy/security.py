"""Staff authentication: salted password hashes, signed session cookies, login throttling."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import time

ROLES = ("admin", "support", "finance", "dpo", "privacy", "pending")
COOKIE = "shop_session"          # the staff window
ADMIN_COOKIE = "shop_admin"      # the admin window: a separate sign-in, so the two windows never share a session
_ITER = 120_000

# Demo staff accounts for LOCAL use only. Override with SHOP_STAFF="user:password:role:Full Name,..." .
DEMO_STAFF = (
    ("admin", "100100", "admin", "Anita Admin"),
    ("support", "200200", "support", "Sunil Support"),
    ("finance", "300300", "finance", "Farah Finance"),
    ("dpo", "400400", "dpo", "Divya DPO"),
    ("privacy", "500500", "privacy", "Priya Privacy"),
)

# Earlier demo passwords. A stored account still using one is upgraded to the current demo password at startup.
LEGACY_DEMO_PASSWORDS = {"admin": "ShopAdmin@2026", "support": "Support@2026", "finance": "Finance@2026",
                         "dpo": "Privacy@2026", "privacy": "DataPrivacy@2026"}


# DEMO ONLY: usernames of the data management team, who may sign in as admin with ANY non-empty password.
# Everyone else needs a real account. Override with SHOP_DATA_TEAM="a,b,c"; set it to "-" to switch this off.
DEFAULT_DATA_TEAM = ("datateam", "data.admin", "datamanagement")


def open_login() -> bool:
    """DEMO ONLY: SHOP_OPEN_LOGIN=1 lets any existing account in with any password. Off unless explicitly switched on."""
    return os.environ.get("SHOP_OPEN_LOGIN", "0").lower() in ("1", "true", "yes")


def data_team() -> set[str]:
    spec = os.environ.get("SHOP_DATA_TEAM")
    if spec is None:
        return set(DEFAULT_DATA_TEAM)
    return {u.strip().lower() for u in spec.split(",") if u.strip() and u.strip() != "-"}


def hash_password(password: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, _ITER)


def parse_staff(spec: str) -> list[tuple[str, str, str, str]]:
    out = []
    for item in (spec or "").split(","):
        parts = item.strip().split(":")
        if len(parts) >= 3 and parts[0] and parts[1] and parts[2] in ROLES:
            out.append((parts[0], parts[1], parts[2], parts[3] if len(parts) > 3 else parts[0]))
    return out


def staff_rows(accounts) -> list[tuple[str, str, str, bytes, bytes]]:
    rows = []
    for username, password, role, full_name in accounts:
        salt = os.urandom(16)
        rows.append((username, full_name, role, salt, hash_password(password, salt)))
    return rows


class Sessions:
    """Signed, expiring session tokens: base64(payload).hmac. Nothing is stored server-side."""

    def __init__(self, secret: str, hours: float = 8):
        self._key = secret.encode()
        self.ttl = hours * 3600
        self._fails: dict[str, list[float]] = {}

    def _sig(self, body: bytes) -> str:
        return base64.urlsafe_b64encode(hmac.new(self._key, body, hashlib.sha256).digest()).decode().rstrip("=")

    def issue(self, user_id: int, username: str, role: str) -> str:
        body = base64.urlsafe_b64encode(json.dumps({"id": user_id, "u": username, "r": role,
                                                    "exp": int(time.time() + self.ttl)}).encode())
        return body.decode() + "." + self._sig(body)

    def read(self, token: str | None) -> dict | None:
        if not token or "." not in token:
            return None
        body, _, sig = token.partition(".")
        if not hmac.compare_digest(sig, self._sig(body.encode())):
            return None
        try:
            data = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
        except ValueError:
            return None
        return data if data.get("exp", 0) > time.time() and data.get("r") in ROLES else None

    # -- brute-force throttle: 5 failures within 5 minutes lock the identity for 60 seconds
    def locked_for(self, ident: str) -> int:
        recent = [t for t in self._fails.get(ident, []) if time.time() - t < 300]
        self._fails[ident] = recent
        if len(recent) >= 5:
            return max(1, int(60 - (time.time() - recent[-1])))
        return 0

    def fail(self, ident: str) -> None:
        self._fails.setdefault(ident, []).append(time.time())

    def clear(self, ident: str) -> None:
        self._fails.pop(ident, None)
