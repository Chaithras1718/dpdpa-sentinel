"""Role-based access control: what each staff role may do, and which fields it may see.

Field visibility is enforced on the server, so the browser never receives data a role may not see.
The `support` and `finance` field lists deliberately match the purposes declared to Sentinel
(`support`, `payment_processing`), so correct role design shows up as compliant telemetry.
"""
from __future__ import annotations

import re

PERMISSIONS: dict[str, set[str]] = {
    "admin": {"sentinel", "customers", "orders", "payments", "registers", "users", "settings", "erasure_execute", "erasure_request",
              "newsletter", "demo", "overview"},
    "support": {"customers", "orders", "erasure_request", "overview"},
    "finance": {"customers", "orders", "payments", "overview"},
    "dpo": {"registers", "overview", "sentinel"},
    "privacy": {"overview", "registers", "sentinel"},
    "pending": set(),
}

ROLE_LABEL = {"admin": "Administrator", "support": "Support agent", "finance": "Finance", "dpo": "Compliance officer (DPO)",
              "privacy": "Data Privacy & Compliance Team", "pending": "Awaiting access"}


def can(role: str, permission: str) -> bool:
    return permission in PERMISSIONS.get(role, set())


def mask_email(email: str | None) -> str | None:
    if not email or "@" not in email:
        return email
    local, _, domain = email.partition("@")
    return local[:1] + "***@" + domain


def mask_phone(phone: str | None) -> str | None:
    return re.sub(r"\d(?=\d{4})", "X", phone) if phone else phone


def customer_view(row, role: str) -> dict:
    """The only place customer rows are shaped for staff."""
    base = {"id": row["id"], "name": row["name"], "created_at": row["created_at"]}
    if role == "admin":
        return {**base, "email": row["email"], "phone": row["phone"], "address": row["address"], "city": row["city"],
                "pincode": row["pincode"], "dob": row["dob"], "id_on_file": bool(row["aadhaar_token"]),
                "newsletter": bool(row["newsletter"]), "erased": bool(row["erased_at"])}
    if role == "support":
        return {**base, "email": row["email"], "phone": row["phone"]}
    if role == "finance":
        return {**base, "email": mask_email(row["email"])}
    return {"id": row["id"]}  # dpo: identifiers only; aggregates come from the registers


def customer_fields(role: str) -> list[str]:
    """Field names returned to this role, reported to Sentinel as what the request touched."""
    return {"admin": ["name", "email", "phone", "address", "city", "pincode", "dob"],
            "support": ["name", "email", "phone"], "finance": ["name", "email"]}.get(role, [])


def order_view(row, role: str) -> dict:
    base = {"id": row["id"], "status": row["status"], "created_at": row["created_at"]}
    if role in ("admin", "finance"):
        base.update(customer_id=row["customer_id"], total=row["total"], payment_ref=row["payment_ref"])
    if role == "admin":
        base.update(ship_address=row["ship_address"], ship_pincode=row["ship_pincode"])
    return base
