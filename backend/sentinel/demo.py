"""Synthetic traffic generators for demos, the simulator CLI and tests. All data is fake."""
from __future__ import annotations

import random
import string
import time
import uuid
from typing import Callable

from .detectors import verhoeff_check_digit

NAMES = ["Asha", "Ravi", "Meera", "Kabir", "Sneha", "Arjun"]


def fake_aadhaar() -> str:
    base = str(random.randint(2, 9)) + "".join(random.choices(string.digits, k=10))
    return base + verhoeff_check_digit(base)


def fake_pan() -> str:
    up = string.ascii_uppercase
    return "".join(random.choices(up, k=3)) + random.choice("PCHFATBLJG") + random.choice(up) + \
        "".join(random.choices(string.digits, k=4)) + random.choice(up)


def fake_mobile() -> str:
    return str(random.randint(6, 9)) + "".join(random.choices(string.digits, k=9))


def fake_card() -> str:
    body = "4" + "".join(random.choices(string.digits, k=14))
    total = 0
    for i, ch in enumerate(reversed(body)):
        d = int(ch)
        if i % 2 == 0:
            d *= 2
            d = d - 9 if d > 9 else d
        total += d
    return body + str((10 - total % 10) % 10)


def _pid() -> str:
    return "user_" + uuid.uuid4().hex[:8]


# ------------------------------------------------------------------ clean traffic
def clean_signup() -> list[dict]:
    p = _pid()
    return [
        {"service": "signup-service", "type": "consent", "principal_id": p, "purpose": "newsletter", "action": "granted"},
        {"service": "signup-service", "type": "api_request", "endpoint": "/v1/newsletter", "purpose": "newsletter",
         "principal_id": p, "payload": {"name": random.choice(NAMES), "email": "x@example.com"}},
    ]


def clean_payment_log() -> list[dict]:
    return [{"service": "payment-service", "type": "log", "level": "INFO",
             "message": f"payment captured user_id={_pid()} phone=XXXXXX{random.randint(1000, 9999)} amount=499 order_id=ORD{random.randint(10**9, 10**10 - 1)}"}]


def clean_order() -> list[dict]:
    return [{"service": "order-service", "type": "api_request", "endpoint": "/v1/orders", "purpose": "order_fulfilment",
             "principal_id": _pid(), "payload": {"name": "Asha", "phone": "masked", "address": {"line1": "x", "city": "Delhi"}, "pincode": "110001", "items": [1]}}]


def clean_schema() -> list[dict]:
    return [{"service": "order-service", "type": "schema", "table": "orders", "retention": {"ttl_days": 365},
             "columns": [{"name": "order_id"}, {"name": "phone", "encrypted": True}, {"name": "address", "encrypted": True}]}]


def clean_erasure() -> list[dict]:
    return [{"service": "support-service", "type": "erasure", "principal_id": _pid(), "requested_at": time.time() - 3600,
             "stores": [{"name": "primary_db", "status": "cleared"}, {"name": "cache", "status": "cleared"},
                        {"name": "warehouse", "status": "cleared"}]}]


# ------------------------------------------------------------------ violations
def leak_pan_phone() -> list[dict]:
    return [{"service": "payment-service", "type": "log", "level": "ERROR",
             "message": f"charge failed for {fake_mobile()}, PAN {fake_pan()}"}]


def leak_aadhaar_debug() -> list[dict]:
    a = fake_aadhaar()
    return [{"service": "kyc-service", "type": "log", "level": "DEBUG", "sink": "third_party",
             "message": f"DEBUG verify payload aadhaar={a[:4]} {a[4:8]} {a[8:]}",
             "context": {"user_email": "ravi.k@example.com"}}]


def leak_card() -> list[dict]:
    return [{"service": "payment-service", "type": "log", "level": "ERROR",
             "message": f"gateway timeout card {fake_card()} amount=1299"}]


def purpose_creep() -> list[dict]:
    p = _pid()
    return [
        {"service": "signup-service", "type": "consent", "principal_id": p, "purpose": "newsletter", "action": "granted"},
        {"service": "signup-service", "type": "api_request", "endpoint": "/v1/newsletter", "purpose": "newsletter",
         "principal_id": p, "payload": {"name": "Meera", "email": "m@example.com", "aadhaar": fake_aadhaar(),
                                        "fingerprint": "<template>", "marital_status": "single"}},
    ]


def schema_no_retention() -> list[dict]:
    return [{"service": "order-service", "type": "schema", "table": "customers",
             "columns": [{"name": "customer_id"}, {"name": "phone"}, {"name": "email"},
                         {"name": "aadhaar_number", "encrypted": False}]}]


def erasure_residual() -> list[dict]:
    return [{"service": "support-service", "type": "erasure", "principal_id": _pid(), "requested_at": time.time() - 100 * 3600,
             "stores": [{"name": "primary_db", "status": "cleared"}, {"name": "cache", "status": "cleared"},
                        {"name": "analytics_warehouse", "status": "residual", "residual_records": random.randint(3, 40)},
                        {"name": "search_index", "status": "pending"}]}]


def consent_withdrawn() -> list[dict]:
    p = _pid()
    return [
        {"service": "signup-service", "type": "consent", "principal_id": p, "purpose": "newsletter", "action": "granted"},
        {"service": "signup-service", "type": "consent", "principal_id": p, "purpose": "newsletter", "action": "withdrawn"},
        {"service": "signup-service", "type": "api_request", "endpoint": "/v1/newsletter/send", "purpose": "newsletter",
         "principal_id": p, "payload": {"name": "Kabir", "email": "k@example.com"}},
    ]


def child_ads() -> list[dict]:
    p = _pid()
    return [
        {"service": "ads-service", "type": "consent", "principal_id": p, "purpose": "personalised_ads", "action": "granted"},
        {"service": "ads-service", "type": "api_request", "endpoint": "/v1/profile", "purpose": "personalised_ads",
         "principal_id": p, "principal_age": 13, "payload": {"device_id": "d1", "interests": ["games"]}},
    ]


def shadow_transfer() -> list[dict]:
    return [{"service": "ads-service", "type": "transfer", "destination": "https://collect.unvetted-tracker.io/v2",
             "destination_country": "XX", "categories": ["email", "device_id"]}]


def clean_db_write() -> list[dict]:
    return [{"service": "signup-service", "type": "db_write", "table": "customers", "operation": "insert",
             "purpose": "account_creation", "principal_id": _pid(), "columns": ["name", "email", "phone"]}]


def db_write_creep() -> list[dict]:
    """The INSERT stores more columns than the declared purpose allows (a database-layer purpose breach)."""
    return [{"service": "signup-service", "type": "db_write", "table": "customers", "operation": "insert",
             "purpose": "account_creation", "principal_id": _pid(), "columns": ["name", "email", "phone", "dob", "aadhaar", "marital_status"]}]


SCENARIOS: dict[str, tuple[str, str, Callable[[], list[dict]]]] = {
    "clean_signup": ("Clean newsletter signup", "good", clean_signup),
    "clean_payment_log": ("Clean masked payment log", "good", clean_payment_log),
    "clean_order": ("Clean order request", "good", clean_order),
    "clean_schema": ("Schema with retention + encryption", "good", clean_schema),
    "clean_erasure": ("Erasure cleared everywhere", "good", clean_erasure),
    "clean_db_write": ("Database write within its purpose", "good", clean_db_write),
    "leak_pan_phone": ("Dev logs PAN + phone in error", "bad", leak_pan_phone),
    "leak_aadhaar_debug": ("Aadhaar in debug log to 3rd party", "bad", leak_aadhaar_debug),
    "leak_card": ("Card number in gateway log", "bad", leak_card),
    "purpose_creep": ("Newsletter form collects Aadhaar", "bad", purpose_creep),
    "schema_no_retention": ("PII table without retention", "bad", schema_no_retention),
    "erasure_residual": ("Erasure missed analytics layer", "bad", erasure_residual),
    "consent_withdrawn": ("Processing after consent withdrawal", "bad", consent_withdrawn),
    "child_ads": ("Behavioural ads on a child", "bad", child_ads),
    "shadow_transfer": ("Data sent to unvetted tracker", "bad", shadow_transfer),
    "db_write_creep": ("Database write stores extra ID columns", "bad", db_write_creep),
}

_GOOD = [k for k, v in SCENARIOS.items() if v[1] == "good"]
_BAD = [k for k, v in SCENARIOS.items() if v[1] == "bad"]


def random_scenario(bad_ratio: float = 0.25) -> tuple[str, list[dict]]:
    name = random.choice(_BAD if random.random() < bad_ratio else _GOOD)
    return name, SCENARIOS[name][2]()
