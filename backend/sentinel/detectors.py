"""Context-aware PII detectors for Indian personal data.

Pattern matching alone produces a flood of false positives (any 10-digit order id looks
like a phone number). Each detector therefore validates structure (Verhoeff for Aadhaar,
PAN entity code, Luhn for cards) and weighs the surrounding words before reporting.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass

# ----------------------------------------------------------------------------- checksums
_D = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 2, 3, 4, 0, 6, 7, 8, 9, 5], [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
    [3, 4, 0, 1, 2, 8, 9, 5, 6, 7], [4, 0, 1, 2, 3, 9, 5, 6, 7, 8], [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2], [7, 6, 5, 9, 8, 2, 1, 0, 4, 3], [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
    [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
]
_P = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 5, 7, 6, 2, 8, 3, 0, 9, 4], [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
    [8, 9, 1, 6, 0, 4, 3, 5, 2, 7], [9, 4, 5, 3, 1, 2, 6, 8, 7, 0], [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5], [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
]
_INV = [0, 4, 3, 2, 1, 5, 6, 7, 8, 9]


def verhoeff_valid(number: str) -> bool:
    c = 0
    for i, ch in enumerate(reversed(number)):
        c = _D[c][_P[i % 8][int(ch)]]
    return c == 0


def verhoeff_check_digit(partial: str) -> str:
    """Check digit that makes `partial + digit` Verhoeff-valid (used by the simulator and tests)."""
    c = 0
    for i, ch in enumerate(reversed(partial)):
        c = _D[c][_P[(i + 1) % 8][int(ch)]]
    return str(_INV[c])


def luhn_valid(number: str) -> bool:
    total, alt = 0, False
    for ch in reversed(number):
        d = int(ch)
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return total % 10 == 0


# ----------------------------------------------------------------------------- patterns
_AADHAAR = re.compile(r"(?<!\d)[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}(?!\d)")
_PAN = re.compile(r"(?<![A-Za-z0-9])[A-Za-z]{5}\d{4}[A-Za-z](?![A-Za-z0-9])")
_PAN_ENTITY = set("ABCFGHLJPT")  # 4th character: entity type per the Income Tax Dept scheme
_CARD = re.compile(r"(?<!\d)\d(?:[ -]?\d){12,18}(?!\d)")
_EMAIL = re.compile(r"(?<![\w.+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")
_MOBILE = re.compile(r"(?<!\d)(?:(?:\+|00)?91[ -]?|0)?[6-9]\d{4}[ -]?\d{5}(?!\d)")

_POS_PHONE = re.compile(r"(phone|mobile|mob|contact|tel|msisdn|whatsapp|cell)", re.I)
_POS_AADHAAR = re.compile(r"(aadhaar|aadhar|uidai|uid)", re.I)
_POS_PAN = re.compile(r"\bpan\b|pan[_ ]?(no|number|card)", re.I)
_POS_CARD = re.compile(r"(card|visa|master|rupay|amex|cc[_ ]?num)", re.I)
# Words that mean "this long number is some other identifier".
_NEG = re.compile(
    r"(?<![a-z])(order|txn|transaction|ref|reference|invoice|trace|request|req|ticket|id|ts|timestamp|epoch|amount|sku|awb)"
    r"[_\w]{0,6}(?:\s*[:=#-]\s*[A-Za-z]{0,4})?\s*$",
    re.I,
)

_IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.]*\d)")
_IPV6 = re.compile(r"(?<![\w:.])(?=[0-9A-Fa-f:]*:[0-9A-Fa-f:]*:)[0-9A-Fa-f:]{3,39}(?![\w:.])")
_POS_IP = re.compile(r"(?<![a-z])(ip|ips|addr|address|client|remote|src|source|user|host|from|by)\W{0,3}$", re.I)
_NEG_IP = re.compile(r"(?<![a-z])(v|ver|version|release|build|rev)\W{0,2}$", re.I)

_PRIORITY = {"aadhaar": 0, "card": 1, "pan": 2, "email": 3, "ip": 4, "mobile": 5}


@dataclass(frozen=True)
class Finding:
    type: str
    start: int
    end: int
    masked: str
    confidence: float


def mask_value(kind: str, value: str) -> str:
    """Mask a detected value for display; the raw value is never persisted or returned."""
    if kind == "email":
        local, _, domain = value.partition("@")
        return (local[:1] + "***@" + domain) if local else "***@" + domain
    if kind == "ip":
        return "X.X.X." + value.split(".")[-1] if "." in value else "X:X:" + value.split(":")[-1]
    keep = {"aadhaar": 4, "card": 4, "pan": 2, "mobile": 4}.get(kind, 2)
    alnum = [c for c in value if c.isalnum()]
    if len(alnum) <= keep:
        return "X" * len(alnum)
    return "X" * (len(alnum) - keep) + "".join(alnum[-keep:])


def _window(text: str, start: int, size: int = 28) -> str:
    return text[max(0, start - size):start]


def _score(window: str, positive: re.Pattern, base: float, boosted: float, lowered: float) -> float:
    if positive.search(window):
        return boosted
    if _NEG.search(window):
        return lowered
    return base


def scan_text(text: str) -> list[Finding]:
    """Find PII in free text. Returns non-overlapping findings, highest-priority type wins."""
    if not text:
        return []
    cands: list[Finding] = []

    for m in _AADHAAR.finditer(text):
        digits = re.sub(r"\D", "", m.group())
        if len(digits) == 12 and verhoeff_valid(digits):
            conf = _score(_window(text, m.start()), _POS_AADHAAR, 0.8, 0.99, 0.3)
            cands.append(Finding("aadhaar", m.start(), m.end(), mask_value("aadhaar", m.group()), conf))

    for m in _CARD.finditer(text):
        digits = re.sub(r"\D", "", m.group())
        if 13 <= len(digits) <= 19 and luhn_valid(digits):
            conf = _score(_window(text, m.start()), _POS_CARD, 0.85, 0.99, 0.4)
            cands.append(Finding("card", m.start(), m.end(), mask_value("card", m.group()), conf))

    for m in _PAN.finditer(text):
        v = m.group().upper()
        if v[3] in _PAN_ENTITY:
            conf = _score(_window(text, m.start()), _POS_PAN, 0.9, 0.99, 0.5)
            cands.append(Finding("pan", m.start(), m.end(), mask_value("pan", v), conf))

    for m in _EMAIL.finditer(text):
        cands.append(Finding("email", m.start(), m.end(), mask_value("email", m.group()), 0.95))

    for pattern, kind_base in ((_IPV4, 0.6), (_IPV6, 0.85)):
        for m in pattern.finditer(text):
            try:
                ip = ipaddress.ip_address(m.group())
            except ValueError:
                continue
            if not ip.is_global:  # private, loopback, documentation and reserved ranges are not user addresses
                continue
            w = _window(text, m.start())
            conf = 0.97 if _POS_IP.search(w) else 0.3 if _NEG_IP.search(w) else kind_base
            cands.append(Finding("ip", m.start(), m.end(), mask_value("ip", m.group()), conf))

    for m in _MOBILE.finditer(text):
        raw = m.group()
        if len(re.sub(r"\D", "", raw)) > 10:  # carries a +91 / 91 / 0 trunk prefix
            conf = 0.92
            if _NEG.search(_window(text, m.start())) and not _POS_PHONE.search(_window(text, m.start())):
                conf = 0.4
        else:
            conf = _score(_window(text, m.start()), _POS_PHONE, 0.6, 0.97, 0.3)
        cands.append(Finding("mobile", m.start(), m.end(), mask_value("mobile", raw), conf))

    cands.sort(key=lambda f: (_PRIORITY[f.type], -f.confidence, f.start))
    taken: list[Finding] = []
    for f in cands:
        if not any(f.start < t.end and t.start < f.end for t in taken):
            taken.append(f)
    return sorted(taken, key=lambda f: f.start)


def aadhaar_candidates(text: str) -> tuple[int, int]:
    """(12-digit Aadhaar-shaped numbers seen, how many pass the Verhoeff checksum). The rest are lookalikes."""
    total = valid = 0
    for m in _AADHAAR.finditer(text or ""):
        digits = re.sub(r"\D", "", m.group())
        if len(digits) == 12:
            total += 1
            valid += verhoeff_valid(digits)
    return total, valid


def redact(text: str, findings: list[Finding], min_confidence: float = 0.5) -> str:
    out = text
    for f in sorted(findings, key=lambda f: f.start, reverse=True):
        if f.confidence >= min_confidence:
            out = out[: f.start] + f"[REDACTED:{f.type.upper()}]" + out[f.end:]
    return out
