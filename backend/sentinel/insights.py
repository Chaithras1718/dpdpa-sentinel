"""Derived views for the dashboard: compliance health by DPDPA section, overall grade, Aadhaar vault."""
from __future__ import annotations

import re
from typing import Any

# (key, label). Only sections that at least one rule can raise are listed.
SECTIONS: tuple[tuple[str, str], ...] = (
    ("4", "§4 Lawful purpose"),
    ("5", "§5 Notice"),
    ("6", "§6 Consent & purpose"),
    ("8(2)", "§8(2) Processors"),
    ("8(5)", "§8(5) Safeguards"),
    ("8(7)", "§8(7) Retention & erasure"),
    ("9", "§9 Children"),
    ("16", "§16 Transfers"),
)
_KEYS = {k for k, _ in SECTIONS}
_NUM = re.compile(r"(\d+)(?:\((\d+)\))?")


def sections_in(clause: str) -> set[str]:
    """Which dashboard sections a clause string touches: 'DPDPA Sec. 8(7) & 12(3)' -> {'8(7)'}."""
    found: set[str] = set()
    for num, sub in _NUM.findall(clause.replace("DPDPA", "").replace("Sec.", "")):
        key = f"8({sub})" if num == "8" and sub else "8(7)" if num == "12" else num
        if key in _KEYS:
            found.add(key)
    return found


def section_health(issues: list[dict], penalty: dict[str, int]) -> list[dict[str, Any]]:
    """Each section starts at 100 and loses points for every unresolved issue that cites it."""
    lost = {k: 0 for k in _KEYS}
    open_n = {k: 0 for k in _KEYS}
    for i in issues:
        if i["status"] == "resolved":
            continue
        for key in sections_in(i["clause"]):
            lost[key] += penalty.get(i["risk_level"], 0)
            open_n[key] += 1
    return [{"key": k, "label": label, "score": max(0, 100 - lost[k]), "open_issues": open_n[k]} for k, label in SECTIONS]


def grade(avg: float) -> dict[str, str]:
    letter = "A" if avg > 90 else "B" if avg > 80 else "C" if avg > 68 else "D" if avg > 55 else "F"
    note = {"A": "looking healthy", "B": "minor gaps to close", "C": "a little drift, keep an eye out",
            "D": "needs attention soon", "F": "act now"}[letter]
    return {"letter": letter, "note": note}


def build_insights(store, cfg, viewers: int) -> dict[str, Any]:
    sections = section_health(store.issues(limit=1000), cfg.service_penalty)
    avg = sum(s["score"] for s in sections) / len(sections)
    seen, real = store.counter("aadhaar_candidates"), store.counter("aadhaar_valid")
    last = store.latest_violation("PII-LOG-001")
    return {
        "grade": {**grade(avg), "average": round(avg)},
        "sections": sections,
        "vault": {"candidates": seen, "valid": real, "lookalikes": max(0, seen - real),
                  "last_masked": (last["evidence"][0] if last and last.get("evidence") else None),
                  "last_ts": last["ts"] if last else None},
        "viewers": viewers,
    }
