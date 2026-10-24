"""Stateless text scanner behind the dashboard's "Scanner" tab: paste a line or upload a file, get masked findings.

Nothing here is stored or sent to the live feed. Findings carry masked values and character positions, so the
browser can show the user's own text with sensitive values replaced, and never needs the raw values echoed back.
"""
from __future__ import annotations

from typing import Any

from .detectors import aadhaar_candidates, scan_text
from .engine import Engine, render

MAX_CHARS = 2_000_000
MAX_LINES = 50_000
MAX_FINDINGS = 500
_SEV_ORDER = ("critical", "high", "medium", "low")


def scan_report(engine: Engine, text: str) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    flagged: set[int] = set()
    by_type: dict[str, int] = {}
    severity = {s: 0 for s in _SEV_ORDER}
    cand = real = 0
    lines = text.splitlines()
    for no, line in enumerate(lines, 1):
        seen, ok = aadhaar_candidates(line)
        cand, real = cand + seen, real + ok
        for f in scan_text(line):
            if f.confidence < 0.5:
                continue
            rule = engine.rule_for_pii(f.type)
            sev = rule.severity if rule else "medium"
            flagged.add(no)
            by_type[f.type] = by_type.get(f.type, 0) + 1
            severity[sev] += 1
            if len(findings) < MAX_FINDINGS:
                findings.append({"line": no, "type": f.type, "masked": f.masked, "start": f.start, "end": f.end,
                                 "confidence": round(f.confidence, 2), "severity": sev,
                                 "rule_id": rule.id if rule else None, "clause": rule.clause if rule else None})
    fixes = []
    for t in sorted(by_type):
        rule = engine.rule_for_pii(t)
        if rule:
            fixes.append({"type": t, "rule_id": rule.id, "clause": rule.clause, "title": rule.title,
                          "remediation": render(rule.remediation, {"masked": "a masked value"}), "snippet": rule.snippet})
    return {"lines": len(lines), "flagged_lines": len(flagged), "total_findings": sum(by_type.values()),
            "by_type": by_type, "severity": severity, "findings": findings,
            "truncated": sum(by_type.values()) > MAX_FINDINGS,
            "aadhaar": {"candidates": cand, "valid": real, "lookalikes": max(0, cand - real)}, "fixes": fixes}
