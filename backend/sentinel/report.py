"""Audit-ready compliance report (JSON and Markdown) for a Data Protection Officer."""
from __future__ import annotations

import time
from datetime import datetime, timezone
from typing import Any

from .config import Config
from .store import Store

DISCLAIMER = (
    "Automated technical findings mapped to the DPDP Act, 2023 for operator guidance. "
    "This is not legal advice; verify clause references against the official Gazette text."
)


def build_report(store: Store, cfg: Config) -> dict[str, Any]:
    stats = store.stats(cfg.service_penalty)
    issues = store.issues()
    open_issues = [i for i in issues if i["status"] != "resolved"]
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "generated_epoch": time.time(),
        "disclaimer": DISCLAIMER,
        "summary": {k: stats[k] for k in ("total", "compliant", "violations", "compliance_rate",
                                         "open_issues", "overall_score", "by_risk", "by_pillar")},
        "by_clause": stats["by_clause"],
        "services": stats["services"],
        "issues": [
            {k: i[k] for k in ("fingerprint", "service", "rule_id", "pillar", "title", "clause", "risk_level",
                               "score", "first_seen", "last_seen", "count", "status")}
            | {"remediation": i["detail"].get("remediation", ""), "penalty_ref": i["detail"].get("penalty_ref", ""),
               "evidence": i["detail"].get("evidence", [])}
            for i in issues
        ],
        "open_issue_count": len(open_issues),
    }


def report_markdown(rep: dict[str, Any]) -> str:
    s = rep["summary"]
    lines = [
        "# DPDPA Compliance Report",
        f"Generated: {rep['generated_at']}",
        "",
        f"> {rep['disclaimer']}",
        "",
        "## Summary",
        f"- Events evaluated: **{s['total']}** ({s['compliant']} compliant, {s['violations']} with violations)",
        f"- Compliance rate: **{s['compliance_rate']}%**; overall score **{s['overall_score']}/100**",
        f"- Open issues: **{rep['open_issue_count']}**",
        "",
        "## Services",
        "| Service | Score | Open issues | Events |",
        "|---|---|---|---|",
        *[f"| {x['service']} | {x['score']} | {x['open_issues']} | {x['events']} |" for x in rep["services"]],
        "",
        "## Violations by clause",
        *[f"- {c['clause']}: {c['count']}" for c in rep["by_clause"]],
        "",
        "## Issues",
    ]
    for i in rep["issues"]:
        lines += [
            f"### [{i['risk_level'].upper()}] {i['rule_id']} - {i['title']}",
            f"- Service: `{i['service']}`  |  Clause: {i['clause']}  |  Status: {i['status']}  |  Seen: {i['count']}x",
            f"- Exposure: {i['penalty_ref']}",
            f"- Evidence (masked): {', '.join(i['evidence']) or '-'}",
            f"- Remediation: {i['remediation']}",
            "",
        ]
    return "\n".join(lines)
