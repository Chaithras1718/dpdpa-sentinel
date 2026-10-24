"""Compliance engine: maps events to rule violations, scores risk, proposes remediation.

Rules live in config/rules.yaml. Each rule names a `kind`; the evaluators below are the
only code involved, so new rules of an existing kind are pure configuration.
"""
from __future__ import annotations

import hashlib
import re
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from .config import Config, Rule
from .detectors import redact, scan_text
from .models import Event, to_epoch

LEVELS = ("low", "medium", "high", "critical")
_ACTION_RANK = {"alert": 1, "redact": 2, "block": 3}


@dataclass
class EvalContext:
    cfg: Config
    consent_state: Callable[[str, str], str | None]
    now: Callable[[], float] = time.time


@dataclass
class Result:
    event_id: str
    service: str
    type: str
    status: str
    score: int
    risk_level: str
    action: str
    violations: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "event_id": self.event_id,
            "service": self.service,
            "type": self.type,
            "status": self.status,
            "score": self.score,
            "risk_level": self.risk_level,
            "action": self.action,
            "violations": self.violations,
        }


# ------------------------------------------------------------------------------ evaluators
# Each returns None (no violation) or a dict: evidence[], classes[], vars{}, scope, detail.

def _ev_pii_text(ev: Event, rule: Rule, ctx: EvalContext):
    wanted = set(rule.params.get("pii_types", []))
    min_conf = float(rule.params.get("min_confidence", 0.5))
    texts = [ev.message] if ev.message else []
    for k, v in (ev.context or {}).items():
        if isinstance(v, (str, int)):
            texts.append(f"{k}: {v}")
    found: dict[str, Any] = {}
    for t in texts:
        for f in scan_text(t):
            if f.type in wanted and f.confidence >= min_conf:
                found[f"{f.type}: {f.masked}"] = f
    if not found:
        return None
    first = next(iter(found.values()))
    return {
        "evidence": list(found),
        "classes": sorted({f.type for f in found.values()}),
        "vars": {"masked": first.masked},
        "scope": "",
    }


def _ev_purpose_excess(ev: Event, rule: Rule, ctx: EvalContext):
    purpose = ctx.cfg.purposes.get(ev.purpose or "")
    if purpose is None:
        return None  # handled by purpose_registry
    sensitive_only = bool(rule.params.get("sensitive_only", False))
    extras = []
    for path in ev.collected_fields():
        if ctx.cfg.covered(path, purpose.allowed):
            continue
        if ctx.cfg.is_sensitive(path) == sensitive_only:
            extras.append(path)
    if not extras:
        return None
    classes = [c for c in (ctx.cfg.classify(p) for p in extras) if c]
    return {
        "evidence": [f"{p} ({ctx.cfg.classify(p) or 'unclassified'})" for p in extras],
        "classes": classes,
        "vars": {"fields": ", ".join(extras), "purpose": purpose.name, "endpoint": ev.endpoint or "this endpoint"},
        "scope": ev.endpoint or "",
    }


def _ev_purpose_registry(ev: Event, rule: Rule, ctx: EvalContext):
    cfg = ctx.cfg
    if not ev.purpose:
        detail = "No purpose was declared for this processing"
    elif ev.purpose not in cfg.purposes:
        detail = f"Purpose '{ev.purpose}' is not in the purpose registry"
    elif ev.service in cfg.services and ev.purpose not in cfg.services[ev.service]:
        detail = f"Service '{ev.service}' is not declared to run purpose '{ev.purpose}'"
    else:
        return None
    return {"evidence": [detail], "classes": [], "vars": {"detail": detail, "purpose": ev.purpose or "-"},
            "scope": ev.purpose or "", "detail": detail}


def _ev_consent_check(ev: Event, rule: Rule, ctx: EvalContext):
    purpose = ctx.cfg.purposes.get(ev.purpose or "")
    if not ev.principal_id or purpose is None or not purpose.requires_consent:
        return None
    state = ctx.consent_state(ev.principal_id, purpose.name)
    want = rule.params.get("state")
    if want == "missing" and state is None:
        evidence = f"no consent record for purpose '{purpose.name}'"
    elif want == "withdrawn" and state == "withdrawn":
        evidence = f"consent for purpose '{purpose.name}' was withdrawn"
    else:
        return None
    return {"evidence": [evidence], "classes": [], "vars": {"purpose": purpose.name}, "scope": purpose.name}


def _ev_child_consent(ev: Event, rule: Rule, ctx: EvalContext):
    if not ev.is_minor() or ev.parental_consent:
        return None
    detail = f"age {ev.principal_age}" if ev.principal_age is not None else "flagged as child"
    return {"evidence": [f"minor ({detail}), parental_consent not verified"], "classes": ["child"],
            "vars": {"detail": detail}, "scope": ev.purpose or "", "child": True}


def _ev_child_behavioural(ev: Event, rule: Rule, ctx: EvalContext):
    purpose = ctx.cfg.purposes.get(ev.purpose or "")
    if not ev.is_minor() or purpose is None or not purpose.behavioural:
        return None
    return {"evidence": [f"behavioural purpose '{purpose.name}' applied to a minor"], "classes": ["child"],
            "vars": {"purpose": purpose.name}, "scope": purpose.name, "child": True}


def _pii_columns(ev: Event, ctx: EvalContext):
    cols = []
    for c in ev.columns or []:
        cls = ctx.cfg.classify(c.name)
        if c.pii or cls in (ctx.cfg.sensitive_classes | {"contact", "demographic", "location"}):
            cols.append((c, cls))
    return cols


def _ev_schema_retention(ev: Event, rule: Rule, ctx: EvalContext):
    cols = _pii_columns(ev, ctx)
    if not cols:
        return None
    if ev.retention or any(c.retention for c in ev.columns or []):
        return None
    names = [c.name for c, _ in cols]
    return {"evidence": [f"{c.name} ({cls or 'pii'})" for c, cls in cols], "classes": [cls for _, cls in cols if cls],
            "vars": {"table": ev.table or "table", "fields": ", ".join(names)}, "scope": ev.table or ""}


def _ev_schema_encryption(ev: Event, rule: Rule, ctx: EvalContext):
    wanted = set(rule.params.get("classes", []))
    bad = [(c, ctx.cfg.classify(c.name)) for c in ev.columns or []
           if c.encrypted is False and ctx.cfg.classify(c.name) in wanted]
    if not bad:
        return None
    return {"evidence": [f"{c.name} ({cls}) is plaintext" for c, cls in bad], "classes": [cls for _, cls in bad],
            "vars": {"table": ev.table or "table", "fields": ", ".join(c.name for c, _ in bad)},
            "scope": ev.table or ""}


def _residual(ev: Event):
    return [s for s in ev.stores or [] if s.status != "cleared"]


def _ev_erasure_incomplete(ev: Event, rule: Rule, ctx: EvalContext):
    bad = _residual(ev)
    if not bad:
        return None
    evidence = [
        f"{s.name}: {s.status}" + (f" ({s.residual_records} residual records)" if s.residual_records else "")
        for s in bad
    ]
    return {"evidence": evidence, "classes": [], "vars": {"stores": ", ".join(s.name for s in bad)}, "scope": ""}


def _ev_erasure_sla(ev: Event, rule: Rule, ctx: EvalContext):
    bad = _residual(ev)
    requested = to_epoch(ev.requested_at)
    if not bad or requested is None:
        return None
    age_h = (ctx.now() - requested) / 3600
    if age_h <= ctx.cfg.erasure_sla_hours:
        return None
    detail = f"{age_h:.0f}h (SLA {ctx.cfg.erasure_sla_hours:.0f}h)"
    return {"evidence": [f"open for {detail}"], "classes": [], "vars": {"detail": detail,
            "stores": ", ".join(s.name for s in bad)}, "scope": "", "detail": detail}


def _ev_transfer_unapproved(ev: Event, rule: Rule, ctx: EvalContext):
    if ctx.cfg.is_approved_destination(ev.destination):
        return None
    detail = f"'{ev.destination or 'unknown destination'}' has no processor contract on file"
    return {"evidence": [detail], "classes": [c for c in (ctx.cfg.classify(x) for x in ev.categories or []) if c],
            "vars": {"detail": detail}, "scope": (ev.destination or "")[:80], "detail": detail}


def _ev_transfer_restricted(ev: Event, rule: Rule, ctx: EvalContext):
    cc = (ev.destination_country or "").upper()
    if not cc or cc not in ctx.cfg.restricted_countries:
        return None
    detail = f"destination country {cc} is on the restricted list"
    return {"evidence": [detail], "classes": [], "vars": {"detail": detail}, "scope": cc, "detail": detail}


def _ev_model_suspect(ev: Event, rule: Rule, ctx: EvalContext):
    p = ev._ml_score
    if p is None or p < float(rule.params.get("threshold", 0.9)):
        return None
    detail = f"model score {p:.2f}"
    return {"evidence": [detail], "classes": [], "vars": {"detail": detail}, "scope": "", "detail": detail}


def _ev_drift_alert(ev: Event, rule: Rule, ctx: EvalContext):
    c = ev.context or {}
    try:
        frac, base, window = float(c["fraction"]), float(c["baseline"]), int(c["window"])
    except (KeyError, TypeError, ValueError):
        return None
    detail = f"{frac:.0%} of the last {window} events vs learned baseline {base:.0%}"
    return {"evidence": [detail], "classes": [], "vars": {"detail": detail}, "scope": "", "detail": detail}


EVALUATORS: dict[str, Callable[[Event, Rule, EvalContext], dict | None]] = {
    "model_suspect": _ev_model_suspect,
    "drift_alert": _ev_drift_alert,
    "pii_text": _ev_pii_text,
    "purpose_excess": _ev_purpose_excess,
    "purpose_registry": _ev_purpose_registry,
    "consent_check": _ev_consent_check,
    "child_consent": _ev_child_consent,
    "child_behavioural": _ev_child_behavioural,
    "schema_retention": _ev_schema_retention,
    "schema_encryption": _ev_schema_encryption,
    "erasure_incomplete": _ev_erasure_incomplete,
    "erasure_sla": _ev_erasure_sla,
    "transfer_unapproved": _ev_transfer_unapproved,
    "transfer_restricted": _ev_transfer_restricted,
}

_TOKEN = re.compile(r"\{(\w+)\}")


def render(template: str, values: dict[str, Any]) -> str:
    """Substitute {name} placeholders that we know; leave all other braces (code, regex) untouched."""
    return _TOKEN.sub(lambda m: str(values[m.group(1)]) if m.group(1) in values else m.group(0), template)


# ------------------------------------------------------------------------------ engine
class Engine:
    def __init__(self, cfg: Config, consent_state: Callable[[str, str], str | None], now: Callable[[], float] = time.time):
        self.cfg = cfg
        self.ctx = EvalContext(cfg, consent_state, now)
        self.disabled: set[str] = set()  # rule ids an administrator has switched off

    def rule_for_pii(self, pii_type: str) -> Rule | None:
        """The log-leak rule that covers a detected PII type (used by the scanner for clause and fix text)."""
        return next((r for r in self.cfg.rules if r.kind == "pii_text" and pii_type in r.params.get("pii_types", [])), None)

    def schema_facts(self, ev: Event) -> dict[str, Any]:
        """What a schema event says about a table: PII columns, retention label, plaintext sensitive columns."""
        cols = _pii_columns(ev, self.ctx)
        wanted = self.cfg.sensitive_classes
        return {
            "pii_columns": [c.name for c, _ in cols],
            "retention": bool(ev.retention or any(c.retention for c in ev.columns or [])),
            "plaintext_sensitive": [c.name for c in ev.columns or []
                                    if c.encrypted is False and self.cfg.classify(c.name) in wanted],
        }

    # -- scoring
    def level_for(self, score: int) -> str:
        t = self.cfg.risk["level_thresholds"]
        if score >= t["critical"]:
            return "critical"
        if score >= t["high"]:
            return "high"
        if score >= t["medium"]:
            return "medium"
        return "low"

    def score(self, rule: Rule, ev: Event, hit: dict) -> int:
        r = self.cfg.risk
        pts = float(r["severity_points"][rule.severity])
        classes = set(hit.get("classes") or [])
        if classes & (self.cfg.sensitive_classes | {"card"}):
            pts += r.get("sensitive_class_bonus", 8)
        extra = max(0, len(hit.get("evidence") or []) - 1)
        pts += min(r.get("volume_bonus_cap", 10), extra * r.get("volume_bonus_per_extra", 2))
        if (ev.sink or "") in self.cfg.external_sinks:
            pts += r.get("external_sink_bonus", 10)
        if hit.get("child"):
            pts += r.get("child_bonus", 10)
        pts *= r["env_multiplier"].get(ev.env, 1.0)
        return max(1, min(100, int(round(pts))))

    # -- evaluation
    def evaluate(self, ev: Event) -> Result:
        violations: list[dict[str, Any]] = []
        for rule in self.cfg.rules:
            if ev.type not in rule.applies_to or rule.id in self.disabled:
                continue
            if rule.params.get("skip_if_pii") and any(v["rule_id"].startswith("PII-") for v in violations):
                continue  # a concrete detector already explains this event
            hit = EVALUATORS[rule.kind](ev, rule, self.ctx)
            if not hit:
                continue
            score = self.score(rule, ev, hit)
            values = {"service": ev.service, "table": ev.table or "", "endpoint": ev.endpoint or "", "purpose": ev.purpose or "",
                      "masked": "", "fields": "", "stores": "", "detail": "", **hit.get("vars", {})}
            violations.append({
                "rule_id": rule.id,
                "pillar": rule.pillar,
                "title": rule.title,
                "severity": rule.severity,
                "risk_level": self.level_for(score),
                "score": score,
                "clause": rule.clause,
                "clause_text": rule.clause_text,
                "penalty_ref": rule.penalty_ref,
                "evidence": hit["evidence"],
                "remediation": render(rule.remediation, values),
                "snippet": render(rule.snippet, values),
                "action": rule.action,
                "fingerprint": hashlib.sha1(f"{ev.service}|{rule.id}|{hit.get('scope', '')}".encode()).hexdigest()[:16],
            })
        top = max((v["score"] for v in violations), default=0)
        action = max((v["action"] for v in violations), key=lambda a: _ACTION_RANK[a], default="allow")
        return Result(
            event_id=ev.id or "",
            service=ev.service,
            type=ev.type,
            status="violation" if violations else "compliant",
            score=top,
            risk_level=self.level_for(top) if violations else "none",
            action=action,
            violations=violations,
        )

    # -- inline enforcement helper (used by /v1/inspect)
    def sanitize(self, ev: Event) -> dict[str, Any]:
        out: dict[str, Any] = {}
        if ev.type == "log":
            out["message"] = redact(ev.message or "", scan_text(ev.message or "")) if ev.message else None
            if ev.context:
                out["context"] = {k: _redact_value(k, v) for k, v in ev.context.items()}
        purpose = self.cfg.purposes.get(ev.purpose or "")
        if ev.payload is not None and purpose is not None:
            kept, removed = strip_payload(ev.payload, purpose.allowed)
            out["payload"] = kept
            out["removed_fields"] = removed
        elif ev.fields is not None and purpose is not None:
            out["fields"] = [f for f in ev.fields if self.cfg.covered(f, purpose.allowed)]
            out["removed_fields"] = [f for f in ev.fields if not self.cfg.covered(f, purpose.allowed)]
        return out


def _redact_value(key: str, value: Any) -> Any:
    if not isinstance(value, (str, int)):
        return value
    text = f"{key}: {value}"
    findings = scan_text(text)
    if not any(f.confidence >= 0.5 for f in findings):
        return value
    prefix = len(f"{key}: ")
    shifted = [type(f)(f.type, f.start - prefix, f.end - prefix, f.masked, f.confidence) for f in findings if f.start >= prefix]
    return redact(str(value), shifted)


def strip_payload(payload: dict, allowed: frozenset[str], prefix: str = "") -> tuple[dict, list[str]]:
    """Drop every key whose path (or parent path) is not allowed by the purpose."""
    kept: dict[str, Any] = {}
    removed: list[str] = []
    for k, v in payload.items():
        path = f"{prefix}.{k}" if prefix else str(k)
        if Config.covered(path, allowed):
            kept[k] = v
        elif isinstance(v, dict):
            sub, sub_removed = strip_payload(v, allowed, path)
            removed.extend(sub_removed)
            if sub:
                kept[k] = sub
        else:
            removed.append(path)
    return kept, removed
