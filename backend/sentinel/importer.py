"""Turn files and pasted text from a desktop into telemetry events for the compliance engine.

Supported inputs: Sentinel event JSON / JSONL, plain log files and pasted text (one event per line),
CSV / TSV data exports (declared columns plus sampled cell values) and SQL DDL (CREATE TABLE).
Everything produced here goes through the same validation and rule engine as live traffic.
"""
from __future__ import annotations

import csv
import io
import json
import re
from pathlib import PurePath
from typing import Any

MAX_BYTES = 5_000_000
MAX_EVENTS = 2000
MAX_ROWS = 200
KINDS = ("auto", "events", "log", "csv", "sql")

_LEVEL = re.compile(r"\b(CRITICAL|FATAL|ERROR|WARN(?:ING)?|INFO|DEBUG|TRACE)\b", re.I)
_EXPIRY_COL = re.compile(r"(^|_)(expires?_?(at|on)?|expiry|ttl|retain_?until|retention\w*|delete_?after|purge_?(at|after))($|_)", re.I)
_RETENTION_NOTE = re.compile(r"retention\s*[:=]\s*([^\n,;)]+)", re.I)


def detect_kind(filename: str) -> str:
    ext = PurePath(filename or "").suffix.lower()
    if ext in (".json", ".jsonl", ".ndjson"):
        return "events"
    if ext in (".csv", ".tsv"):
        return "csv"
    if ext == ".sql":
        return "sql"
    return "log"


def default_service(filename: str) -> str:
    stem = re.sub(r"[^a-z0-9]+", "-", PurePath(filename or "pasted").stem.lower()).strip("-") or "pasted"
    return f"import-{stem}"[:100]


def _level(line: str) -> str | None:
    m = _LEVEL.search(line)
    if not m:
        return None
    lv = m.group(1).upper()
    return "WARN" if lv.startswith("WARN") else lv


def _log_events(text: str, service: str, env: str, notes: list[str]) -> list[dict]:
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    if len(lines) > MAX_EVENTS:
        notes.append(f"Only the first {MAX_EVENTS} of {len(lines)} lines were analysed.")
        lines = lines[:MAX_EVENTS]
    return [{"service": service, "env": env, "type": "log", "message": ln[:20000], "level": _level(ln), "sink": "file"}
            for ln in lines]


def _events_from_json(text: str, service: str, env: str, notes: list[str]) -> list[dict]:
    items: list[Any]
    try:
        doc = json.loads(text)
        items = doc if isinstance(doc, list) else (doc.get("events") if isinstance(doc, dict) and isinstance(doc.get("events"), list) else [doc])
    except json.JSONDecodeError:
        items = []
        for n, line in enumerate(text.splitlines(), 1):
            if not line.strip():
                continue
            try:
                items.append(json.loads(line))
            except json.JSONDecodeError:
                raise ValueError(f"line {n} is not valid JSON") from None
    out = []
    for it in items[:MAX_EVENTS]:
        if not isinstance(it, dict):
            out.append({"service": service, "env": env, "type": "log", "message": str(it)[:20000], "sink": "file"})
            continue
        ev = dict(it)
        ev.setdefault("service", service)
        ev.setdefault("env", env)
        if "type" not in ev:
            ev["type"] = "log" if ev.get("message") else "api_request" if ev.get("payload") or ev.get("fields") else "log"
            if ev["type"] == "log" and not ev.get("message") and not ev.get("context"):
                ev["context"] = {k: v for k, v in it.items() if isinstance(v, (str, int))}
        out.append(ev)
    if len(items) > MAX_EVENTS:
        notes.append(f"Only the first {MAX_EVENTS} of {len(items)} events were analysed.")
    return out


def _csv_events(text: str, filename: str, service: str, env: str, purpose: str | None,
                scan_values: bool, notes: list[str]) -> list[dict]:
    sample = text[:4096]
    try:
        dialect = csv.Sniffer().sniff(sample, delimiters=",;\t|")
    except csv.Error:
        dialect = csv.excel_tab if PurePath(filename).suffix.lower() == ".tsv" else csv.excel
    rows = list(csv.reader(io.StringIO(text), dialect))
    if not rows or not any(c.strip() for c in rows[0]):
        raise ValueError("the CSV file has no header row")
    header = [c.strip() for c in rows[0] if c.strip()]
    body = rows[1:]
    out: list[dict] = [{"service": service, "env": env, "type": "processing", "endpoint": PurePath(filename or "upload.csv").name,
                        "purpose": purpose, "fields": header[:500]}]
    if not purpose:
        notes.append("No processing purpose was declared, so the dataset is flagged as having no declared purpose.")
    if scan_values:
        if len(body) > MAX_ROWS:
            notes.append(f"Cell values were scanned for the first {MAX_ROWS} of {len(body)} rows.")
        for n, row in enumerate(body[:MAX_ROWS], 2):
            msg = f"row {n}: " + " ".join(f"{h}={v}" for h, v in zip(header, row) if v.strip())
            out.append({"service": service, "env": env, "type": "log", "message": msg[:20000], "sink": "file"})
    return out


def _split_top(body: str) -> list[str]:
    parts, depth, cur = [], 0, []
    for ch in body:
        depth += (ch == "(") - (ch == ")")
        if ch == "," and depth == 0:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    parts.append("".join(cur))
    return [p.strip() for p in parts if p.strip()]


def _sql_events(text: str, service: str, env: str, notes: list[str]) -> list[dict]:
    out = []
    pat = re.compile(r"create\s+table\s+(?:if\s+not\s+exists\s+)?([`\"\[\]\w.]+)\s*\(", re.I)
    for m in pat.finditer(text):
        table = re.sub(r"[`\"\[\]]", "", m.group(1))
        depth, end = 1, m.end()
        while end < len(text) and depth:
            depth += (text[end] == "(") - (text[end] == ")")
            end += 1
        raw = text[m.end(): end - 1]
        retention: Any = None
        note = _RETENTION_NOTE.search(raw) or _RETENTION_NOTE.search(text[max(0, m.start() - 200): m.start()])
        if note:
            retention = {"label": note.group(1).strip()}
        cols = []
        for part in _split_top(re.sub(r"--[^\n]*", "", raw)):
            toks = part.split()
            if not toks or toks[0].upper() in ("PRIMARY", "FOREIGN", "UNIQUE", "CONSTRAINT", "KEY", "INDEX", "CHECK"):
                continue
            name = re.sub(r"[`\"\[\]]", "", toks[0])
            col: dict[str, Any] = {"name": name, "type": toks[1] if len(toks) > 1 else None}
            if re.search(r"\bencrypt", part, re.I):
                col["encrypted"] = True
            if _EXPIRY_COL.search(name):
                col["retention"] = {"column": name}
            cols.append(col)
        if cols:
            out.append({"service": service, "env": env, "type": "schema", "table": table, "columns": cols,
                        **({"retention": retention} if retention else {})})
    if not out:
        raise ValueError("no CREATE TABLE statements were found in the SQL file")
    notes.append("Retention is recognised from a `-- retention: 90d` note or an expiry/ttl column; encryption from the word ENCRYPTED in a column definition.")
    return out


def build_events(filename: str, text: str, kind: str = "auto", service: str | None = None, env: str = "prod",
                 purpose: str | None = None, scan_values: bool = True) -> tuple[str, list[dict], list[str]]:
    """Returns (kind used, event dicts, human-readable notes). Raises ValueError for unusable input."""
    if kind not in KINDS:
        raise ValueError(f"kind must be one of {list(KINDS)}")
    if not text.strip():
        raise ValueError("the input is empty")
    kind = detect_kind(filename) if kind == "auto" else kind
    svc = (service or "").strip() or default_service(filename)
    notes: list[str] = []
    if kind == "events":
        events = _events_from_json(text, svc, env, notes)
    elif kind == "csv":
        events = _csv_events(text, filename, svc, env, purpose, scan_values, notes)
    elif kind == "sql":
        events = _sql_events(text, svc, env, notes)
    else:
        events = _log_events(text, svc, env, notes)
    return kind, events, notes
