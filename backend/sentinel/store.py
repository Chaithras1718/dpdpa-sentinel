"""SQLite persistence for evaluated events, de-duplicated issues and consent state.

The store only ever receives redacted summaries and masked evidence - raw personal data
is never written to disk, so the monitor does not become a PII store itself.
"""
from __future__ import annotations

import json
import sqlite3
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
  id TEXT PRIMARY KEY, ts REAL NOT NULL, service TEXT NOT NULL, env TEXT, type TEXT NOT NULL,
  status TEXT NOT NULL, risk_level TEXT, score INTEGER, summary TEXT, grp TEXT
);
CREATE INDEX IF NOT EXISTS ix_events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS ix_events_status ON events(status, ts);
CREATE TABLE IF NOT EXISTS violations (
  id INTEGER PRIMARY KEY AUTOINCREMENT, event_id TEXT NOT NULL, ts REAL NOT NULL, service TEXT NOT NULL,
  rule_id TEXT NOT NULL, pillar TEXT NOT NULL, risk_level TEXT NOT NULL, score INTEGER NOT NULL,
  clause TEXT, fingerprint TEXT NOT NULL, data TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_viol_event ON violations(event_id);
CREATE INDEX IF NOT EXISTS ix_viol_ts ON violations(ts);
CREATE TABLE IF NOT EXISTS issues (
  fingerprint TEXT PRIMARY KEY, service TEXT NOT NULL, rule_id TEXT NOT NULL, pillar TEXT NOT NULL,
  title TEXT, clause TEXT, risk_level TEXT, score INTEGER, first_seen REAL, last_seen REAL,
  count INTEGER NOT NULL DEFAULT 1, status TEXT NOT NULL DEFAULT 'open', last_event_id TEXT, data TEXT
);
CREATE TABLE IF NOT EXISTS consents (
  principal TEXT NOT NULL, purpose TEXT NOT NULL, state TEXT NOT NULL, ts REAL NOT NULL,
  PRIMARY KEY (principal, purpose)
);
CREATE TABLE IF NOT EXISTS audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT, at REAL NOT NULL, actor TEXT, role TEXT, action TEXT NOT NULL, detail TEXT
);
CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS settings (k TEXT PRIMARY KEY, v TEXT NOT NULL);
"""

ISSUE_STATUSES = ("open", "acknowledged", "resolved")
SERIES_MINUTES = 30


class Store:
    def __init__(self, path: str):
        if path != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self._db.row_factory = sqlite3.Row
        self._lock = threading.RLock()
        with self._lock:
            self._db.execute("PRAGMA journal_mode=WAL")
            self._db.execute("PRAGMA synchronous=NORMAL")
            self._db.executescript(SCHEMA)
            cols = {r["name"] for r in self._db.execute("PRAGMA table_info(events)")}
            if "grp" not in cols:  # databases created before event groups existed
                self._db.execute("ALTER TABLE events ADD COLUMN grp TEXT")
            self._db.execute("CREATE INDEX IF NOT EXISTS ix_events_grp ON events(grp)")

    def reset(self) -> None:
        """Wipe everything and start from zero (offline mode, on every dashboard refresh)."""
        with self._tx() as db:
            for table in ("events", "violations", "issues", "consents", "audit", "kv", "settings"):
                db.execute(f"DELETE FROM {table}")  # fixed table names, never user input

    def group_stats(self) -> dict[str, dict[str, int]]:
        with self._lock:
            rows = self._db.execute("SELECT grp, COUNT(*) n, SUM(status='violation') bad FROM events "
                                    "WHERE grp IS NOT NULL GROUP BY grp").fetchall()
        return {r["grp"]: {"events": r["n"], "violations": r["bad"] or 0} for r in rows}

    def close(self) -> None:
        with self._lock:
            self._db.close()

    @contextmanager
    def _tx(self):
        with self._lock:
            self._db.execute("BEGIN")
            try:
                yield self._db
                self._db.execute("COMMIT")
            except Exception:
                self._db.execute("ROLLBACK")
                raise

    # ------------------------------------------------------------------ consent state
    def set_consent(self, principal: str, purpose: str, state: str, ts: float) -> None:
        with self._lock:
            self._db.execute(
                "INSERT INTO consents(principal, purpose, state, ts) VALUES(?,?,?,?) "
                "ON CONFLICT(principal, purpose) DO UPDATE SET state=excluded.state, ts=excluded.ts",
                (principal, purpose, state, ts),
            )

    def get_consent(self, principal: str, purpose: str) -> str | None:
        with self._lock:
            row = self._db.execute(
                "SELECT state FROM consents WHERE principal=? AND purpose=?", (principal, purpose)
            ).fetchone()
        return row["state"] if row else None

    # ------------------------------------------------------------------ writes
    def record(self, event: dict[str, Any], result: dict[str, Any], summary: dict[str, Any]) -> None:
        ts = event["ts"]
        with self._tx() as db:
            db.execute(
                "INSERT OR REPLACE INTO events(id, ts, service, env, type, status, risk_level, score, summary, grp) "
                "VALUES(?,?,?,?,?,?,?,?,?,?)",
                (event["id"], ts, event["service"], event["env"], event["type"], result["status"],
                 result["risk_level"], result["score"], json.dumps(summary), event.get("group")),
            )
            for v in result["violations"]:
                db.execute(
                    "INSERT INTO violations(event_id, ts, service, rule_id, pillar, risk_level, score, clause, fingerprint, data) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?)",
                    (event["id"], ts, event["service"], v["rule_id"], v["pillar"], v["risk_level"], v["score"],
                     v["clause"], v["fingerprint"], json.dumps(v)),
                )
                self._upsert_issue(db, event, v, ts)

    @staticmethod
    def _upsert_issue(db: sqlite3.Connection, event: dict, v: dict, ts: float) -> None:
        row = db.execute("SELECT score, status FROM issues WHERE fingerprint=?", (v["fingerprint"],)).fetchone()
        if row is None:
            db.execute(
                "INSERT INTO issues(fingerprint, service, rule_id, pillar, title, clause, risk_level, score, "
                "first_seen, last_seen, count, status, last_event_id, data) VALUES(?,?,?,?,?,?,?,?,?,?,1,'open',?,?)",
                (v["fingerprint"], event["service"], v["rule_id"], v["pillar"], v["title"], v["clause"],
                 v["risk_level"], v["score"], ts, ts, event["id"], json.dumps(v)),
            )
            return
        worse = v["score"] >= row["score"]
        status = "open" if row["status"] == "resolved" else row["status"]  # recurrence re-opens
        db.execute(
            "UPDATE issues SET last_seen=?, count=count+1, status=?, last_event_id=?, "
            "score=CASE WHEN ? THEN ? ELSE score END, risk_level=CASE WHEN ? THEN ? ELSE risk_level END, "
            "data=CASE WHEN ? THEN ? ELSE data END WHERE fingerprint=?",
            (ts, status, event["id"], worse, v["score"], worse, v["risk_level"], worse, json.dumps(v), v["fingerprint"]),
        )

    def set_issue_status(self, fingerprint: str, status: str) -> bool:
        if status not in ISSUE_STATUSES:
            raise ValueError(f"status must be one of {ISSUE_STATUSES}")
        with self._lock:
            cur = self._db.execute("UPDATE issues SET status=? WHERE fingerprint=?", (status, fingerprint))
            return cur.rowcount > 0

    def purge(self, retention_days: float) -> dict[str, int]:
        """Apply our own retention policy to monitoring data."""
        cutoff = time.time() - retention_days * 86400
        with self._tx() as db:
            e = db.execute("DELETE FROM events WHERE ts < ?", (cutoff,)).rowcount
            v = db.execute("DELETE FROM violations WHERE ts < ?", (cutoff,)).rowcount
            i = db.execute("DELETE FROM issues WHERE status='resolved' AND last_seen < ?", (cutoff,)).rowcount
            c = db.execute("DELETE FROM consents WHERE ts < ?", (time.time() - 5 * 365 * 86400,)).rowcount
        return {"events": e, "violations": v, "issues": i, "consents": c}

    # ------------------------------------------------------------------ reads
    def _violations_for(self, ids: list[str]) -> dict[str, list[dict]]:
        if not ids:
            return {}
        marks = ",".join("?" * len(ids))
        rows = self._db.execute(f"SELECT event_id, data FROM violations WHERE event_id IN ({marks}) ORDER BY score DESC", ids).fetchall()
        out: dict[str, list[dict]] = {}
        for r in rows:
            out.setdefault(r["event_id"], []).append(json.loads(r["data"]))
        return out

    def _event_row(self, r: sqlite3.Row, vios: list[dict]) -> dict[str, Any]:
        return {
            "id": r["id"], "ts": r["ts"], "service": r["service"], "env": r["env"], "type": r["type"],
            "status": r["status"], "risk_level": r["risk_level"], "score": r["score"],
            "summary": json.loads(r["summary"] or "{}"), "violations": vios, "group": r["grp"],
        }

    def recent(self, limit: int = 100, status: str | None = None, service: str | None = None,
               min_risk: str | None = None, group: str | None = None) -> list[dict]:
        where, args = [], []
        if status:
            where.append("status=?"); args.append(status)
        if service:
            where.append("service=?"); args.append(service)
        if group:
            where.append("grp=?"); args.append(group)
        if min_risk:
            order = ["low", "medium", "high", "critical"]
            ok = order[order.index(min_risk):] if min_risk in order else order
            where.append(f"risk_level IN ({','.join('?' * len(ok))})"); args.extend(ok)
        sql = "SELECT * FROM events" + (" WHERE " + " AND ".join(where) if where else "") + " ORDER BY ts DESC LIMIT ?"
        with self._lock:
            rows = self._db.execute(sql, (*args, max(1, min(limit, 500)))).fetchall()
            vios = self._violations_for([r["id"] for r in rows])
        return [self._event_row(r, vios.get(r["id"], [])) for r in rows]

    def get_event(self, event_id: str) -> dict | None:
        with self._lock:
            r = self._db.execute("SELECT * FROM events WHERE id=?", (event_id,)).fetchone()
            if r is None:
                return None
            vios = self._violations_for([event_id])
        return self._event_row(r, vios.get(event_id, []))

    def issues(self, status: str | None = None, limit: int = 200) -> list[dict]:
        sql = "SELECT * FROM issues" + (" WHERE status=?" if status else "") + " ORDER BY score DESC, last_seen DESC LIMIT ?"
        args = ((status,) if status else ()) + (limit,)
        with self._lock:
            rows = self._db.execute(sql, args).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["detail"] = json.loads(d.pop("data") or "{}")
            out.append(d)
        return out

    def service_scores(self, penalty: dict[str, int]) -> list[dict]:
        with self._lock:
            svcs = self._db.execute(
                "SELECT service, COUNT(*) n, SUM(status='violation') bad, MAX(ts) last_ts FROM events GROUP BY service"
            ).fetchall()
            open_issues = self._db.execute(
                "SELECT service, risk_level, COUNT(*) n FROM issues WHERE status!='resolved' GROUP BY service, risk_level"
            ).fetchall()
        deduct: dict[str, int] = {}
        counts: dict[str, int] = {}
        for r in open_issues:
            deduct[r["service"]] = deduct.get(r["service"], 0) + penalty.get(r["risk_level"], 0) * r["n"]
            counts[r["service"]] = counts.get(r["service"], 0) + r["n"]
        out = [
            {"service": s["service"], "events": s["n"], "violations": s["bad"] or 0,
             "open_issues": counts.get(s["service"], 0), "last_seen": s["last_ts"],
             "score": max(0, 100 - deduct.get(s["service"], 0))}
            for s in svcs
        ]
        return sorted(out, key=lambda x: (x["score"], x["service"]))

    def stats(self, penalty: dict[str, int]) -> dict[str, Any]:
        now = time.time()
        since = (int(now // 60) - SERIES_MINUTES + 1) * 60
        with self._lock:
            tot = self._db.execute("SELECT COUNT(*) n, SUM(status='violation') bad FROM events").fetchone()
            by_risk = self._db.execute(
                "SELECT risk_level, COUNT(*) n FROM events WHERE status='violation' GROUP BY risk_level").fetchall()
            by_pillar = self._db.execute("SELECT pillar, COUNT(*) n FROM violations GROUP BY pillar").fetchall()
            by_clause = self._db.execute(
                "SELECT clause, COUNT(*) n FROM violations GROUP BY clause ORDER BY n DESC LIMIT 10").fetchall()
            by_rule = self._db.execute(
                "SELECT rule_id, COUNT(*) n FROM violations GROUP BY rule_id ORDER BY n DESC LIMIT 10").fetchall()
            series_rows = self._db.execute(
                "SELECT CAST(ts/60 AS INTEGER) m, status, COUNT(*) n FROM events WHERE ts>=? GROUP BY m, status", (since,)
            ).fetchall()
            open_n = self._db.execute("SELECT COUNT(*) n FROM issues WHERE status='open'").fetchone()["n"]
        buckets = {m: {"t": m * 60, "compliant": 0, "violation": 0}
                   for m in range(since // 60, since // 60 + SERIES_MINUTES)}
        for r in series_rows:
            if r["m"] in buckets:
                buckets[r["m"]][r["status"]] = r["n"]
        services = self.service_scores(penalty)
        total, bad = tot["n"] or 0, tot["bad"] or 0
        return {
            "total": total, "violations": bad, "compliant": total - bad,
            "compliance_rate": round(100 * (total - bad) / total, 1) if total else 100.0,
            "open_issues": open_n,
            "overall_score": round(sum(s["score"] for s in services) / len(services)) if services else 100,
            "by_risk": {r["risk_level"]: r["n"] for r in by_risk},
            "by_pillar": {r["pillar"]: r["n"] for r in by_pillar},
            "by_clause": [{"clause": r["clause"], "count": r["n"]} for r in by_clause],
            "by_rule": [{"rule_id": r["rule_id"], "count": r["n"]} for r in by_rule],
            "series": list(buckets.values()),
            "services": services,
        }

    # ------------------------------------------------------------------ access audit trail
    def audit(self, actor: str | None, role: str | None, action: str, detail: str = "") -> None:
        with self._lock:
            self._db.execute("INSERT INTO audit(at, actor, role, action, detail) VALUES(?,?,?,?,?)",
                             (time.time(), actor, role, action, detail[:300]))

    def audit_log(self, limit: int = 100) -> list[dict]:
        with self._lock:
            rows = self._db.execute("SELECT at, actor, role, action, detail FROM audit ORDER BY id DESC LIMIT ?",
                                    (max(1, min(limit, 500)),)).fetchall()
        return [dict(r) for r in rows]

    # ------------------------------------------------------------------ small counters and settings
    def bump(self, key: str, n: int = 1) -> None:
        with self._lock:
            self._db.execute("INSERT INTO kv(k, v) VALUES(?, ?) ON CONFLICT(k) DO UPDATE SET v=v+excluded.v", (key, n))

    def counter(self, key: str) -> int:
        with self._lock:
            row = self._db.execute("SELECT v FROM kv WHERE k=?", (key,)).fetchone()
        return row["v"] if row else 0

    def disabled_rules(self) -> set[str]:
        with self._lock:
            row = self._db.execute("SELECT v FROM settings WHERE k='disabled_rules'").fetchone()
        return set(json.loads(row["v"])) if row else set()

    def set_rule_enabled(self, rule_id: str, enabled: bool) -> set[str]:
        with self._lock:
            off = self.disabled_rules()
            off.discard(rule_id) if enabled else off.add(rule_id)
            self._db.execute("INSERT INTO settings(k, v) VALUES('disabled_rules', ?) "
                             "ON CONFLICT(k) DO UPDATE SET v=excluded.v", (json.dumps(sorted(off)),))
        return off

    # ------------------------------------------------------------------ insight queries
    def rule_hits(self) -> dict[str, int]:
        with self._lock:
            rows = self._db.execute("SELECT rule_id, COUNT(*) n FROM violations GROUP BY rule_id").fetchall()
        return {r["rule_id"]: r["n"] for r in rows}

    def latest_violation(self, rule_id: str) -> dict | None:
        with self._lock:
            row = self._db.execute("SELECT ts, data FROM violations WHERE rule_id=? ORDER BY id DESC LIMIT 1", (rule_id,)).fetchone()
        return {"ts": row["ts"], **json.loads(row["data"])} if row else None

    def ledger(self, limit: int = 300) -> list[dict]:
        """Every flagged finding with its issue status. Evidence is already masked; no raw values exist to leak."""
        with self._lock:
            rows = self._db.execute(
                "SELECT v.ts, v.event_id, v.service, v.rule_id, v.pillar, v.risk_level, v.score, v.clause, v.fingerprint, "
                "v.data, COALESCE(i.status, 'open') AS issue_status, e.grp AS grp FROM violations v "
                "LEFT JOIN issues i ON i.fingerprint = v.fingerprint "
                "LEFT JOIN events e ON e.id = v.event_id ORDER BY v.id DESC LIMIT ?",
                (max(1, min(limit, 5000)),)).fetchall()
        out = []
        for r in rows:
            d = json.loads(r["data"])
            out.append({"ts": r["ts"], "event_id": r["event_id"], "service": r["service"], "rule_id": r["rule_id"],
                        "pillar": r["pillar"], "risk_level": r["risk_level"], "score": r["score"], "clause": r["clause"],
                        "title": d.get("title", ""), "evidence": d.get("evidence", []),
                        "remediation": d.get("remediation", ""), "fingerprint": r["fingerprint"],
                        "issue_status": r["issue_status"], "group": r["grp"]})
        return out

    def latest_schemas(self) -> list[dict]:
        """The newest schema report for each (service, table): what the data stores look like right now."""
        with self._lock:
            rows = self._db.execute(
                "SELECT id, ts, service, status, risk_level, summary FROM events WHERE type='schema' ORDER BY ts DESC LIMIT 600"
            ).fetchall()
        seen: dict[tuple[str, str], dict] = {}
        for r in rows:
            s = json.loads(r["summary"] or "{}")
            key = (r["service"], s.get("table", ""))
            if key not in seen:
                seen[key] = {"service": r["service"], "table": s.get("table", ""), "columns": s.get("columns", []),
                             "pii_columns": s.get("pii_columns", []), "retention": s.get("retention"),
                             "plaintext_sensitive": s.get("plaintext_sensitive", []), "status": r["status"],
                             "risk_level": r["risk_level"], "ts": r["ts"], "event_id": r["id"]}
        return sorted(seen.values(), key=lambda x: (x["service"], x["table"]))
