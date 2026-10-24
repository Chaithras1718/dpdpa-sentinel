"""FastAPI gateway: ingestion, inline inspection, live push, issue workflow, reporting."""
from __future__ import annotations

import asyncio
import csv
import hmac
import io
import logging
import os
import time
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Query, Request, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, ValidationError

from . import __version__
from .auth import CAPABILITIES, COOKIE, KEY_PERMISSIONS, PERMISSIONS, ROLE_LABELS, ROLES, SSO_COOKIES, Directory, read_sso
from .config import Settings, load_config
from .demo import SCENARIOS, random_scenario
from .engine import EVALUATORS
from .importer import KINDS, MAX_BYTES, build_events
from .insights import build_insights
from .offline import OfflinePlayer, load_groups
from .learn import DriftMonitor, OnlineLeakModel
from .models import Event
from .pipeline import Pipeline, validate_event
from .report import build_report, report_markdown
from .scanner import MAX_CHARS, MAX_LINES, scan_report
from .store import ISSUE_STATUSES, Store
from .github import run_github
from .stream import StreamStatus, run_wikimedia

log = logging.getLogger("sentinel")
MAX_BATCH = 500
# backend/sentinel/app.py -> repo root -> frontend/
DEFAULT_FRONTEND = Path(__file__).resolve().parents[2] / "frontend"


class Hub:
    """Fan-out of evaluated results to connected dashboards."""

    def __init__(self) -> None:
        self.clients: set[WebSocket] = set()

    async def broadcast(self, message: dict) -> None:
        dead = []
        for ws in list(self.clients):
            try:
                await asyncio.wait_for(ws.send_json(message), timeout=2)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.clients.discard(ws)


class IssueStatus(BaseModel):
    status: str


class RuleToggle(BaseModel):
    enabled: bool


class OfflineReset(BaseModel):
    autoplay: bool = True


class ScanRequest(BaseModel):
    text: str = Field(max_length=MAX_CHARS)


def _csv_safe(value) -> str:
    """Stop spreadsheet formula injection: a cell that starts with = + - @ is read as a formula by Excel."""
    s = str(value)
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s


class Login(BaseModel):
    username: str
    password: str


class ImportRequest(BaseModel):
    filename: str = ""
    content: str
    kind: str = "auto"
    service: str | None = None
    env: str = "prod"
    purpose: str | None = None
    scan_values: bool = True


class NoCacheStatic(StaticFiles):
    """Static files that are never cached, so edits to the dashboard show up on refresh."""

    async def get_response(self, path, scope):
        resp = await super().get_response(path, scope)
        resp.headers["Cache-Control"] = "no-store"
        return resp


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    logging.basicConfig(level=settings.log_level, format="%(asctime)s %(levelname)s %(name)s %(message)s")

    directory = Directory(settings.users, settings.session_secret, settings.session_hours)
    open_mode = not settings.api_keys and not directory.enabled and not settings.sso_secret

    def key_ok(supplied: str | None) -> bool:
        return bool(supplied) and any(hmac.compare_digest(supplied, k) for k in settings.api_keys)

    def supplied_key(request: Request) -> str | None:
        bearer = request.headers.get("authorization", "")
        return request.headers.get("x-api-key") or (bearer[7:] if bearer.lower().startswith("bearer ") else None) \
            or request.query_params.get("key")

    def session_of(conn) -> dict | None:
        return directory.read(conn.cookies.get(COOKIE)) or next((s for s in (read_sso(conn.cookies.get(c), settings.sso_secret) for c in SSO_COOKIES) if s), None)

    ALL_PERMISSIONS = frozenset(CAPABILITIES)

    def principal(conn) -> dict | None:
        """Who is calling, and what they may do. A signed-in person always wins over the shared public-read access."""
        sess = session_of(conn)
        if sess:
            return {"name": sess["user"], "role": sess["role"], "perms": PERMISSIONS.get(sess["role"], frozenset())}
        if key_ok(supplied_key(conn)):
            return {"name": "api-key", "role": "service", "perms": KEY_PERMISSIONS}
        if open_mode:
            return {"name": "local", "role": "admin", "perms": ALL_PERMISSIONS}
        if settings.public_read:  # evidence is masked, so reading is safe to leave open for a demo
            return {"name": "anonymous", "role": "viewer", "perms": PERMISSIONS["viewer"]}
        return None

    def need(permission: str):
        """Dependency factory: the single place every endpoint's access rule is enforced."""
        def dep(request: Request) -> dict:
            p = principal(request)
            if p is None or p["name"] == "anonymous" and permission not in p["perms"]:
                raise HTTPException(status_code=401, detail="sign in or supply a valid API key")
            if permission not in p["perms"]:
                request.app.state.store.audit(p["name"], p["role"], "denied", f"{request.method} {request.url.path} needs '{permission}'")
                raise HTTPException(status_code=403,
                                    detail=f"{ROLE_LABELS.get(p['role'], p['role'])} accounts cannot do this (needs '{permission}')")
            request.state.principal = p
            return p
        return dep

    read_auth = need("read")

    def record(request: Request, action: str, detail: str = "") -> None:
        p = getattr(request.state, "principal", None) or {"name": "-", "role": "-"}
        request.app.state.store.audit(p["name"], p["role"], action, detail)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        cfg = load_config(settings.config_dir, known_kinds=set(EVALUATORS))
        store = Store(":memory:" if settings.offline else settings.db_path)  # offline: nothing is ever written to disk
        model = OnlineLeakModel() if settings.offline else OnlineLeakModel.load(settings.model_path)
        drift = DriftMonitor()
        app.state.cfg, app.state.store, app.state.model, app.state.drift = cfg, store, model, drift
        app.state.pipeline = Pipeline(cfg, store, settings.pseudonym_key, model, drift)
        app.state.pipeline.engine.disabled = store.disabled_rules()  # rules an admin switched off survive restarts
        app.state.queue = asyncio.Queue(maxsize=settings.queue_size)
        app.state.hub = Hub()
        app.state.counters = {"accepted": 0, "processed": 0, "violations": 0, "rejected": 0, "errors": 0}
        app.state.streams = {n: StreamStatus(source=n, enabled=n in settings.streams) for n in ("wikimedia", "github")}
        app.state.stream = app.state.streams["wikimedia"]  # primary status kept for older clients
        app.state.started = time.time()
        if open_mode:
            log.warning("SENTINEL_API_KEYS and SENTINEL_USERS are not set - the API is OPEN. Set them before exposing this service.")
        elif directory.enabled:
            log.info("login enabled for %d account(s): %s", len(directory.accounts),
                     ", ".join(a.name for a in directory.accounts.values()))
            if settings.demo and not os.environ.get("SENTINEL_USERS"):
                log.warning("DEMO accounts are active (admin / dpo / analyst). Set SENTINEL_USERS to replace them.")
        if settings.pseudonym_key == "dev-only-change-me":
            log.warning("SENTINEL_PSEUDONYM_KEY is the development default - set a secret for production.")
        log.info("loaded %d rules, %d purposes; model has %d samples", len(cfg.rules), len(cfg.purposes), model.samples)

        def enqueue_stream(ev: Event) -> bool:
            try:
                app.state.queue.put_nowait(ev)
            except asyncio.QueueFull:
                app.state.counters["rejected"] += 1
                return False
            app.state.counters["accepted"] += 1
            return True

        async def _simulator() -> None:
            """Fake company services so the dashboard shows violations even when the live feed is clean."""
            while True:
                _, events = random_scenario(0.25)
                for raw in events:
                    enqueue_stream(Event(**raw))
                await asyncio.sleep(1 / max(settings.simulate_rate, 0.05))

        tasks = [asyncio.create_task(_worker(app)), asyncio.create_task(_janitor(app))]
        if settings.offline:
            app.state.player = OfflinePlayer(load_groups(settings.offline_dir), settings.offline_speed)
            app.state.player.validate()  # a malformed dataset stops startup instead of failing quietly later
            tasks.append(asyncio.create_task(app.state.player.loop(enqueue_stream)))
            log.info("OFFLINE mode: %d datasets, %d events, no network, nothing saved; the dashboard starts from zero on every refresh",
                     len(app.state.player.order), sum(g.total for g in app.state.player.groups.values()))
        elif settings.simulate:
            tasks.append(asyncio.create_task(_simulator()))
        if "wikimedia" in settings.streams:
            tasks.append(asyncio.create_task(run_wikimedia(
                enqueue_stream, app.state.streams["wikimedia"], settings.stream_max_eps, settings.stream_contact)))
        if "github" in settings.streams:
            tasks.append(asyncio.create_task(run_github(
                enqueue_stream, app.state.streams["github"], settings.github_token, settings.stream_max_eps,
                settings.stream_contact)))
        for unknown in settings.streams - {"wikimedia", "github"}:
            log.error("unknown stream '%s' in SENTINEL_STREAM (use wikimedia, github or off)", unknown)
        try:
            yield
        finally:
            for t in tasks:
                t.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            _save_model(app)
            store.close()

    async def _worker(app: FastAPI) -> None:
        q: asyncio.Queue = app.state.queue
        while True:
            ev = await q.get()
            try:
                result, record = app.state.pipeline.process(ev)
                app.state.counters["processed"] += 1
                if result.violations:
                    app.state.counters["violations"] += 1
                await app.state.hub.broadcast({"kind": "result", "event": record})
                for extra in app.state.pipeline.drain_pending():
                    await app.state.hub.broadcast({"kind": "result", "event": extra})
            except Exception:
                app.state.counters["errors"] += 1
                log.exception("failed to process event %s", ev.id)
            finally:
                q.task_done()

    def _save_model(app: FastAPI) -> None:
        if settings.offline:
            return
        try:
            if app.state.model.samples:
                app.state.model.save(settings.model_path)
        except OSError:
            log.warning("could not persist model to %s", settings.model_path)

    async def _janitor(app: FastAPI) -> None:
        ticks = 0
        while True:
            await asyncio.sleep(300)
            ticks += 1
            _save_model(app)
            if ticks % 2 == 0:  # purge every 10 minutes
                try:
                    log.info("retention purge: %s", app.state.store.purge(settings.retention_days))
                except Exception:
                    log.exception("retention purge failed")

    app = FastAPI(title="DPDPA Sentinel", version=__version__, lifespan=lifespan)
    origins = [o.strip() for o in settings.cors_origins.split(",") if o.strip()]
    if origins:
        app.add_middleware(CORSMiddleware, allow_origins=origins, allow_methods=["GET", "POST"],
                           allow_headers=["X-API-Key", "Authorization", "Content-Type"], allow_credentials=True)

    def enqueue(request: Request, ev: Event) -> str:
        try:
            validate_event(ev)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc))
        ev.id = ev.id or uuid.uuid4().hex
        try:
            request.app.state.queue.put_nowait(ev)
        except asyncio.QueueFull:
            request.app.state.counters["rejected"] += 1
            raise HTTPException(status_code=429, detail="ingest queue full", headers={"Retry-After": "1"})
        request.app.state.counters["accepted"] += 1
        return ev.id

    # ------------------------------------------------------------------ ingestion
    @app.post("/v1/events", status_code=202, dependencies=[Depends(need("ingest"))])
    async def ingest(ev: Event, request: Request):
        return {"accepted": True, "id": enqueue(request, ev)}

    @app.post("/v1/events/batch", status_code=202, dependencies=[Depends(need("ingest"))])
    async def ingest_batch(events: list[Event], request: Request):
        if len(events) > MAX_BATCH:
            raise HTTPException(status_code=413, detail=f"max {MAX_BATCH} events per batch")
        ids, errors = [], []
        for i, ev in enumerate(events):
            try:
                ids.append(enqueue(request, ev))
            except HTTPException as exc:
                errors.append({"index": i, "status": exc.status_code, "detail": exc.detail})
        return {"accepted": len(ids), "rejected": len(errors), "ids": ids, "errors": errors}

    @app.post("/v1/inspect", dependencies=[Depends(need("ingest"))])
    async def inspect(ev: Event, request: Request):
        """Synchronous verdict for inline use (API-gateway plugin / middleware): allow, redact or block."""
        try:
            validate_event(ev)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc))
        pipeline: Pipeline = request.app.state.pipeline
        result, record = pipeline.process(ev)
        request.app.state.counters["processed"] += 1
        if result.violations:
            request.app.state.counters["violations"] += 1
        await request.app.state.hub.broadcast({"kind": "result", "event": record})
        for extra in pipeline.drain_pending():
            await request.app.state.hub.broadcast({"kind": "result", "event": extra})
        body = result.to_dict()
        body["sanitized"] = pipeline.engine.sanitize(ev) if result.action in ("redact", "block") else None
        return body

    # ------------------------------------------------------------------ login
    @app.get("/v1/auth/config")
    async def auth_config():
        sso = bool(settings.sso_secret)
        return {"login_required": (directory.enabled or sso) and not settings.public_read, "login_enabled": directory.enabled,
                "sso": sso, "login_url": settings.sso_login_url if sso else None}

    @app.post("/v1/auth/login")
    async def login(body: Login, request: Request, response: Response):
        if not directory.enabled:
            raise HTTPException(status_code=404, detail="login is not enabled on this server")
        ident = request.client.host if request.client else ""
        wait = directory.locked_for(f"{ident}|{body.username.lower()}")
        if wait:
            raise HTTPException(status_code=429, detail=f"too many attempts, try again in {wait}s",
                                headers={"Retry-After": str(wait)})
        acct = directory.verify(body.username, body.password, ident)
        if acct is None:
            request.app.state.store.audit(body.username[:40], "-", "login_failed", f"from {ident}")
            raise HTTPException(status_code=401, detail="incorrect username or password")
        response.set_cookie(COOKIE, directory.issue(acct), max_age=directory.ttl, httponly=True, samesite="lax",
                            secure=settings.cookie_secure, path="/")
        request.app.state.store.audit(acct.name, acct.role, "login", f"from {ident}")
        return {"user": acct.name, "role": acct.role}

    @app.post("/v1/auth/logout")
    async def logout(request: Request, response: Response):
        sess = session_of(request)
        if sess:
            request.app.state.store.audit(sess["user"], sess["role"], "logout")
        response.delete_cookie(COOKIE, path="/")
        if settings.sso_secret:
            for c in SSO_COOKIES:  # signing out of Sentinel signs out of the company portal too
                response.delete_cookie(c, path="/")
        return {"ok": True}

    def _me(p: dict | None, login_required: bool) -> dict:
        if p is None:
            return {"user": None, "role": "viewer", "label": ROLE_LABELS["viewer"], "permissions": [], "login_required": login_required}
        role = "admin" if p["role"] == "service" else p["role"]  # a machine key keeps the role older clients expect
        return {"user": p["name"] if p["name"] not in ("api-key", "local", "anonymous") else None, "role": role,
                "label": "API key (machine)" if p["role"] == "service" else ROLE_LABELS.get(p["role"], p["role"]),
                "permissions": sorted(p["perms"]), "login_required": login_required}

    @app.get("/v1/auth/me")
    async def me(request: Request):
        sess = session_of(request)
        p = principal(request)
        if p is None:
            if (directory.enabled or settings.sso_secret) and not settings.public_read:
                raise HTTPException(status_code=401, detail="not signed in")
            return _me(None, False)
        return _me(p, bool(sess))

    @app.get("/v1/auth/roles", dependencies=[Depends(read_auth)])
    async def roles():
        """The permission matrix: what each role can do. Mirrors exactly what the server enforces."""
        return {"capabilities": [{"key": k, "label": v} for k, v in CAPABILITIES.items()],
                "roles": [{"role": r, "label": ROLE_LABELS[r], "permissions": sorted(PERMISSIONS[r])} for r in ROLES],
                "api_key": sorted(KEY_PERMISSIONS)}

    @app.get("/v1/auth/users", dependencies=[Depends(need("users"))])
    async def users():
        return [{"user": a.name, "role": a.role, "label": ROLE_LABELS.get(a.role, a.role)} for a in directory.accounts.values()]

    @app.get("/v1/audit", dependencies=[Depends(need("audit"))])
    async def audit_log(request: Request, limit: int = 100):
        return request.app.state.store.audit_log(limit)

    # ------------------------------------------------------------------ desktop import
    @app.post("/v1/import", status_code=202, dependencies=[Depends(need("import"))])
    async def import_data(body: ImportRequest, request: Request):
        """Analyse a file or pasted text from the user's desktop: events JSON/JSONL, log, CSV or SQL DDL."""
        record(request, "import", f"file={body.filename[:80]} kind={body.kind} bytes={len(body.content)}")
        if len(body.content.encode("utf-8", "ignore")) > MAX_BYTES:
            raise HTTPException(status_code=413, detail=f"input is larger than {MAX_BYTES // 1_000_000} MB")
        if body.env not in ("prod", "staging", "dev"):
            raise HTTPException(status_code=422, detail="env must be prod, staging or dev")
        if body.kind not in KINDS:
            raise HTTPException(status_code=422, detail=f"kind must be one of {list(KINDS)}")
        if body.purpose and body.purpose not in request.app.state.cfg.purposes:
            raise HTTPException(status_code=422, detail=f"unknown purpose '{body.purpose}'")
        try:
            kind, raw, notes = build_events(body.filename, body.content, body.kind, body.service, body.env,
                                            body.purpose, body.scan_values)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc))
        accepted, errors = 0, []
        for i, item in enumerate(raw):
            try:
                enqueue(request, Event(**item))
                accepted += 1
            except ValidationError as exc:
                detail = "; ".join(f"{'.'.join(map(str, e['loc']))}: {e['msg']}" for e in exc.errors())
                errors.append({"index": i, "detail": detail[:200]})
            except HTTPException as exc:
                errors.append({"index": i, "detail": str(exc.detail)})
                if exc.status_code == 429:
                    break
        return {"kind": kind, "service": raw[0].get("service") if raw else None, "accepted": accepted,
                "rejected": len(errors), "errors": errors[:10], "notes": notes}

    @app.get("/v1/purposes", dependencies=[Depends(read_auth)])
    async def purposes(request: Request):
        return [{"name": p.name, "description": p.description, "allowed_fields": sorted(p.allowed)}
                for p in request.app.state.cfg.purposes.values()]

    # ------------------------------------------------------------------ reads
    @app.get("/v1/events", dependencies=[Depends(read_auth)])
    async def list_events(request: Request, limit: int = 100, status: str | None = None,
                          service: str | None = None, min_risk: str | None = Query(default=None),
                          group: str | None = None):
        return request.app.state.store.recent(limit, status, service, min_risk, group)

    @app.get("/v1/events/{event_id}", dependencies=[Depends(read_auth)])
    async def get_event(event_id: str, request: Request):
        ev = request.app.state.store.get_event(event_id)
        if ev is None:
            raise HTTPException(status_code=404, detail="event not found")
        return ev

    @app.get("/v1/model", dependencies=[Depends(read_auth)])
    async def model_status(request: Request):
        """Live source, online-model quality (test-then-train) and drift-monitor state."""
        s = request.app.state
        return {
            "stream": next((st for st in s.streams.values() if st.enabled), s.stream).to_dict(),
            "streams": [st.to_dict() for st in s.streams.values() if st.enabled],
            "simulator": {"enabled": settings.simulate and not settings.offline, "rate": settings.simulate_rate},
            "offline": settings.offline,
            "model": s.model.metrics(),
            "drift": {"alerts": s.drift.alerts, "services": s.drift.snapshot()[:12]},
            "note": "Model quality is agreement with the rule engine on unseen stream events, not ground truth.",
        }

    @app.get("/v1/stats", dependencies=[Depends(read_auth)])
    async def stats(request: Request):
        s = request.app.state
        out = s.store.stats(s.cfg.service_penalty)
        out["processed_total"] = s.counters["processed"]
        out["queue_depth"] = s.queue.qsize()
        out["counters"] = dict(s.counters)
        out["uptime_s"] = int(time.time() - s.started)
        return out

    @app.get("/v1/issues", dependencies=[Depends(read_auth)])
    async def issues(request: Request, status: str | None = None):
        return request.app.state.store.issues(status)

    @app.post("/v1/issues/{fingerprint}/status", dependencies=[Depends(need("triage"))])
    async def set_issue_status(fingerprint: str, body: IssueStatus, request: Request):
        if body.status not in ISSUE_STATUSES:
            raise HTTPException(status_code=422, detail=f"status must be one of {list(ISSUE_STATUSES)}")
        if not request.app.state.store.set_issue_status(fingerprint, body.status):
            raise HTTPException(status_code=404, detail="issue not found")
        record(request, "issue_" + body.status, fingerprint)
        await request.app.state.hub.broadcast({"kind": "issue", "fingerprint": fingerprint, "status": body.status})
        return {"fingerprint": fingerprint, "status": body.status}

    @app.get("/v1/rules", dependencies=[Depends(read_auth)])
    async def rules(request: Request):
        s = request.app.state
        hits, off = s.store.rule_hits(), s.pipeline.engine.disabled
        return [{"id": r.id, "pillar": r.pillar, "title": r.title, "severity": r.severity, "clause": r.clause,
                 "clause_text": r.clause_text, "penalty_ref": r.penalty_ref, "applies_to": list(r.applies_to),
                 "action": r.action, "kind": r.kind, "hits": hits.get(r.id, 0), "enabled": r.id not in off}
                for r in s.cfg.rules]

    @app.post("/v1/rules/{rule_id}/enabled", dependencies=[Depends(need("configure"))])
    async def set_rule_enabled(rule_id: str, body: RuleToggle, request: Request):
        s = request.app.state
        if s.cfg.rule(rule_id) is None:
            raise HTTPException(status_code=404, detail="unknown rule")
        s.pipeline.engine.disabled = s.store.set_rule_enabled(rule_id, body.enabled)
        record(request, "rule_enabled" if body.enabled else "rule_disabled", rule_id)
        return {"id": rule_id, "enabled": body.enabled}

    @app.get("/v1/insights", dependencies=[Depends(read_auth)])
    async def insights(request: Request):
        """Compliance grade, health by DPDPA section and the Aadhaar vault, all derived from real findings."""
        s = request.app.state
        return build_insights(s.store, s.cfg, len(s.hub.clients))

    @app.get("/v1/stores", dependencies=[Depends(read_auth)])
    async def stores(request: Request):
        """The data stores the monitored company reported (schema events): PII columns, retention, encryption."""
        return request.app.state.store.latest_schemas()

    @app.get("/v1/org", dependencies=[Depends(read_auth)])
    async def org(request: Request):
        s = request.app.state
        services = sorted({x["service"] for x in s.store.service_scores(s.cfg.service_penalty)})
        return {**s.cfg.organisation, "services": services, "rules": len(s.cfg.rules), "purposes": len(s.cfg.purposes)}

    @app.post("/v1/scan", dependencies=[Depends(need("scan"))])
    def scan(body: ScanRequest, request: Request):
        """Stateless scanner: nothing is stored or added to the dashboard. Findings carry masked values only."""
        if body.text.count("\n") > MAX_LINES:
            raise HTTPException(status_code=413, detail=f"more than {MAX_LINES:,} lines; split the file")
        return scan_report(request.app.state.pipeline.engine, body.text)

    @app.get("/v1/ledger", dependencies=[Depends(read_auth)])
    async def ledger(request: Request, limit: int = 300):
        return request.app.state.store.ledger(limit)

    @app.get("/v1/ledger.csv", dependencies=[Depends(read_auth)])
    async def ledger_csv(request: Request, limit: int = 2000):
        record(request, "export_ledger")
        out = io.StringIO()
        w = csv.writer(out)
        w.writerow(["time", "service", "rule_id", "title", "dpdpa_clause", "risk", "score", "issue_status", "evidence_masked",
                    "remediation", "event_id"])
        for r in request.app.state.store.ledger(limit):
            w.writerow([_csv_safe(x) for x in (
                datetime.fromtimestamp(r["ts"], timezone.utc).isoformat(timespec="seconds"), r["service"], r["rule_id"], r["title"],
                r["clause"], r["risk_level"], r["score"], r["issue_status"], " | ".join(r["evidence"]), r["remediation"], r["event_id"])])
        return PlainTextResponse(out.getvalue(), media_type="text/csv",
                                 headers={"Content-Disposition": 'attachment; filename="dpdpa-ledger.csv"'})

    @app.get("/v1/report", dependencies=[Depends(read_auth)])
    async def report(request: Request, format: str = "json"):
        record(request, "export_report", format)
        rep = build_report(request.app.state.store, request.app.state.cfg)
        if format == "md":
            return PlainTextResponse(report_markdown(rep), media_type="text/markdown")
        return rep

    # ------------------------------------------------------------------ offline mode
    def offline_view(state) -> dict:
        p, by = state.player, state.store.group_stats()
        return {"enabled": True, "speed": p.speed, "playing": p.playing, "groups": [
            {"id": gid, "title": g.title, "description": g.description, "section": g.section, "total": g.total,
             "sent": p.sent[gid], "processed": by.get(gid, {}).get("events", 0),
             "violations": by.get(gid, {}).get("violations", 0), "state": p.state(gid)}
            for gid, g in p.groups.items()]}

    if settings.offline:
        @app.get("/v1/offline/status", dependencies=[Depends(read_auth)])
        async def offline_status(request: Request):
            return offline_view(request.app.state)

        @app.post("/v1/offline/reset", dependencies=[Depends(need("simulate"))])
        async def offline_reset(body: OfflineReset, request: Request):
            """Start again from zero: stop playback, empty the in-memory database and counters, optionally replay everything."""
            s = request.app.state
            s.player.reset()
            while not s.queue.empty():
                try:
                    s.queue.get_nowait()
                    s.queue.task_done()
                except asyncio.QueueEmpty:
                    break
            s.store.reset()
            for k in s.counters:
                s.counters[k] = 0
            s.model, s.drift = OnlineLeakModel(), DriftMonitor()
            s.pipeline.model, s.pipeline.drift = s.model, s.drift
            s.pipeline.pending.clear()
            s.pipeline.engine.disabled = set()
            await s.hub.broadcast({"kind": "reset"})
            if body.autoplay:
                s.player.run_all()
            return offline_view(s)

        @app.post("/v1/offline/run/{group_id}", status_code=202, dependencies=[Depends(need("simulate"))])
        async def offline_run(group_id: str, request: Request):
            try:
                request.app.state.player.run(group_id)
            except KeyError:
                raise HTTPException(status_code=404, detail="unknown dataset group")
            return offline_view(request.app.state)

    # ------------------------------------------------------------------ demo
    if settings.demo:
        @app.get("/v1/demo/scenarios", dependencies=[Depends(need("simulate"))])
        async def scenarios():
            return [{"name": k, "label": v[0], "kind": v[1]} for k, v in SCENARIOS.items()]

        @app.post("/v1/demo/scenario/{name}", status_code=202, dependencies=[Depends(need("simulate"))])
        async def run_scenario(name: str, request: Request):
            if name not in SCENARIOS:
                raise HTTPException(status_code=404, detail="unknown scenario")
            record(request, "simulate", name)
            events = [Event(**e) for e in SCENARIOS[name][2]()]
            for ev in events:
                enqueue(request, ev)
            return {"scenario": name, "events": len(events)}

    # ------------------------------------------------------------------ ops
    @app.get("/healthz")
    async def healthz():
        return {"status": "ok", "version": __version__}

    @app.get("/readyz")
    async def readyz(request: Request):
        s = request.app.state
        if s.queue.qsize() >= s.queue.maxsize:
            return JSONResponse({"status": "saturated"}, status_code=503)
        return {"status": "ready", "queue_depth": s.queue.qsize()}

    @app.get("/metrics")
    async def metrics(request: Request):
        s = request.app.state
        c = s.counters
        lines = [
            f"sentinel_events_accepted_total {c['accepted']}",
            f"sentinel_events_processed_total {c['processed']}",
            f"sentinel_events_with_violations_total {c['violations']}",
            f"sentinel_events_rejected_total {c['rejected']}",
            f"sentinel_processing_errors_total {c['errors']}",
            f"sentinel_queue_depth {s.queue.qsize()}",
            f"sentinel_uptime_seconds {int(time.time() - s.started)}",
        ]
        return PlainTextResponse("\n".join(lines) + "\n")

    # ------------------------------------------------------------------ live push + UI
    @app.websocket("/ws")
    async def ws_endpoint(websocket: WebSocket):
        if not (settings.public_read or open_mode or key_ok(websocket.query_params.get("key")) or session_of(websocket)):
            await websocket.close(code=4401)
            return
        await websocket.accept()
        hub: Hub = websocket.app.state.hub
        hub.clients.add(websocket)
        try:
            while True:
                await websocket.receive_text()
        except WebSocketDisconnect:
            pass
        finally:
            hub.clients.discard(websocket)

    @app.get("/favicon.ico", include_in_schema=False)
    async def favicon():
        return PlainTextResponse("", status_code=204)

    # The dashboard lives in /frontend. When that folder is present the API serves it too, so one URL
    # (http://127.0.0.1:8000) works; the separate frontend dev server (port 5173) talks to this API via CORS.
    frontend = Path(settings.frontend_dir) if settings.frontend_dir else DEFAULT_FRONTEND
    if (frontend / "index.html").is_file():
        app.mount("/", NoCacheStatic(directory=frontend, html=True), name="frontend")
    else:
        @app.get("/", include_in_schema=False)
        async def root():
            return {"service": "dpdpa-sentinel", "docs": "/docs", "dashboard": "run the frontend (see frontend/README.md)"}

    return app
