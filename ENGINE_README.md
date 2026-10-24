# DPDPA Sentinel

Real-time compliance monitoring for India's Digital Personal Data Protection Act, 2023.
Applications stream telemetry (log lines, API requests, schema changes, erasure requests, consent
changes, data transfers) to the gateway. Each event is evaluated against a configurable rule
catalogue within milliseconds, and violations appear on a live dashboard with the DPDPA clause,
masked evidence, an indicative penalty reference and a concrete fix.

> Findings are automated technical guidance mapped to the Act's sections. They are not legal advice;
> verify clause references against the official Gazette text with your counsel.

**New here? Read [WORKFLOW.md](WORKFLOW.md) first.** It explains the two systems, who does what, a step-by-step demo
script, where every number comes from, and how the earlier standalone HTML maps onto this version.

## Project layout

```
backend/    FastAPI service: ingestion, rule engine, online model, live sources, scanner, tests
  sentinel/   the Python package          config/   rules.yaml and purposes.yaml
  tests/      127 tests                   Dockerfile, requirements*.txt
frontend/   the dashboard (plain HTML/JS, no build step): index.html, config.js, serve.py
prototype/  DPDPA-Sentinel-Offline.html: the whole dashboard as ONE offline file; every refresh saves the run to its Data tab
docs/       DATABASE.md: every database and table (generated).  tools/export_everything.py zips all code, databases and docs
company/    ShopEasy: a real online store with a database, 4 staff roles and its own tests; it sends the
            telemetry Sentinel judges (see company/README.md; run "Company demo" in VS Code)
.vscode/    run and debug configurations      render.yaml, docker-compose.yml, .github/   deployment and CI
```

## Quick start in VS Code

1. Open this folder in VS Code and select a Python 3.10+ interpreter (**Ctrl+Shift+P, Python: Select Interpreter**).
2. Install dependencies (**Terminal, Run Task, Install backend dependencies**), or in a terminal:
   `pip install -r backend/requirements-dev.txt`
3. Open **Run and Debug** (Ctrl+Shift+D), choose **Full stack (backend + frontend)** and press F5. This starts:
   - the API on http://127.0.0.1:8000 (interactive docs at `/docs`), with simulated company traffic
   - the dashboard dev server on **http://127.0.0.1:5173** (open this one)
4. Want real data too? Choose **Full stack with live data**: it adds the Wikimedia and GitHub live feeds
   (VS Code asks for a contact email or URL for their API etiquette; the optional `SENTINEL_GITHUB_TOKEN` is covered below).

The backend also serves the dashboard itself, so http://127.0.0.1:8000 works too, with no frontend server.

**Just want to see it, with nothing to install?** Double-click **`prototype/DPDPA-Sentinel-Offline.html`**: the whole dashboard in
one file, no server and no internet (details in [prototype/README.md](prototype/README.md)).

**No internet, or want it to start from zero every time?** Choose **Sentinel OFFLINE dashboard** instead. It runs six bundled
datasets of synthetic events (`backend/offline/*.json`, grouped by DPDPA section) through the real rule engine, keeps nothing on
disk, and **restarts from zero on every page refresh**. Details in [WORKFLOW.md](WORKFLOW.md#2-run-it-vs-code).

From a plain terminal instead:

```bash
cd backend && SENTINEL_DEMO=1 SENTINEL_SIMULATE=1 python -m sentinel   # API  -> http://127.0.0.1:8000
cd frontend && python serve.py                                          # UI   -> http://127.0.0.1:5173
pytest                                                                  # from the repo root: 145 tests (backend + company)
```

On Windows PowerShell set variables with `$env:SENTINEL_DEMO="1"` first. Docker: `docker compose up --build` from the
repo root (demo key is `demo-key`; change it, see **Production checklist**).

The dashboard has a scenario panel (needs `SENTINEL_DEMO=1`): one click injects "Aadhaar in a debug
log", "newsletter form collects Aadhaar", "erasure missed the analytics layer", and so on.

## Sign-in and roles

Set `SENTINEL_USERS` to turn on the sign-in page: comma-separated `name:password[:role]` entries (role defaults to
`admin`). Sessions are signed, HttpOnly cookies (`SENTINEL_SESSION_SECRET`, `SENTINEL_SESSION_HOURS`,
`SENTINEL_COOKIE_SECURE=1` behind HTTPS); five wrong passwords lock that username and address for a minute.

| Role | Permissions (enforced by the server on every request) |
|---|---|
| `admin` | everything: also `configure` (switch detection rules on or off), `simulate` (demo scenarios), `ingest`, `users` |
| `dpo` | `read`, `scan`, `triage` (acknowledge or resolve issues), `import`, `audit` (read the audit trail) |
| `viewer` | `read` and `scan` only |
| API key (machine) | everything except `users`; used by the monitored company's telemetry client |

```bash
SENTINEL_USERS="priya:ChangeMe!1:admin,meera:Compliance#1:dpo,auditor:ReadOnly!1:viewer"
```

A signed-in person's role always wins over a shared key or public-read access. Anonymous callers get a 401, a role
without the permission gets a 403 that names the missing permission, and every refusal, sign-in (successful or not),
issue change, rule switch, import, scenario run and export is written to an **audit trail** (`GET /v1/audit`, for `admin` and
`dpo`; shown in the dashboard's *Ledger & audit* tab). The *Access control* tab shows the live permission matrix.

With `SENTINEL_DEMO=1` and no `SENTINEL_USERS`, three **demo accounts** are created: `admin` / `Sentinel@2026`,
`dpo` / `Privacy@2026` and `analyst` / `Viewer@2026` (read-only). Never use these outside a demo.

## The dashboard tabs

| Tab | What it shows (all from real data) |
|---|---|
| **Overview** | Counts, compliance health by DPDPA section with an A to F grade, monitored organisation, service scores, live feed, issues, live sources |
| **Live pipeline** | One animated packet per real event through Ingest, Classify PII, Purpose and consent, Retention and erasure; events-per-second graph; Aadhaar vault (real vs lookalike, masked) |
| **Scanner** | Paste a line or drop a file: masked findings, fixes, downloadable report. Stateless: nothing is stored unless you choose *Send to dashboard* |
| **Data stores & detection** | The company's reported tables (PII columns, retention label, plaintext sensitive columns); every rule with measured findings and an admin-only on/off switch |
| **Ledger & audit** | Every finding with clause and masked evidence (CSV download); who did what, including refused attempts |
| **Access control** | How the system works, your own permissions, the role matrix, accounts, live connections |

API additions behind these tabs: `GET /v1/insights`, `/v1/stores`, `/v1/org`, `/v1/ledger` and `/v1/ledger.csv`, `/v1/audit`,
`/v1/auth/roles`, `/v1/auth/users`, `POST /v1/scan`, `POST /v1/rules/{id}/enabled`.

## Import data from your computer

Admins get an **Import data** button: upload or drag in a file, or paste text. Each input runs through the same rule engine
as live traffic (`POST /v1/import`, up to 5 MB):

| File | What happens |
|---|---|
| `.log` / `.txt` / pasted text | one log event per line, scanned for unmasked PII |
| `.csv` / `.tsv` | the header is checked against the declared purpose (pillar 1) and up to 200 rows are scanned for PII |
| `.sql` | each `CREATE TABLE` is audited for missing retention (`-- retention: 90d` or an expiry/ttl column) and plaintext PII |
| `.json` / `.jsonl` | Sentinel events (see the API section); missing `service`/`env` are filled from the form |

## Architecture

```
 apps / log shippers / API gateway plugins
              │ POST /v1/events (async, 202)        POST /v1/inspect (sync verdict)
              ▼                                              │
      ┌────────────────┐   bounded queue   ┌──────────────────▼─────────┐
      │ Ingestion API  │──────────────────▶│  Pipeline                  │
      │ auth · schema  │  429 on overflow  │  validate → engine → store │
      └────────────────┘                   └───────┬──────────┬─────────┘
                                                   │          │ WebSocket /ws
                          rules.yaml, purposes.yaml│          ▼
                                       ┌───────────▼──┐   Live dashboard
                                       │ Rule engine  │   (feed, scores, issues,
                                       │ 12 evaluators│    drawer with fix)
                                       └──────────────┘
                              SQLite: events · violations · de-duplicated issues · consent state
```

| Deliverable | Where |
|---|---|
| Ingestion gateway | [backend/sentinel/app.py](backend/sentinel/app.py), [backend/sentinel/models.py](backend/sentinel/models.py) |
| Compliance engine | [backend/sentinel/engine.py](backend/sentinel/engine.py), [backend/sentinel/detectors.py](backend/sentinel/detectors.py), [backend/config/](backend/config/) |
| Live dashboard | [frontend/index.html](frontend/index.html) |
| Remediation advisor | `remediation` + `snippet` on every rule, rendered with event context |
| CI / pre-commit scanner | [backend/sentinel/scan.py](backend/sentinel/scan.py), `.pre-commit-hooks.yaml`, `.github/workflows/` |

## What it detects

| Pillar | Rules | Clause |
|---|---|---|
| Unmasked PII and leakage | Aadhaar (Verhoeff-validated), PAN (entity-code check), cards (Luhn), mobile, email, public IP address (IPv4/IPv6) in logs and log context; learned review hints and drift alerts (below) | Sec. 8(5) |
| Purpose limitation and minimisation | Fields outside the declared purpose (sensitive vs other), unregistered or undeclared purpose, consent missing / withdrawn, children's data, unapproved processor, restricted-country transfer | Sec. 4, 5, 6(1), 6(6), 8(2), 9, 16 |
| Retention and erasure | PII tables without a retention label, sensitive columns stored in plaintext, erasure that left residual data in any store, erasure past its SLA | Sec. 8(5), 8(7), 12(3) |

Design points that separate it from a regex scanner:

- **Low false positives.** Checksums plus context words: `order_id=9876543210` is not a phone number, `mobile=9876543210` is.
- **Purpose registry as code** ([backend/config/purposes.yaml](backend/config/purposes.yaml)): per purpose, the only allowed attributes; per service, the purposes it may run.
- **Consent state machine.** `consent` events track granted / withdrawn per principal and purpose; later processing is checked against it.
- **Risk scoring.** Severity, data sensitivity, volume, external sink, child involvement and environment (prod / staging / dev) combine into a 1-100 score and a Low-Critical level.
- **Issues, not alert spam.** Repeats of the same finding collapse into one issue (count, first/last seen) with a workflow: open, acknowledged, resolved. A recurrence re-opens it. Each service gets a compliance score from its unresolved issues.
- **The monitor does not become a PII store.** Evidence is masked, event summaries are redacted before persistence, principal ids are keyed-hashed, and monitoring data is purged after `SENTINEL_RETENTION_DAYS`.

## API

All `/v1/*` endpoints and `/ws` need the API key (`X-API-Key`, `Authorization: Bearer`, or `?key=`) when `SENTINEL_API_KEYS` is set.

| Endpoint | Purpose |
|---|---|
| `POST /v1/events` | Ingest one event, returns `202`. `429` + `Retry-After` when the queue is full |
| `POST /v1/events/batch` | Up to 500 events with per-item errors |
| `POST /v1/inspect` | Synchronous verdict for inline use: `action` is `allow`, `redact` or `block`, plus a sanitized payload or log line |
| `GET /v1/events`, `/v1/events/{id}` | Evaluated events (filters: `status`, `service`, `min_risk`) |
| `GET /v1/stats`, `/v1/issues`, `/v1/rules` | Metrics, issue list, rule catalogue |
| `POST /v1/issues/{fingerprint}/status` | `open` / `acknowledged` / `resolved` |
| `GET /v1/report?format=json\|md` | DPO report with clause breakdown and remediation |
| `WS /ws` | Live results and issue updates |
| `GET /healthz`, `/readyz`, `/metrics` | Liveness, readiness (503 when saturated), Prometheus-style counters |

Event types and the fields they use:

| `type` | Fields |
|---|---|
| `log` | `message`, `level`, `sink`, `context` |
| `api_request`, `processing` | `endpoint`, `purpose`, `payload` or `fields`, `principal_id`, `principal_age`, `is_child`, `parental_consent` |
| `db_write` (alias of `processing` on a table) | `table`, `operation` (insert/update/delete), `purpose`, `columns` (names or `{name}` objects) or `row`/`values` (only the key names are kept, never the data), `principal_id`. Checked against the declared purpose exactly like an API payload; shows as `db:<table>.<operation>`. |
| `schema` | `table`, `columns[{name, encrypted, pii, retention}]`, `retention` |
| `erasure` | `principal_id`, `requested_at`, `stores[{name, status, residual_records}]` |
| `consent` | `principal_id`, `purpose`, `action` (`granted` / `withdrawn`) |
| `transfer` | `destination`, `destination_country`, `categories` |

Every event also takes `service`, `env` (`prod` / `staging` / `dev`), optional `id` and `ts`.

```bash
curl -X POST localhost:8000/v1/events -H 'Content-Type: application/json' -d '{
  "service":"payment-service","type":"log","level":"ERROR",
  "message":"charge failed for 9876543210, PAN ABCPE1234F"}'
```

Inline enforcement: point an API-gateway plugin or middleware at `/v1/inspect`. For a payload that collects
fields beyond its purpose it returns `action: "redact"` with `sanitized.payload` minus the extras; for
missing consent, children's data or an unapproved transfer it returns `action: "block"`.

## Live public data and online learning

**Data sources (links checked live; also shown in the dashboard's "Data sources" panel):**

| Source | Link | Used for |
|---|---|---|
| Wikimedia EventStreams, `recentchange` | https://stream.wikimedia.org/v2/stream/recentchange (docs: https://wikitech.wikimedia.org/wiki/Event_Platform/EventStreams) | Live telemetry; the online model trains on it |
| GitHub REST API, public events and commits | https://api.github.com/events (docs: https://docs.github.com/en/rest/activity/events) | Live commit-author emails; the online model trains on it |
| Loghub, `ai4privacy/pii-masking-200k` | https://github.com/logpai/loghub, https://huggingface.co/datasets/ai4privacy/pii-masking-200k | Considered for static labelled data; **not used** by this build |

Set `SENTINEL_STREAM=wikimedia` and the service connects to Wikimedia's
[EventStreams `recentchange`](https://stream.wikimedia.org/v2/stream/recentchange) feed, a free, unauthenticated,
real-time stream of every edit across Wikimedia projects (tens of events per second). Each human edit becomes a
telemetry log line (`mw.edit wiki=enwiki user=... title=... comment=...`) and goes through the same pipeline as any
other service's logs. Bot edits are skipped; load above `SENTINEL_STREAM_MAX_EPS` is shed.

- **It is public data, used as a stand-in for production logs.** Findings show the detectors working on real streaming
  text; they do not allege that Wikimedia broke any law. Evidence is masked and raw values are never stored.
- **Be a good API citizen.** Set `SENTINEL_STREAM_CONTACT` to an email or URL; Wikimedia asks API clients to identify
  themselves. Their edge rejects some HTTP clients (it answered 403 to `httpx`), so the reader uses the standard library.
- **Measured prevalence is low.** In a 30-second live sample about 1 in 400 human edits exposed personal data
  (anonymous editors shown by IP address; Wikimedia is moving anonymous editors to temporary accounts, which removes
  that exposure). Real streams are mostly clean, so the learning components are built for rare positives.

### Second live source: GitHub commit authors (`SENTINEL_STREAM=wikimedia,github`)

GitHub's public push events used to include commit author emails; they no longer do (checked live: pushes arrive with no
commit list). So the source polls `GET /events`, then fetches each pushed head commit and reads the **author email**, a
genuinely common form of personal data in the wild (git author emails are public metadata).

- **Privacy by construction.** The telemetry line is `git.commit repo=r_<hash> branch=<b> email=<addr>`. Author names,
  commit subjects and repository owners are never read into an event, and `@users.noreply.github.com` addresses (GitHub's
  pseudonymous form) are not treated as personal data. The pipeline redacts the email before anything is stored.
- **Rate limits are real.** Without a token GitHub allows 60 requests per hour, so the source is a trickle (one commit
  about every 20 seconds). Set `SENTINEL_GITHUB_TOKEN` (a fine-grained token with no scopes is enough for public data)
  for 5,000 per hour; the source spreads that budget across the hour, waits out an exhausted window, uses conditional
  requests (`ETag`) for the events poll and honours `X-Poll-Interval`. The token is sent only to `api.github.com` and is
  never logged or returned by the API.
- **Why it matters for the model.** Emails are common in commits, so this source supplies the rule-labelled positives
  the Wikimedia feed lacks, and the model can reach its trust gate.

What "training on the stream" means here, without overclaiming:

| Component | What it learns | Labels | Honest caveat |
|---|---|---|---|
| Online leak model ([backend/sentinel/learn.py](backend/sentinel/learn.py)) | Logistic regression over hashed text *shapes* (digits become length buckets), trained one event at a time with AdaGrad; rare positives are replayed | Weak supervision: the rule engine labels each line, so the model learns what rule-flagged lines look like | It measures **agreement with the rules on unseen events** (test-then-train), not ground truth. It cannot discover a leak class no rule knows, but it can flag lookalikes the rules miss (for example a private IP shaped like a leaked one) as a low-severity review hint, `ML-001`. |
| Trust gate | Review hints appear only after 2,000 events **and** at least 30 rule-labelled leaks in the scoring window **and** F1 vs rules of 0.7 or better | n/a | The dashboard shows "warming up (n/30 leaks seen)" until then. |
| Drift monitor | Each service's normal share of PII-bearing events (exponentially weighted mean and variance per 200-event window) | None needed | Raises `DRF-001` on a sudden jump, then adapts so a lasting change stops alerting. |

Only events from the live stream are ever trained on, never events posted by your applications, and features are hashed
shapes rather than text. The model persists to `SENTINEL_MODEL_PATH`. Live numbers are at `GET /v1/model` and in the
dashboard's "Live source & online learning" panel.

## Deploy on Render

The repository ships a [render.yaml](render.yaml) Blueprint.

1. Push this folder to a GitHub repository.
2. In Render choose **New, Blueprint**, select the repository, and enter `SENTINEL_STREAM_CONTACT` (an email or URL
   Wikimedia and GitHub can reach) and, ideally, `SENTINEL_GITHUB_TOKEN` (create it yourself at github.com/settings/tokens;
   never paste it anywhere else). Render generates `SENTINEL_API_KEYS` and `SENTINEL_PSEUDONYM_KEY` for you.
3. Open the service URL. The dashboard is publicly viewable (`SENTINEL_PUBLIC_READ=1`); reads are open, writes are not.
4. To post events, resolve issues or use the scenario buttons, copy `SENTINEL_API_KEYS` from the service's
   Environment tab and use the dashboard's **API key** button or an `X-API-Key` header.

Free-tier behaviour to expect: the instance sleeps after about 15 minutes without inbound requests (the outbound stream
does not keep it awake), and its disk is ephemeral, so history and the learned model reset on restart or redeploy. The
`disk` block in `render.yaml` (paid plans) keeps both. Any Docker host works too: `docker compose up --build`.

## Shift-left: catch it before it ships (CI / pre-commit)

`dpdpa-scan` runs the same rule catalogue over source code, so a leak is caught in the pull request
rather than in production logs. Findings carry the same rule id, DPDPA clause and fix as the dashboard.

```bash
pip install .                                   # provides the `dpdpa-scan` command
dpdpa-scan src/                                 # text report, exit 1 on high/critical
dpdpa-scan . --format sarif --output dpdpa.sarif --fail-on never
```

```text
payments.py:5:5  [HIGH] PII-LOG-002  DPDPA Sec. 8(5)  'pan_number' is written to a log call
    fix: Remove the raw PAN from the log statement. Log a masked form ...
```

| Detects | How |
|---|---|
| Aadhaar, PAN, card, phone, email, ID, biometric or health attributes passed to `logger.*`, `print`, `console.*`, `System.out`, `fmt.Print*` and similar | Python via its AST (precise: f-strings, `%` args, `extra={...}`, dict keys, `d["aadhaar"]`); JS/TS, Java, Kotlin, Go, Ruby, PHP, C# via a heuristic parser |
| Real identifiers hardcoded in source | The same checksum-validated detectors as the runtime engine |
| `CREATE TABLE` with PII columns and no retention/expiry column | SQL DDL parsing (RET-001) |

Values wrapped in `mask(...)`, `hash(...)`, `sha256(...)`, `token(...)`, sliced (`phone[-4:]`) or reduced with
`len(...)` are treated as safe. Suppress a reviewed line with `# dpdpa-ignore` (or `// dpdpa-ignore`), or
`dpdpa-ignore-next-line` on the line above. Tests, fixtures, vendored and build directories are skipped unless
you pass `--include-tests`; add `--exclude GLOB` for anything else. Medium findings (phone, email) are
reported but do not fail the build at the default `--fail-on high`.

**Pre-commit** (in the consuming repository's `.pre-commit-config.yaml`):

```yaml
repos:
  - repo: https://github.com/<your-org>/dpdpa-sentinel
    rev: v1.0.0
    hooks:
      - id: dpdpa-scan
```

**GitHub Actions:** [.github/workflows/dpdpa-scan.yml](.github/workflows/dpdpa-scan.yml) runs the tests, uploads SARIF
to the Security tab, and fails the build on high or critical findings. Any CI that can run a command works: the exit
codes are `0` clean, `1` gate failed, `2` configuration error.

Limits: name-based detection cannot see a value whose variable is called `x`, and non-Python parsing is
heuristic (it reports the log call's line, not the exact argument). Treat it as a strong safety net, not proof of absence.

## Extending

- **New PII pattern or field class:** add tokens under `field_classes` in [backend/config/rules.yaml](backend/config/rules.yaml); add a detector in [backend/sentinel/detectors.py](backend/sentinel/detectors.py).
- **New rule of an existing kind:** add an entry to `rules:` (id, pillar, kind, clause, remediation, snippet). No code change. Invalid configuration (unknown kind, bad severity, duplicate id, unknown purpose) fails at startup.
- **New rule kind:** write an evaluator in [backend/sentinel/engine.py](backend/sentinel/engine.py) and register it in `EVALUATORS`.
- **New purpose or service:** edit [backend/config/purposes.yaml](backend/config/purposes.yaml).
- Point `SENTINEL_CONFIG_DIR` at your own copy of `config/`.

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `SENTINEL_API_KEYS` | unset (open, logs a warning) | Comma-separated accepted keys |
| `SENTINEL_PSEUDONYM_KEY` | dev default (logs a warning) | HMAC secret for hashing principal ids |
| `SENTINEL_DB` | `data/sentinel.db` | SQLite file |
| `SENTINEL_DEMO` | `0` | Enable scenario endpoints and dashboard panel |
| `SENTINEL_QUEUE_SIZE` | `10000` | Ingest buffer before `429` |
| `SENTINEL_RETENTION_DAYS` | `30` | Retention for monitoring data (fractions allowed, e.g. `0.5`) |
| `SENTINEL_STREAM` | `off` | Live public sources, comma-separated: `wikimedia`, `github` |
| `SENTINEL_GITHUB_TOKEN` | empty | Optional GitHub token (60 to 5,000 requests/hour); never logged or exposed |
| `SENTINEL_STREAM_MAX_EPS` | `5` | Events per second analysed from the stream; the rest are shed |
| `SENTINEL_STREAM_CONTACT` | empty | Email or URL identifying you to Wikimedia |
| `SENTINEL_PUBLIC_READ` | `0` | Open the dashboard and read APIs; writes still need a key |
| `SENTINEL_OFFLINE` | `0` | `1` = offline mode: bundled datasets only, in-memory database, no network, resets on refresh |
| `SENTINEL_OFFLINE_SPEED` / `SENTINEL_OFFLINE_DIR` | `4` / `backend/offline` | Events per second while a dataset plays; folder of dataset JSON files |
| `SENTINEL_SIMULATE` / `SENTINEL_SIMULATE_RATE` | `0` / `0.5` | Background fake company services (scenarios per second), labelled as simulated on the dashboard |
| `SENTINEL_MODEL_PATH` | `data/model.json` | Where the online model is saved |
| `PORT` | unset | Used when `SENTINEL_PORT` is not set (Render supplies it) |
| `SENTINEL_CORS_ORIGINS` | `http://127.0.0.1:5173,http://localhost:5173` | Frontend origins allowed to call the API from a browser |
| `SENTINEL_FRONTEND_DIR` | `../frontend` if present | Folder the backend serves at `/` |
| `SENTINEL_HOST` / `SENTINEL_PORT` | `127.0.0.1` / `8000` | Bind address |

## Production checklist

1. Set `SENTINEL_API_KEYS` and `SENTINEL_PSEUDONYM_KEY` to real secrets; set `SENTINEL_DEMO=0`.
2. Terminate TLS in front of it (ingress, load balancer or reverse proxy). The dashboard and `/ws` should only be reachable on your internal network or behind SSO.
3. Mount a persistent volume at `/data`; back it up if you rely on the audit trail.
4. Scrape `/metrics`, alert on `sentinel_queue_depth` and `sentinel_processing_errors_total`, and use `/readyz` for readiness.
5. Review [backend/config/](backend/config/) for your organisation: purposes, approved processors, restricted countries (placeholder `XX`), and the erasure SLA (an organisational policy, not a statutory figure).

## Known limits and roadmap

- Single process with a single worker and SQLite: comfortable for thousands of events per minute. For more, partition by principal hash across workers and move the store to PostgreSQL; the `Store` class is the only persistence seam.
- Free-text detection covers Indian identifiers and common financial data. Names and postal addresses in free text are not detected without an NER model; a local model could be added behind the same `scan_text` interface.
- Erasure checks consume results reported by your erasure workflow; they do not connect to your datastores themselves. A connector layer that probes each store is the natural next step.
- Dashboard authentication is a shared API key; put SSO in front of it for multi-user deployments.
- Roadmap: drift detection when a service starts emitting new sensitive fields, breach-notification clock and draft notices under Sec. 8(6), lineage graph, scanner support for ORM model definitions and logging of whole request objects.
