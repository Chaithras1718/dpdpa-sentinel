# How to present the 4 deliverables (about 6 minutes)

Open before you start: staff page (http://127.0.0.1:9000/staff) signed in as `dpo` / `400400` (lands in the engine),
and a second tab on the admin page (http://127.0.0.1:9000/admin) signed in as `admin` / `100100`.

## About the 71/100 score (say this, do not hide it)
The score is real: an average of each service's health, and every OPEN issue lowers its service. The demo traffic is built
to contain violations, so a monitor that showed 100 would be the suspicious one. Use it as the "before" in a before/after:
1. Show 71/100, grade D, and the list of open issues.
2. As the compliance officer, open an issue, read the remediation, and mark it **Resolved**.
3. Resolve the critical ones first. The score and grade climb live. That is the whole product story: detect, fix, improve.
Do not edit the score to look better. If a judge asks, the formula is in backend/sentinel/store.py and insights.py.

## Deliverable 1: Ingestion Gateway / Pipeline  (30 s)
Say: "Any system posts structured events to one endpoint." Show: ShopEasy store traffic arriving (Live pipeline tab), and
the endpoint `POST /v1/events` (batch: `/v1/events/batch`, API-key protected). Sources: API requests, database writes (db_write: table, operation, columns written, never the values), logs, schema changes,
erasure requests, consent events, cross-border transfers.

## Deliverable 2: Compliance Engine  (90 s)
Say: "A modular, rule-based engine: each rule is a YAML entry mapped to a DPDPA section." Show: Data stores & detection tab,
and backend/config/rules.yaml (22 rules). Detectors use checksums (Aadhaar Verhoeff, cards Luhn, PAN format) so random numbers
are not flagged. Be straight about "LLM-assisted": the detection is rule-based by design (explainable); the learning component
is a small local model trained on live public streams that suggests what to review. It is not a large language model.

Pillar 1 covers both APIs and database writes: a signup that INSERTs Aadhaar into a table whose purpose is account creation is flagged at the database layer on its own (PUR-001). Demo it with the scenario button "Database write stores extra ID columns" (needs SENTINEL_DEMO=1) or switch on the store's "collect KYC on signup" fault.

## Deliverable 3: Live Sentinel Dashboard  (90 s)
Show: Overview tab: events evaluated, compliant vs violations, compliance rate, per-section health (§4 to §9), live event feed
with severity and clause, e.g. "PII-LOG-002 · DPDPA Sec. 8(5)". Click Violations and High+ filters.

## Deliverable 4: Remediation Advisor  (90 s)
Show: click any violation. It gives the evidence (masked), why it matters (clause text), the fix, and a code snippet.
Then Resolve it and watch the score move (see above). Mention the CI/pre-commit scanner (backend/sentinel/scan.py) that
catches the same mistakes in source code before they ship.

## Roles and access (60 s, shows maturity)
Staff window and admin window are separate sign-ins. The administrator approves new people and assigns roles. Only the
Compliance officer (DPO), the Data Privacy & Compliance Team and administrators reach the engine; support and finance cannot.
Show: admin page, approve a new sign-up as Compliance officer, then that person signs in and lands in the engine.

## Honest limits to state
Traffic is simulated (clearly labelled on the dashboard). Findings are indicators for review, not legal advice. Free web
hosting forgets sign-ups on restart.

