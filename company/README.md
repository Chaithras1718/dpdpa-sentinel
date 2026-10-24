# ShopEasy: the monitored company

A small online store with a real database and role-based staff access. DPDPA Sentinel watches it, so
the numbers on the Sentinel dashboard have a **real cause**: something a customer or staff member actually did.

```
 Customers  â”€â”€â–º  Storefront  â”€â”
 (browser)       :9000/        â”‚  signups, orders, consent changes,       â”Œâ”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”
                               â”œâ”€ erasure runs, staff access, app logs â”€â”€â–º  DPDPA Sentinel :8000   â”‚
 Staff      â”€â”€â–º  Staff console â”˜  (sent as telemetry, never blocking)    â”‚  rules, risk, dashboard â”‚
 (4 roles)       :9000/staff                                              â””â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”˜
        SQLite database: customers, orders, consents, erasure requests, analytics copy, search index, audit log
```

## Run it (VS Code)

1. **Run and Debug**, choose **Company demo (ShopEasy + Sentinel)**, press F5. This starts
   Sentinel on http://127.0.0.1:8000 (no fake simulator) and the shop on **http://127.0.0.1:9000**.
2. Customers: http://127.0.0.1:9000 . Staff: http://127.0.0.1:9000/staff . Monitor: http://127.0.0.1:8000

Terminal alternative (two terminals; set `SENTINEL_API_KEYS` / `SENTINEL_KEY` to the same value):

```powershell
cd backend; $env:SENTINEL_DEMO="1"; $env:SENTINEL_PUBLIC_READ="1"; $env:SENTINEL_API_KEYS="shop-dev-key"; py -m sentinel
cd company; $env:SENTINEL_KEY="shop-dev-key"; py -m shopeasy
```

## Staff roles (local demo accounts)

| Username | Password | Role | Can do |
|---|---|---|---|
| `admin` | `100100` | Administrator | Everything: all fields, execute erasures, newsletter job, staff accounts, engineering switches |
| `support` | `200200` | Support agent | Customer name, email, phone and order status; raise erasure requests |
| `finance` | `300300` | Finance | Orders and payments; customer name and **masked** email |
| `dpo` | `400400` | Compliance officer | Consent, erasure, retention and access registers; link to the Sentinel dashboard |

These are demo credentials for local use only. Replace them with `SHOP_STAFF="user:password:role:Full Name,..."`
and set `SHOP_SESSION_SECRET` before showing this to anyone else. Roles are enforced on the server: the browser never
receives a field its role may not see, and a denied attempt is itself logged.

## Why the Sentinel numbers now mean something

| Action in ShopEasy | What Sentinel receives | Sentinel checks |
|---|---|---|
| Customer signs up | Which **fields** the form collected, plus a consent event if they ticked the newsletter box | Fields vs the declared purpose (Sec. 6(1)), consent on record |
| Customer places an order | Order and payment requests (field names only) | Purpose limitation per service |
| Customer unsubscribes | A consent-withdrawn event | Later marketing is checked against it (Sec. 6(6)) |
| Admin executes an erasure | The result of **probing each store** (main DB, analytics copy, search index) | Anything left behind (Sec. 8(7), 12(3)) |
| Support or finance opens a list | The field names returned to that role | That each role sees only what its purpose needs |
| App writes a log line | The exact line, as a log shipper would | Raw email, phone, IDs in logs (Sec. 8(5)) |
| App starts or a switch changes | The real database schema, with retention and encryption labels | PII tables without retention (Sec. 8(7)) |

Customer values never leave the shop in telemetry, except inside log lines, because log lines are exactly what a
leak looks like. A test enforces this.

## Try it: make Sentinel react

Sign in as `admin`, open **Engineering switches**, turn one on, do the action, watch the Sentinel dashboard.

| Switch | Then do this | Sentinel raises |
|---|---|---|
| Verbose debug logging | Sign up on the store | PII-LOG-004, PII-LOG-005 |
| Signup collects DOB and Aadhaar | Sign up with those fields (they appear on the form) | PUR-001, PUR-002 |
| Send data to an unvetted vendor | Sign up or order | XBR-001 |
| Marketing list not synced | Subscribe, then unsubscribe, then Admin actions â†’ Send newsletter | CON-002 |
| Erasure forgets the analytics copy | Request deletion on the store, then Execute in Consent & erasure | ERA-001 |
| Analytics copy has a retention label (turn OFF) | Nothing more | RET-001 |

The vendor transfer is simulated: no request is sent to it. Turn the switches off again afterwards.
With every switch off, normal shopping, staff browsing and erasure produce **no violations** (tests prove it).

## Tests

```powershell
py -m pytest -q company/tests
```

18 tests, including ones that feed everything the shop emits into Sentinel's real rule engine and assert the exact
verdict for each switch.

## Limits

- Backups are not modelled as an erasure store; real systems must also expire backups.
- Customers do not log in; forms identify them by email, which a real store would verify first.
- SQLite is for the demo; a production shop would use a server database with encryption at rest.

