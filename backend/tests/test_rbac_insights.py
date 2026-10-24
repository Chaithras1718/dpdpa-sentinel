import pytest
from fastapi.testclient import TestClient

from sentinel.app import _csv_safe, create_app
from sentinel.auth import CAPABILITIES, PERMISSIONS
from sentinel.config import Settings
from sentinel.demo import fake_aadhaar, fake_pan
from sentinel.insights import grade, sections_in

USERS = (("boss", "Admin#2026", "admin"), ("priya", "Dpo#2026x", "dpo"), ("viewer", "View#2026", "viewer"))
KEY = {"X-API-Key": "machine-key"}


@pytest.fixture()
def app_settings(tmp_path):
    return Settings(db_path=str(tmp_path / "r.db"), model_path=str(tmp_path / "m.json"), users=USERS,
                    api_keys=("machine-key",), session_secret="s3cret", demo=True)


@pytest.fixture()
def client(app_settings):
    with TestClient(create_app(app_settings)) as c:
        yield c


def as_user(client, name):
    client.cookies.clear()
    pw = {u: p for u, p, _ in USERS}[name]
    assert client.post("/v1/auth/login", json={"username": name, "password": pw}).status_code == 200


def leak(client, message, service="payment-service"):
    r = client.post("/v1/inspect", json={"service": service, "type": "log", "message": message}, headers=KEY)
    assert r.status_code == 200, r.text
    return r.json()


# ------------------------------------------------------------------ the permission matrix is what the server enforces
def test_matrix_endpoint_matches_the_code(client):
    as_user(client, "viewer")
    m = client.get("/v1/auth/roles").json()
    assert {r["role"]: set(r["permissions"]) for r in m["roles"]} == {k: set(v) for k, v in PERMISSIONS.items()}
    assert {c["key"] for c in m["capabilities"]} == set(CAPABILITIES)
    assert "users" not in m["api_key"]


def test_viewer_can_look_and_scan_but_not_act(client):
    leak(client, f"charge failed PAN {fake_pan()}")
    fp = client.get("/v1/issues", headers=KEY).json()[0]["fingerprint"]
    as_user(client, "viewer")
    assert client.get("/v1/stats").status_code == 200
    assert client.get("/v1/insights").status_code == 200
    assert client.get("/v1/ledger.csv").status_code == 200
    assert client.post("/v1/scan", json={"text": "hello"}).status_code == 200
    for method, url, body in (("post", f"/v1/issues/{fp}/status", {"status": "resolved"}),
                              ("post", "/v1/import", {"content": "x", "filename": "a.log"}),
                              ("post", "/v1/rules/PII-LOG-002/enabled", {"enabled": False}),
                              ("post", "/v1/events", {"service": "s", "type": "log", "message": "x"}),
                              ("get", "/v1/audit", None), ("get", "/v1/auth/users", None),
                              ("post", "/v1/demo/scenario/leak_card", None)):
        r = getattr(client, method)(url, **({"json": body} if body else {}))
        assert r.status_code == 403, (url, r.status_code)
    me = client.get("/v1/auth/me").json()
    assert me["role"] == "viewer" and "triage" not in me["permissions"] and me["label"] == "Read-only analyst"


def test_dpo_triages_and_imports_but_cannot_configure(client):
    leak(client, f"charge failed PAN {fake_pan()}")
    as_user(client, "priya")
    issue = client.get("/v1/issues").json()[0]
    assert client.post(f"/v1/issues/{issue['fingerprint']}/status", json={"status": "acknowledged"}).status_code == 200
    assert client.post("/v1/import", json={"content": "ERROR phone 9876543210", "filename": "a.log"}).status_code == 202
    assert client.get("/v1/audit").status_code == 200
    assert client.post("/v1/rules/PII-LOG-002/enabled", json={"enabled": False}).status_code == 403
    assert client.get("/v1/auth/users").status_code == 403
    assert client.post("/v1/events", json={"service": "s", "type": "log", "message": "x"}).status_code == 403


def test_admin_has_everything_and_machine_key_cannot_list_users(client):
    as_user(client, "boss")
    users = client.get("/v1/auth/users").json()
    assert {u["user"]: u["role"] for u in users} == {"boss": "admin", "priya": "dpo", "viewer": "viewer"}
    assert "password" not in str(users).lower()
    assert client.get("/v1/auth/users", headers=KEY).status_code == 200   # session still wins; now drop it
    client.cookies.clear()
    assert client.get("/v1/auth/users", headers=KEY).status_code == 403
    assert client.post("/v1/events", json={"service": "s", "type": "log", "message": "x"}, headers=KEY).status_code == 202


def test_unauthenticated_gets_401_not_403(client):
    client.cookies.clear()
    assert client.get("/v1/stats").status_code == 401
    assert client.post("/v1/scan", json={"text": "x"}).status_code == 401
    assert client.get("/v1/audit").status_code == 401


# ------------------------------------------------------------------ audit trail
def test_audit_trail_records_who_did_what_and_who_was_refused(client):
    client.post("/v1/auth/login", json={"username": "priya", "password": "wrong"})
    leak(client, f"charge failed PAN {fake_pan()}")
    as_user(client, "priya")
    fp = client.get("/v1/issues").json()[0]["fingerprint"]
    client.post(f"/v1/issues/{fp}/status", json={"status": "resolved"})
    client.post("/v1/rules/PII-LOG-002/enabled", json={"enabled": False})   # refused for a DPO
    client.get("/v1/ledger.csv")
    client.post("/v1/auth/logout")
    as_user(client, "boss")
    log = client.get("/v1/audit").json()
    actions = [(e["actor"], e["action"]) for e in log]
    assert ("priya", "login_failed") in actions and ("priya", "login") in actions
    assert ("priya", "issue_resolved") in actions and ("priya", "denied") in actions
    assert ("priya", "export_ledger") in actions and ("priya", "logout") in actions
    denied = next(e for e in log if e["action"] == "denied")
    assert "configure" in denied["detail"] and denied["role"] == "dpo"


# ------------------------------------------------------------------ detection modules (rule toggles)
def test_admin_can_switch_a_rule_off_and_on_and_it_persists(client, app_settings):
    pan = fake_pan()
    assert leak(client, f"x {pan}")["status"] == "violation"
    as_user(client, "boss")
    rules = {r["id"]: r for r in client.get("/v1/rules").json()}
    assert rules["PII-LOG-002"]["enabled"] is True and rules["PII-LOG-002"]["hits"] >= 1
    assert client.post("/v1/rules/PII-LOG-002/enabled", json={"enabled": False}).status_code == 200
    assert leak(client, f"x {fake_pan()}")["status"] == "compliant"           # not detected while off
    assert client.post("/v1/rules/NOPE/enabled", json={"enabled": False}).status_code == 404
    # survives a restart
    with TestClient(create_app(app_settings)) as c2:
        as_user(c2, "boss")
        assert {r["id"]: r["enabled"] for r in c2.get("/v1/rules").json()}["PII-LOG-002"] is False
        assert c2.post("/v1/rules/PII-LOG-002/enabled", json={"enabled": True}).status_code == 200
        assert leak(c2, f"x {fake_pan()}")["status"] == "violation"


# ------------------------------------------------------------------ insights
def test_sections_and_grade():
    assert sections_in("DPDPA Sec. 8(7) & 12(3)") == {"8(7)"}
    assert sections_in("DPDPA Sec. 4(1) & 5(1)") == {"4", "5"}
    assert sections_in("DPDPA Sec. 6(6)") == {"6"} and sections_in("DPDPA Sec. 16(1)") == {"16"}
    assert [grade(x)["letter"] for x in (95, 85, 75, 60, 20)] == ["A", "B", "C", "D", "F"]


def test_health_drops_with_issues_and_recovers_when_resolved(client):
    as_user(client, "priya")
    base = client.get("/v1/insights").json()
    assert base["grade"]["letter"] == "A" and all(s["score"] == 100 for s in base["sections"])
    client.cookies.clear()          # a signed-in person's role always wins over the machine key, so send as the service
    leak(client, f"x {fake_pan()}")
    as_user(client, "priya")
    after = {s["key"]: s for s in client.get("/v1/insights").json()["sections"]}
    assert after["8(5)"]["score"] < 100 and after["8(5)"]["open_issues"] == 1 and after["6"]["score"] == 100
    for i in client.get("/v1/issues").json():
        client.post(f"/v1/issues/{i['fingerprint']}/status", json={"status": "resolved"})
    assert {s["key"]: s["score"] for s in client.get("/v1/insights").json()["sections"]}["8(5)"] == 100


def test_aadhaar_vault_separates_real_numbers_from_lookalikes(client):
    real = fake_aadhaar()
    fake = "2345 6789 0123" if not __import__("sentinel.detectors", fromlist=["x"]).verhoeff_valid("234567890123") else "2345 6789 0124"
    leak(client, f"kyc ok aadhaar={real[:4]} {real[4:8]} {real[8:]}")
    leak(client, f"order ref {fake}")
    as_user(client, "viewer")
    v = client.get("/v1/insights").json()["vault"]
    assert v["candidates"] == 2 and v["valid"] == 1 and v["lookalikes"] == 1
    assert v["last_masked"].startswith("aadhaar: XXXX") and real not in str(v)


def test_data_stores_come_from_reported_schemas(client):
    leak(client, "x")   # make sure the pipeline is warm
    good = {"service": "customer-db", "type": "schema", "table": "customers", "retention": {"ttl_days": 365},
            "columns": [{"name": "email"}, {"name": "aadhaar_token", "encrypted": True}]}
    bad = {"service": "data-platform", "type": "schema", "table": "analytics_customers",
           "columns": [{"name": "email"}, {"name": "pan_number", "encrypted": False}]}
    for ev in (good, bad):
        assert client.post("/v1/inspect", json=ev, headers=KEY).status_code == 200
    as_user(client, "viewer")
    rows = {r["table"]: r for r in client.get("/v1/stores").json()}
    assert rows["customers"]["retention"] is True and rows["customers"]["status"] == "compliant"
    assert rows["analytics_customers"]["retention"] is False and rows["analytics_customers"]["status"] == "violation"
    assert "pan_number" in rows["analytics_customers"]["plaintext_sensitive"]


def test_ledger_and_csv_are_masked_and_spreadsheet_safe(client):
    pan = fake_pan()
    leak(client, f"x {pan}")
    as_user(client, "viewer")
    rows = client.get("/v1/ledger").json()
    assert rows and rows[0]["rule_id"] == "PII-LOG-002" and pan not in str(rows)
    csv_text = client.get("/v1/ledger.csv")
    assert csv_text.headers["content-disposition"].startswith("attachment") and pan not in csv_text.text
    assert csv_text.text.splitlines()[0].startswith("time,service,rule_id")
    assert _csv_safe("=HYPERLINK(\"x\")") == "'=HYPERLINK(\"x\")" and _csv_safe("plain") == "plain" and _csv_safe("-1+1") == "'-1+1"


def test_org_panel(client):
    as_user(client, "viewer")
    o = client.get("/v1/org").json()
    assert o["name"].startswith("ShopEasy") and o["rules"] >= 20


# ------------------------------------------------------------------ scanner
def test_scanner_returns_masked_findings_only(client):
    pan, a = fake_pan(), fake_aadhaar()
    text = f"line one is fine\npan={pan} phone=9876543210\naadhaar {a}\nmail ravi.k@example.org"
    as_user(client, "viewer")
    r = client.post("/v1/scan", json={"text": text}).json()
    assert r["lines"] == 4 and r["flagged_lines"] == 3
    assert {"pan", "mobile", "aadhaar", "email"} <= set(r["by_type"])
    assert pan not in str(r) and a not in str(r) and "9876543210" not in str(r) and "ravi.k@example" not in str(r)
    f = next(x for x in r["findings"] if x["type"] == "pan")
    assert text.splitlines()[f["line"] - 1][f["start"]:f["end"]] == pan   # positions let the browser mask locally
    assert r["severity"]["critical"] >= 1 and r["fixes"] and r["aadhaar"]["valid"] == 1


def test_scanner_is_stateless_and_bounded(client):
    as_user(client, "viewer")
    client.post("/v1/scan", json={"text": f"pan {fake_pan()}"})
    assert client.get("/v1/stats").json()["total"] == 0                      # nothing was added to the dashboard
    assert client.post("/v1/scan", json={"text": "a\n" * 50_001}).status_code == 413
    assert client.post("/v1/scan", json={"text": "x" * 2_000_001}).status_code == 422
