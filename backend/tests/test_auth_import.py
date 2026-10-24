import time

import pytest
from fastapi.testclient import TestClient

from sentinel.app import create_app
from sentinel.auth import MAX_FAILS, parse_users
from sentinel.config import Settings
from sentinel.importer import build_events


@pytest.fixture()
def secured(tmp_path):
    settings = Settings(db_path=str(tmp_path / "s.db"), model_path=str(tmp_path / "m.json"), pseudonym_key="k",
                        api_keys=("secret",), session_secret="s3",
                        users=(("admin", "Admin#1", "admin"), ("viewer", "View#1", "viewer")))
    with TestClient(create_app(settings)) as c:
        yield c


def login(c, user, pw):
    return c.post("/v1/auth/login", json={"username": user, "password": pw})


def wait_for(c, n, timeout=5):
    end = time.time() + timeout
    while time.time() < end:
        if c.get("/v1/stats").json()["total"] >= n:
            return
        time.sleep(0.05)
    raise AssertionError("events not processed in time")


def test_parse_users():
    assert parse_users("a:pw:admin, b:p:w:d:viewer ,c:x") == (("a", "pw", "admin"), ("b", "p:w:d", "viewer"), ("c", "x", "admin"))


def test_login_flow(secured):
    c = secured
    assert c.get("/v1/auth/config").json()["login_required"] is True
    assert c.get("/v1/stats").status_code == 401
    assert c.get("/v1/auth/me").status_code == 401
    assert login(c, "admin", "wrong").status_code == 401
    assert login(c, "nobody", "x").status_code == 401
    r = login(c, "admin", "Admin#1")
    assert r.status_code == 200 and r.json() == {"user": "admin", "role": "admin"}
    assert "httponly" in r.headers["set-cookie"].lower()
    assert c.get("/v1/stats").status_code == 200
    assert c.get("/v1/auth/me").json()["user"] == "admin"
    c.post("/v1/auth/logout")
    assert c.get("/v1/stats").status_code == 401


def test_tampered_cookie_rejected(secured):
    c = secured
    login(c, "viewer", "View#1")
    token = c.cookies.get("sentinel_session")
    body, sig = token.rsplit(".", 1)
    c.cookies.set("sentinel_session", body + "." + "0" * len(sig))
    assert c.get("/v1/stats").status_code == 401


def test_viewer_is_read_only_and_api_key_still_works(secured):
    c = secured
    login(c, "viewer", "View#1")
    assert c.get("/v1/stats").status_code == 200
    ev = {"service": "s", "type": "log", "message": "hello"}
    assert c.post("/v1/events", json=ev).status_code == 403
    assert c.post("/v1/import", json={"content": "a line"}).status_code == 403
    c.post("/v1/auth/logout")
    assert c.post("/v1/events", json=ev, headers={"X-API-Key": "secret"}).status_code == 202


def test_lockout_after_repeated_failures(secured):
    c = secured
    for _ in range(MAX_FAILS):
        assert login(c, "admin", "bad").status_code == 401
    assert login(c, "admin", "Admin#1").status_code == 429


def test_login_disabled_without_users(tmp_path):
    with TestClient(create_app(Settings(db_path=str(tmp_path / "o.db"), model_path=str(tmp_path / "m.json")))) as c:
        assert c.get("/v1/auth/config").json()["login_required"] is False
        assert login(c, "a", "b").status_code == 404
        assert c.get("/v1/auth/me").json()["role"] == "admin"


def test_import_log_file_flags_pii(secured):
    c = secured
    login(c, "admin", "Admin#1")
    text = "INFO started\nERROR charge failed for 9876543210, PAN ABCPE1234F\nINFO done\n"
    r = c.post("/v1/import", json={"filename": "payments.log", "content": text})
    assert r.status_code == 202
    body = r.json()
    assert body["kind"] == "log" and body["accepted"] == 3 and body["service"] == "import-payments"
    wait_for(c, 3)
    assert c.get("/v1/events", params={"status": "violation"}).json()


def test_import_csv_flags_unneeded_fields(secured):
    c = secured
    login(c, "admin", "Admin#1")
    csv_text = "name,email,aadhaar\nAsha,a@example.com,2345 6789 0127\n"
    r = c.post("/v1/import", json={"filename": "subscribers.csv", "content": csv_text, "purpose": "newsletter"})
    assert r.status_code == 202 and r.json()["kind"] == "csv"
    wait_for(c, 2)
    rules = {v["rule_id"] for e in c.get("/v1/events", params={"status": "violation"}).json() for v in e["violations"]}
    assert any(rid.startswith("PUR") for rid in rules)


def test_import_validation(secured):
    c = secured
    login(c, "admin", "Admin#1")
    assert c.post("/v1/import", json={"content": "   "}).status_code == 422
    assert c.post("/v1/import", json={"content": "x", "kind": "zip"}).status_code == 422
    assert c.post("/v1/import", json={"content": "x", "purpose": "nope"}).status_code == 422
    assert c.post("/v1/import", json={"content": "x", "env": "moon"}).status_code == 422
    assert c.post("/v1/import", json={"filename": "e.json", "content": "{not json"}).status_code == 422


def test_sql_ddl_detects_missing_retention():
    ddl = """CREATE TABLE customers (
        id INT PRIMARY KEY,
        phone VARCHAR(15),
        email VARCHAR(80)
    );
    -- retention: 90d
    CREATE TABLE sessions (id INT, phone VARCHAR(15), expires_at TIMESTAMP);"""
    kind, events, _ = build_events("db.sql", ddl)
    assert kind == "sql" and [e["table"] for e in events] == ["customers", "sessions"]
    assert not events[0].get("retention") and events[1]["columns"][2]["retention"]
    assert [c["name"] for c in events[0]["columns"]] == ["id", "phone", "email"]


def test_events_json_defaults():
    kind, events, _ = build_events("e.jsonl", '{"message": "hi"}\n{"type": "log", "service": "x", "message": "y"}\n')
    assert kind == "events" and events[0]["type"] == "log" and events[0]["service"] == "import-e" and events[1]["service"] == "x"
