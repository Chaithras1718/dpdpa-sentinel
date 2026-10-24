import time

import pytest
from fastapi.testclient import TestClient

from sentinel import demo
from sentinel.app import create_app
from sentinel.config import Settings


def wait_for(client, n, timeout=5):
    end = time.time() + timeout
    while time.time() < end:
        if client.get("/v1/stats").json()["total"] >= n:
            return
        time.sleep(0.05)
    raise AssertionError("events not processed in time")


def test_auth_required(tmp_path):
    settings = Settings(db_path=str(tmp_path / "a.db"), api_keys=("secret",))
    with TestClient(create_app(settings)) as c:
        assert c.get("/healthz").status_code == 200
        assert c.get("/v1/stats").status_code == 401
        assert c.get("/v1/stats", headers={"X-API-Key": "nope"}).status_code == 401
        assert c.get("/v1/stats", headers={"Authorization": "Bearer secret"}).status_code == 200
        assert c.post("/v1/events", json={"service": "s", "type": "log", "message": "x"}).status_code == 401


def test_ingest_to_dashboard_flow(client):
    r = client.post("/v1/events", json=demo.leak_pan_phone()[0])
    assert r.status_code == 202
    wait_for(client, 1)
    events = client.get("/v1/events", params={"status": "violation"}).json()
    assert events and events[0]["violations"][0]["clause"].startswith("DPDPA")
    detail = client.get(f"/v1/events/{events[0]['id']}").json()
    assert detail["violations"][0]["remediation"]
    assert client.get("/v1/events/nope").status_code == 404


def test_batch_and_validation(client):
    batch = [e for fn in (demo.clean_signup, demo.leak_card) for e in fn()]
    r = client.post("/v1/events/batch", json=batch)
    assert r.status_code == 202 and r.json()["accepted"] == len(batch)
    assert client.post("/v1/events", json={"service": "s", "type": "consent"}).status_code == 422
    assert client.post("/v1/events", json={"service": "s", "type": "bogus"}).status_code == 422
    assert client.post("/v1/events/batch", json=[{"service": "s", "type": "log", "message": "x"}] * 501).status_code == 413


def test_inspect_inline_verdict(client):
    consent, ev = demo.purpose_creep()
    assert client.post("/v1/inspect", json=consent).json()["action"] == "allow"
    body = client.post("/v1/inspect", json=ev).json()
    assert body["status"] == "violation" and body["action"] == "redact"
    assert set(body["sanitized"]["payload"]) == {"name", "email"}
    clean = client.post("/v1/inspect", json=demo.clean_payment_log()[0]).json()
    assert clean["status"] == "compliant" and clean["action"] == "allow" and clean["sanitized"] is None


def test_issue_workflow_and_report(client):
    client.post("/v1/events/batch", json=demo.schema_no_retention() + demo.erasure_residual())
    wait_for(client, 2)
    issues = client.get("/v1/issues").json()
    assert len(issues) >= 3
    fp = issues[0]["fingerprint"]
    assert client.post(f"/v1/issues/{fp}/status", json={"status": "acknowledged"}).status_code == 200
    assert client.post(f"/v1/issues/{fp}/status", json={"status": "weird"}).status_code == 422
    assert client.post("/v1/issues/zzz/status", json={"status": "open"}).status_code == 404
    rep = client.get("/v1/report").json()
    assert rep["summary"]["violations"] == 2 and rep["issues"]
    md = client.get("/v1/report", params={"format": "md"})
    assert "# DPDPA Compliance Report" in md.text and "not legal advice" in md.text


def test_websocket_live_push(client):
    with client.websocket_connect("/ws?key=secret") as ws:
        client.post("/v1/events", json=demo.leak_card()[0])
        msg = ws.receive_json()
        assert msg["kind"] == "result" and msg["event"]["status"] == "violation"
    with pytest.raises(Exception):
        with client.websocket_connect("/ws?key=wrong"):
            pass


def test_demo_scenarios_and_metrics(client):
    assert len(client.get("/v1/demo/scenarios").json()) == len(demo.SCENARIOS)
    assert client.post("/v1/demo/scenario/child_ads").status_code == 202
    assert client.post("/v1/demo/scenario/nope").status_code == 404
    wait_for(client, 2)
    assert "sentinel_events_processed_total" in client.get("/metrics").text


def test_backpressure_returns_429(tmp_path):
    settings = Settings(db_path=str(tmp_path / "q.db"), queue_size=1)
    with TestClient(create_app(settings)) as c:
        # one request enqueues synchronously, so the worker cannot drain between items
        r = c.post("/v1/events/batch", json=[{"service": "s", "type": "log", "message": "hello"}] * 20).json()
        assert r["accepted"] >= 1 and r["rejected"] > 0
        assert r["errors"][0]["status"] == 429
        assert c.get("/readyz").status_code in (200, 503)
