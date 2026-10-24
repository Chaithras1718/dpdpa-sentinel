import asyncio
import ipaddress
import random

import pytest
from fastapi.testclient import TestClient

from sentinel.app import create_app
from sentinel.config import Settings
from sentinel.detectors import scan_text
from sentinel.learn import DriftMonitor, OnlineLeakModel, features, shape
from sentinel.models import Event
from sentinel.pipeline import Pipeline
from sentinel.store import Store
from sentinel.stream import RateLimiter, StreamStatus, change_to_event, consume


def rand_ip(rng):
    while True:
        ip = ".".join(str(rng.randint(1, 254)) for _ in range(4))
        if ipaddress.ip_address(ip).is_global:
            return ip


def ip_hits(text):
    return [f for f in scan_text(text) if f.type == "ip" and f.confidence >= 0.5]


# ------------------------------------------------------------------ IP detector
def test_ip_detection_and_masking():
    f = ip_hits("mw.edit wiki=enwiki user=45.33.32.156 title=Foo")
    assert len(f) == 1 and f[0].masked == "X.X.X.156"
    assert ip_hits("client 2a00:1450:4009:81c::200e connected")


def test_ip_false_positives_suppressed():
    assert not ip_hits("user=10.1.2.3 internal")          # private range
    assert not ip_hits("started at 12:34:56 today")        # time of day
    assert not ip_hits("mac aa:bb:cc:dd:ee:ff")            # hardware address
    assert not ip_hits("released v1.2.3.4 yesterday")      # version string
    assert not ip_hits("127.0.0.1 localhost")


# ------------------------------------------------------------------ features and model
def test_shape_and_features_are_content_free_and_stable():
    assert shape("203.0.113.5") == "#3.#1.#3.#1"
    assert shape("jo@example.org") == "a@a.a"
    assert features("user=1.2.3.4 x") == features("user=1.2.3.4 x")


def test_model_learns_from_rule_labels_and_generalises():
    rng = random.Random(7)
    m = OnlineLeakModel(min_samples=500, window=1000)
    names = ["Alice", "Bob_42", "Carol", "dave", "Eve99", "Mallory"]

    def msg(leak):
        who = rand_ip(rng) if leak else rng.choice(names)
        return f"mw.edit wiki=enwiki user={who} title=Page{rng.randint(1, 999)} comment=fix typo"

    for _ in range(3000):
        text = msg(rng.random() < 0.2)
        m.learn(text, bool(ip_hits(text)))          # the rule engine is the teacher
    met = m.metrics()
    assert met["trusted"] and met["f1"] > 0.9 and met["samples"] == 3000
    assert m.predict(msg(True)) > 0.9 and m.predict(msg(False)) < 0.2


def test_model_not_trusted_without_enough_leaks_to_measure():
    m = OnlineLeakModel(min_samples=100)
    for i in range(1000):
        m.learn(f"user=Name{i} title=x", False)
    for i in range(3):
        m.learn(f"user=8.8.{i}.9 title=x", True)
    assert m.metrics()["window_positives"] == 3 and not m.trusted()


def test_bot_edits_are_skipped_by_default():
    d = {"wiki": "enwiki", "type": "edit", "user": "SomeBot", "bot": True}
    assert change_to_event(d) is None and change_to_event(d, include_bots=True) is not None


def test_model_not_trusted_when_cold():
    m = OnlineLeakModel()
    assert not m.trusted() and m.metrics()["samples"] == 0


def test_model_persistence_roundtrip(tmp_path):
    m = OnlineLeakModel(min_samples=10)
    for i in range(200):
        m.learn(f"user=8.8.{i % 250}.1 x" if i % 3 == 0 else f"user=name{i} x", i % 3 == 0)
    path = tmp_path / "m.json"
    m.save(path)
    m2 = OnlineLeakModel.load(path)
    assert m2.samples == 200
    assert m2.predict("user=8.8.9.1 x") == pytest.approx(m.predict("user=8.8.9.1 x"), abs=1e-3)
    assert OnlineLeakModel.load(tmp_path / "missing.json").samples == 0
    (tmp_path / "bad.json").write_text("{not json")
    assert OnlineLeakModel.load(tmp_path / "bad.json").samples == 0


# ------------------------------------------------------------------ drift
def test_drift_alerts_once_on_jump_then_adapts():
    d = DriftMonitor(window=100, warmup=4)
    alerts = []
    rng = random.Random(1)
    for _ in range(8):                                   # stable ~10% baseline
        for _ in range(100):
            a = d.observe("svc", rng.random() < 0.10)
            alerts.append(a) if a else None
    assert alerts == []
    for _ in range(4):                                   # jumps to ~60%
        for _ in range(100):
            a = d.observe("svc", rng.random() < 0.60)
            alerts.append(a) if a else None
    assert 1 <= len(alerts) <= 2
    assert alerts[0]["service"] == "svc" and alerts[0]["fraction"] > alerts[0]["baseline"] + 0.3
    assert d.snapshot()[0]["service"] == "svc"


# ------------------------------------------------------------------ pipeline integration
@pytest.fixture()
def live_pipeline(cfg):
    store = Store(":memory:")
    p = Pipeline(cfg, store, "k", OnlineLeakModel(min_samples=500), DriftMonitor(window=100, warmup=3))
    yield p
    store.close()


def stream_event(user, rng=None):
    return {"wiki": "enwiki", "type": "edit", "user": user, "title": "Foo", "comment": "x", "timestamp": 1_700_000_000,
            "meta": {"id": f"id-{random.random()}"}}


def test_end_to_end_learning_review_hint_and_drift(live_pipeline):
    rng = random.Random(3)
    p = live_pipeline
    for i in range(2500):
        user = rand_ip(rng) if rng.random() < 0.2 else f"User{rng.randint(1, 500)}"
        ev = change_to_event(stream_event(user))
        p.process(ev)
    assert p.model.trusted()

    # A private address: the IP rule deliberately ignores it, but the learned shape says "looks like a leak".
    ev = change_to_event(stream_event("10.4.5.6"))
    result, _ = p.process(ev)
    ids = {v["rule_id"] for v in result.violations}
    assert "ML-001" in ids and not any(i.startswith("PII-") for i in ids)
    assert p.model.suspects >= 1

    # A real public IP is explained by the concrete rule, so the advisory rule stays quiet.
    result, rec = p.process(change_to_event(stream_event("45.33.32.156")))
    ids = {v["rule_id"] for v in result.violations}
    assert "PII-LOG-007" in ids and "ML-001" not in ids
    assert "45.33.32.156" not in str(rec)


def test_drift_event_generated_through_pipeline(live_pipeline):
    rng = random.Random(5)
    p = live_pipeline
    for i in range(500):
        p.process(change_to_event(stream_event("User1" if rng.random() > 0.05 else rand_ip(rng))))
    for i in range(300):
        p.process(change_to_event(stream_event(rand_ip(rng))))
    pending = p.drain_pending()
    assert pending and pending[0]["type"] == "drift"
    assert pending[0]["violations"][0]["rule_id"] == "DRF-001"
    assert p.drain_pending() == []


# ------------------------------------------------------------------ stream mapping and consumption
def test_change_to_event_mapping():
    ev = change_to_event({"wiki": "hiwiki", "type": "edit", "user": "203.0.113.9", "title": "भारत\x00",
                          "comment": "a\nb", "timestamp": 1_700_000_000, "meta": {"id": "abc"}})
    assert ev.service == "wiki-hiwiki" and ev.type == "log" and ev.sink == "public"
    assert ev.id == "wm-abc" and ev.ts == 1_700_000_000 and ev._train is True
    assert "\x00" not in ev.message and "\n" not in ev.message and "user=203.0.113.9" in ev.message
    assert change_to_event({"wiki": "xxwiki", "type": "edit", "user": "u"}).service == "wiki-other"
    assert change_to_event({"wiki": "enwiki", "type": "edit"}) is None


def test_consume_parses_sse_and_sheds_load():
    import json
    lines = [": heartbeat", "event: message", "id: [1]"] + [
        "data: " + json.dumps(stream_event(f"User{i}")) for i in range(10)] + ["data: not-json", "data: {}"]

    async def gen():
        for ln in lines:
            yield ln

    got, status = [], StreamStatus()
    now = [0.0]
    limiter = RateLimiter(1.0, clock=lambda: now[0])     # capacity 2 tokens, no refill while the clock is frozen
    asyncio.run(consume(gen(), lambda ev: got.append(ev) or True, status, limiter))
    # 12 data lines: 10 valid (2 pass the cap, 8 are shed), one unparseable (ignored), one unusable `{}` (skipped)
    assert len(got) == 2 and status.accepted == 2 and status.dropped == 8
    assert status.skipped == 1 and status.received == 12

    got.clear()
    asyncio.run(consume(gen(), lambda ev: got.append(ev) or True, StreamStatus(), RateLimiter(1000.0)))
    assert len(got) == 10  # junk lines are skipped, valid ones all pass when under the cap


def test_rate_limiter_refills():
    now = [0.0]
    rl = RateLimiter(2.0, clock=lambda: now[0])
    assert [rl.allow() for _ in range(5)] == [True, True, True, True, False]
    now[0] = 1.0
    assert rl.allow()


# ------------------------------------------------------------------ API surface
def test_public_read_mode(tmp_path):
    s = Settings(db_path=str(tmp_path / "p.db"), api_keys=("secret",), public_read=True, model_path=str(tmp_path / "m.json"))
    with TestClient(create_app(s)) as c:
        assert c.get("/v1/stats").status_code == 200
        assert c.get("/v1/events").status_code == 200
        body = c.get("/v1/model").json()
        assert body["model"]["samples"] == 0 and body["stream"]["connected"] is False
        assert c.post("/v1/events", json={"service": "s", "type": "log", "message": "x"}).status_code == 401
        assert c.post("/v1/issues/x/status", json={"status": "open"}).status_code == 401
        assert c.get("/v1/report").status_code == 200
        with c.websocket_connect("/ws"):
            pass


def test_background_simulator_produces_labelled_traffic(tmp_path):
    import time
    s = Settings(db_path=str(tmp_path / "s.db"), simulate=True, simulate_rate=50.0, model_path=str(tmp_path / "m.json"))
    with TestClient(create_app(s)) as c:
        end = time.time() + 5
        while time.time() < end and c.get("/v1/stats").json()["total"] < 20:
            time.sleep(0.1)
        assert c.get("/v1/stats").json()["total"] >= 20
        assert c.get("/v1/model").json()["simulator"]["enabled"] is True


def test_backend_serves_frontend_and_allows_dev_server_cors(tmp_path):
    s = Settings(db_path=str(tmp_path / "f.db"), model_path=str(tmp_path / "m.json"))
    with TestClient(create_app(s)) as c:
        page = c.get("/")
        assert page.status_code == 200 and "DPDPA Sentinel" in page.text and page.headers["cache-control"] == "no-store"
        assert "SENTINEL_API_BASE" in c.get("/config.js").text
        ok = c.options("/v1/stats", headers={"Origin": "http://127.0.0.1:5173", "Access-Control-Request-Method": "GET",
                                             "Access-Control-Request-Headers": "x-api-key"})
        assert ok.headers.get("access-control-allow-origin") == "http://127.0.0.1:5173"
        bad = c.options("/v1/stats", headers={"Origin": "http://evil.example", "Access-Control-Request-Method": "GET"})
        assert "access-control-allow-origin" not in bad.headers


def test_api_only_mode_when_no_frontend(tmp_path):
    s = Settings(db_path=str(tmp_path / "g.db"), model_path=str(tmp_path / "m.json"), frontend_dir=str(tmp_path / "none"))
    with TestClient(create_app(s)) as c:
        assert c.get("/").json()["service"] == "dpdpa-sentinel"


def test_private_mode_still_requires_key(tmp_path):
    s = Settings(db_path=str(tmp_path / "q.db"), api_keys=("secret",), model_path=str(tmp_path / "m.json"))
    with TestClient(create_app(s)) as c:
        assert c.get("/v1/model").status_code == 401
        assert c.get("/v1/model", headers={"X-API-Key": "secret"}).status_code == 200


def test_clients_cannot_submit_server_generated_types_or_spoof_scores(client):
    r = client.post("/v1/events", json={"service": "s", "type": "drift", "context": {"fraction": 1, "baseline": 0, "window": 1}})
    assert r.status_code == 422
    r = client.post("/v1/inspect", json={"service": "s", "type": "log", "message": "all fine", "_ml_score": 1.0, "ml_score": 1.0})
    assert r.json()["status"] == "compliant"
    assert Event(service="s", type="log", message="x", **{"_train": True})._train is False
