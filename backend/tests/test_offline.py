import asyncio
import json
import sqlite3
import time

import pytest
from fastapi.testclient import TestClient

from sentinel.app import create_app
from sentinel.config import Settings, load_config
from sentinel.engine import EVALUATORS
from sentinel.models import Event
from sentinel.offline import DatasetError, OfflinePlayer, expand, load_groups
from sentinel.pipeline import Pipeline
from sentinel.store import Store

import random

EXPECTED = {   # what each bundled dataset must make the real rule engine say
    "normal-day": set(),
    "log-leaks": {"PII-LOG-001", "PII-LOG-002", "PII-LOG-003", "PII-LOG-004", "PII-LOG-005", "PII-LOG-007"},
    "purpose-consent": {"PUR-001", "PUR-002", "PUR-003", "CON-001", "CON-002"},
    "children": {"CHD-001", "CHD-002"},
    "retention-erasure": {"RET-001", "RET-002", "ERA-001", "ERA-002"},
    "processors": {"XBR-001", "XBR-002"},
}


@pytest.fixture(scope="module")
def player():
    return OfflinePlayer(load_groups())


def run_group(player, gid, cfg):
    store = Store(":memory:")
    pipe = Pipeline(cfg, store, "k")
    out = []
    for raw in player.expanded(gid):
        ev = Event(**raw)
        ev.group = gid
        out.append(pipe.process(ev)[0])
    store.close()
    return out


# ------------------------------------------------------------------ the datasets themselves
def test_six_datasets_with_unique_ids_load_and_validate(player):
    assert list(player.groups) == list(EXPECTED)
    assert sum(g.total for g in player.groups.values()) >= 60
    player.validate()
    for g in player.groups.values():
        assert g.title and g.description and g.section


def test_each_dataset_produces_exactly_its_documented_findings(player):
    cfg = load_config(known_kinds=set(EVALUATORS))
    for gid, want in EXPECTED.items():
        results = run_group(player, gid, cfg)
        got = {v["rule_id"] for r in results for v in r.violations}
        assert got == want, (gid, got ^ want)


def test_normal_day_has_zero_violations_and_leaks_are_masked(player):
    cfg = load_config(known_kinds=set(EVALUATORS))
    assert all(r.status == "compliant" for r in run_group(player, "normal-day", cfg))
    blob = json.dumps([r.violations for r in run_group(player, "log-leaks", cfg)])
    import re
    assert not re.search(r"\b[2-9]\d{11}\b", blob) and "@example.com" not in blob.replace("***@example.com", "")


def test_lookalike_aadhaar_is_ignored_but_counted_by_the_vault(player):
    cfg = load_config(known_kinds=set(EVALUATORS))
    store = Store(":memory:")
    pipe = Pipeline(cfg, store, "k")
    for raw in player.expanded("log-leaks"):
        pipe.process(Event(**raw))
    assert store.counter("aadhaar_candidates") == 3 and store.counter("aadhaar_valid") == 2   # 2 real + 1 lookalike
    store.close()


def test_tokens_expand_to_fake_values_and_time(player):
    r = random.Random(1)
    out = expand({"a": "x {pan} {mobile}", "t": "{now-100}", "n": [1, "{card}"]}, r, 1000.0)
    assert out["t"] == 900.0 and out["n"][0] == 1 and not any(f"{{{t}}}" in json.dumps(out) for t in ("pan", "mobile", "card"))
    assert player.expanded("log-leaks") != OfflinePlayer(load_groups(), seed=7).expanded("log-leaks")   # seeded, so reproducible but variable


def test_a_broken_dataset_fails_loudly(tmp_path):
    (tmp_path / "bad.json").write_text('{"id": "x", "title": "t", "events": [{"service": "s", "type": "bogus"}]}')
    with pytest.raises(DatasetError):
        OfflinePlayer(load_groups(tmp_path)).validate()
    (tmp_path / "bad.json").write_text("{not json")
    with pytest.raises(DatasetError):
        load_groups(tmp_path)


# ------------------------------------------------------------------ store: groups and reset
def test_store_groups_reset_and_old_database_migration(tmp_path):
    old = tmp_path / "old.db"
    con = sqlite3.connect(old)
    con.executescript("CREATE TABLE events (id TEXT PRIMARY KEY, ts REAL NOT NULL, service TEXT NOT NULL, env TEXT, type TEXT NOT NULL,"
                      " status TEXT NOT NULL, risk_level TEXT, score INTEGER, summary TEXT);")
    con.commit(); con.close()
    store = Store(str(old))                       # opening an old database adds the group column
    cfg = load_config(known_kinds=set(EVALUATORS))
    pipe = Pipeline(cfg, store, "k")
    ev = Event(service="s", type="log", message="phone 9876543210", group="g1")
    pipe.process(ev)
    pipe.process(Event(service="s", type="log", message="all fine"))
    assert store.group_stats() == {"g1": {"events": 1, "violations": 1}}
    assert [e["group"] for e in store.recent(10)] == [None, "g1"] and len(store.recent(10, group="g1")) == 1
    store.set_rule_enabled("PII-LOG-004", False); store.bump("x")
    store.reset()
    assert store.recent(10) == [] and store.issues() == [] and store.disabled_rules() == set() and store.counter("x") == 0
    store.close()


# ------------------------------------------------------------------ the running app
@pytest.fixture()
def offline_app(tmp_path):
    s = Settings(db_path=str(tmp_path / "never-used.db"), model_path=str(tmp_path / "m.json"), offline=True, offline_speed=500.0,
                 stream="wikimedia,github", simulate=True)
    with TestClient(create_app(s)) as c:
        yield c, tmp_path


def wait_until(client, predicate, timeout=10):
    end = time.time() + timeout
    while time.time() < end:
        state = client.get("/v1/offline/status").json()
        if predicate(state):
            return state
        time.sleep(0.05)
    raise AssertionError("offline playback did not finish in time")


def test_reset_replays_every_group_and_reset_again_returns_to_zero(offline_app):
    c, tmp_path = offline_app
    st = c.post("/v1/offline/reset", json={"autoplay": True}).json()
    assert st["enabled"] and [g["id"] for g in st["groups"]] == list(EXPECTED)
    done = wait_until(c, lambda s: not s["playing"] and all(g["processed"] == g["total"] for g in s["groups"]))
    total = sum(g["total"] for g in done["groups"])
    stats = c.get("/v1/stats").json()
    assert stats["total"] == total and stats["violations"] > 0
    by = {g["id"]: g for g in done["groups"]}
    assert by["normal-day"]["violations"] == 0 and by["log-leaks"]["violations"] >= 8 and all(g["state"] == "done" for g in done["groups"])
    assert len(c.get("/v1/events?group=children&limit=50").json()) == by["children"]["total"]
    assert c.get("/v1/insights").json()["grade"]["letter"] != "A"
    # a refresh = reset again: everything is back to zero (and replays when autoplay is on)
    c.post("/v1/offline/reset", json={"autoplay": False})
    zero = c.get("/v1/stats").json()
    assert zero["total"] == 0 and zero["overall_score"] == 100 and c.get("/v1/issues").json() == []
    assert c.get("/v1/offline/status").json()["groups"][0]["state"] == "idle"
    assert not list(tmp_path.glob("*.db")) and not list(tmp_path.glob("*.json"))      # nothing was written to disk


def test_run_a_single_group_and_no_network_sources_start(offline_app):
    c, _ = offline_app
    c.post("/v1/offline/reset", json={"autoplay": False})
    assert c.post("/v1/offline/run/processors").status_code == 202
    state = wait_until(c, lambda s: s["groups"][5]["state"] == "done")
    assert state["groups"][5]["violations"] == 2 and state["groups"][0]["processed"] == 0
    assert c.post("/v1/offline/run/nope").status_code == 404
    model = c.get("/v1/model").json()
    assert model["offline"] is True and model["streams"] == [] and model["simulator"]["enabled"] is False


def test_reset_is_broadcast_to_open_dashboards(offline_app):
    c, _ = offline_app
    with c.websocket_connect("/ws") as ws:
        c.post("/v1/offline/reset", json={"autoplay": False})
        assert ws.receive_json() == {"kind": "reset"}


def test_endpoints_do_not_exist_outside_offline_mode_and_need_the_right_role(tmp_path):
    with TestClient(create_app(Settings(db_path=str(tmp_path / "a.db"), model_path=str(tmp_path / "m.json")))) as c:
        assert c.get("/v1/offline/status").status_code == 404 and c.post("/v1/offline/reset", json={}).status_code in (404, 405)
        assert c.get("/v1/model").json()["offline"] is False
    users = (("boss", "Admin#2026", "admin"), ("view", "View#2026", "viewer"))
    s = Settings(db_path=str(tmp_path / "b.db"), model_path=str(tmp_path / "m2.json"), offline=True, offline_speed=500.0, users=users, session_secret="x")
    with TestClient(create_app(s)) as c:
        c.post("/v1/auth/login", json={"username": "view", "password": "View#2026"})
        assert c.get("/v1/offline/status").status_code == 200
        assert c.post("/v1/offline/reset", json={}).status_code == 403          # viewers cannot wipe the sandbox
        c.post("/v1/auth/logout")
        c.post("/v1/auth/login", json={"username": "boss", "password": "Admin#2026"})
        assert c.post("/v1/offline/reset", json={"autoplay": False}).status_code == 200
