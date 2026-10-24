"""The combined web deployment: portal at /, engine at /engine/, one login cookie between them."""
import importlib.util
import os
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

GATEWAY = Path(__file__).resolve().parents[2] / "deploy" / "gateway.py"
STAFF = "alice:482913:admin:Alice A,priya:730154:privacy:Priya P,sam:615243:support:Sam S"


@pytest.fixture()
def web(tmp_path, monkeypatch):
    saved = dict(os.environ)  # the gateway derives settings into os.environ; put it back afterwards
    for k, v in {"PORTAL_SECRET": "s" * 24, "PORTAL_KEY": "k" * 24, "SHOP_STAFF": STAFF, "SHOP_DB": str(tmp_path / "shop.db"),
                 "SHOP_LOG_FILE": str(tmp_path / "shop.log"), "SENTINEL_DB": str(tmp_path / "s.db"),
                 "SENTINEL_MODEL_PATH": str(tmp_path / "m.json"), "SHOP_TELEMETRY": "0"}.items():
        monkeypatch.setenv(k, v)
    for k in ("SENTINEL_SSO_SECRET", "SHOP_SESSION_SECRET", "SENTINEL_API_KEYS", "SHOP_DATA_TEAM", "SENTINEL_PUBLIC_READ"):
        monkeypatch.delenv(k, raising=False)
    spec = importlib.util.spec_from_file_location("gateway_under_test", GATEWAY)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["gateway_under_test"] = mod
    spec.loader.exec_module(mod)
    with TestClient(mod.create_app(), base_url="https://testserver") as c:
        yield c
    os.environ.clear(); os.environ.update(saved)


def login(c, user, pw):
    c.cookies.clear()
    return c.post("/api/staff/login", json={"username": user, "password": pw})


def test_both_apps_are_served_from_one_address(web):
    assert web.get("/healthz").json() == {"status": "ok"}
    assert web.get("/staff").status_code == 200
    assert web.get("/engine/healthz").status_code == 200
    assert web.get("/engine/", follow_redirects=True).status_code == 200


def test_signed_out_visitors_are_pointed_back_to_the_company_login(web):
    web.cookies.clear()
    assert web.get("/engine/v1/auth/me").status_code == 401
    cfg = web.get("/engine/v1/auth/config").json()
    assert cfg["sso"] and cfg["login_url"] == "/staff"


def test_privacy_team_signs_in_once_and_the_engine_accepts_it(web):
    assert login(web, "priya", "730154").status_code == 200
    me = web.get("/engine/v1/auth/me").json()
    assert me["user"] == "priya" and me["role"] == "admin"
    assert web.get("/engine/v1/stats").status_code == 200


def test_other_roles_are_refused_by_the_engine(web):
    for user, pw in (("sam", "615243"),):
        assert login(web, user, pw).status_code == 200
        assert web.get("/engine/v1/auth/me").status_code == 401


def test_no_demo_accounts_and_no_password_shortcut_on_the_web(web):
    assert login(web, "admin", "100100").status_code == 401
    assert login(web, "datateam", "anything").status_code == 401


def test_refuses_to_start_without_real_secrets(monkeypatch):
    spec = importlib.util.spec_from_file_location("gw2", GATEWAY)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    monkeypatch.delenv("PORTAL_SECRET", raising=False)
    with pytest.raises(SystemExit):
        mod.configure_env("8000")


def test_admin_window_sign_in_opens_the_engine_too(web):
    web.cookies.clear()
    assert web.post("/api/admin/login", json={"username": "alice", "password": "482913"}).status_code == 200
    assert web.get("/engine/v1/auth/me").json()["role"] == "admin"
    assert web.post("/api/staff/login", json={"username": "alice", "password": "482913"}).status_code == 403
