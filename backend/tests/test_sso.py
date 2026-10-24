"""Company single sign-on: the portal's session cookie opens Sentinel, but only for the Data Privacy & Compliance Team."""
import base64
import hashlib
import hmac
import json
import time

import pytest
from fastapi.testclient import TestClient

from sentinel.app import create_app
from sentinel.config import Settings

SECRET = "portal-secret"


def portal_token(role: str, user: str = "priya", secret: str = SECRET, exp: float | None = None) -> str:
    body = base64.urlsafe_b64encode(json.dumps({"id": 1, "u": user, "r": role, "exp": int(exp or time.time() + 600)}).encode())
    sig = base64.urlsafe_b64encode(hmac.new(secret.encode(), body, hashlib.sha256).digest()).decode().rstrip("=")
    return body.decode() + "." + sig


@pytest.fixture()
def sso(tmp_path):
    settings = Settings(db_path=str(tmp_path / "s.db"), model_path=str(tmp_path / "m.json"), api_keys=("machine-key",),
                        sso_secret=SECRET, sso_login_url="http://portal.test/staff")
    with TestClient(create_app(settings)) as c:
        yield c


def as_role(client, role, **kw):
    client.cookies.clear()
    client.cookies.set("shop_session", portal_token(role, **kw))
    return client


def test_signed_out_is_refused_and_pointed_at_the_portal(sso):
    sso.cookies.clear()
    assert sso.get("/v1/auth/me").status_code == 401
    cfg = sso.get("/v1/auth/config").json()
    assert cfg["login_required"] and cfg["sso"] and cfg["login_url"] == "http://portal.test/staff"


def test_privacy_team_gets_the_full_engine(sso):
    me = as_role(sso, "privacy").get("/v1/auth/me").json()
    assert me["user"] == "priya" and me["role"] == "admin" and "simulate" in me["permissions"]
    assert sso.get("/v1/stats").status_code == 200



@pytest.mark.parametrize("role", ["support", "finance", "pending"])
def test_every_other_company_role_is_refused(sso, role):
    assert as_role(sso, role).get("/v1/auth/me").status_code == 401
    assert sso.get("/v1/stats").status_code == 401


def test_forged_or_expired_portal_tokens_are_refused(sso):
    assert as_role(sso, "privacy", secret="wrong").get("/v1/auth/me").status_code == 401
    assert as_role(sso, "privacy", exp=time.time() - 5).get("/v1/auth/me").status_code == 401


def test_machine_api_key_still_works_for_the_company_telemetry(sso):
    sso.cookies.clear()
    assert sso.get("/v1/auth/me", headers={"X-API-Key": "machine-key"}).status_code == 200


def test_compliance_officer_gets_the_engine_at_triage_level(sso):
    me = as_role(sso, "dpo", user="divya").get("/v1/auth/me").json()
    assert me["user"] == "divya" and me["role"] == "dpo"
    assert "triage" in me["permissions"] and "configure" not in me["permissions"] and "simulate" not in me["permissions"]
    assert sso.get("/v1/stats").status_code == 200


def test_company_admin_gets_the_full_engine_through_the_admin_window_sign_in(sso):
    sso.cookies.clear()
    sso.cookies.set("shop_admin", portal_token("admin", user="alice"))
    me = sso.get("/v1/auth/me").json()
    assert me["user"] == "alice" and me["role"] == "admin" and "configure" in me["permissions"]
    assert sso.get("/v1/stats").status_code == 200
    sso.cookies.clear()
    sso.cookies.set("shop_admin", portal_token("admin", secret="wrong"))
    assert sso.get("/v1/auth/me").status_code == 401
