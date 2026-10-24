"""Pillar 1 on database writes: the columns a write touches must fit the declared purpose, like an API payload."""
import pytest
from fastapi.testclient import TestClient

from sentinel.app import create_app
from sentinel.config import Settings
from sentinel.models import Event


def run(pipeline, **ev):
    res, _ = pipeline.process(Event(**ev))
    return res


def ids(res):
    return {v["rule_id"] for v in res.violations}


def test_a_write_within_the_declared_purpose_is_compliant(pipeline):
    res = run(pipeline, service="signup-service", type="db_write", table="customers", operation="insert",
              purpose="account_creation", columns=["name", "email", "phone"], principal_id="cust_1")
    assert res.status == "compliant"


def test_an_unneeded_column_in_a_write_is_flagged(pipeline):
    res = run(pipeline, service="signup-service", type="db_write", table="customers", purpose="account_creation",
              columns=["name", "email", "phone", "aadhaar"])
    assert "PUR-001" in ids(res)
    assert any("aadhaar" in e for v in res.violations for e in v["evidence"])


def test_a_write_by_a_service_without_that_purpose_is_flagged(pipeline):
    res = run(pipeline, service="order-service", type="db_write", table="ads_profile", purpose="personalised_ads",
              columns=["device_id"])
    assert "PUR-003" in ids(res)


def test_column_objects_and_row_keys_are_accepted_and_values_are_never_kept(pipeline):
    ev = Event(service="signup-service", type="database_write", table="customers", purpose="account_creation",
               columns=[{"name": "name"}, {"name": "email"}])
    assert ev.type == "processing" and ev.fields == ["name", "email"] and ev.endpoint == "db:customers.insert"
    ev = Event(service="signup-service", type="db_write", table="customers", operation="UPDATE", purpose="account_creation",
               row={"email": "asha@example.com", "phone": "9876543210"})
    assert ev.fields == ["email", "phone"] and ev.endpoint == "db:customers.update"
    assert "asha@example.com" not in ev.model_dump_json()


def test_gateway_accepts_db_write_over_http(tmp_path):
    settings = Settings(db_path=str(tmp_path / "w.db"), model_path=str(tmp_path / "m.json"), api_keys=("k",))
    with TestClient(create_app(settings), headers={"X-API-Key": "k"}) as c:
        body = {"service": "signup-service", "type": "db_write", "table": "customers", "purpose": "account_creation",
                "columns": ["name", "email", "dob"]}
        assert c.post("/v1/events", json=body).status_code == 202
        c.post("/v1/events/batch", json=[body])


def test_plain_schema_events_are_unchanged(pipeline):
    res = run(pipeline, service="order-service", type="schema", table="orders", columns=[{"name": "id"}, {"name": "phone", "encrypted": True}],
              retention={"ttl_days": 365})
    assert res.status == "compliant"


def test_the_demo_scenarios_for_database_writes(pipeline):
    from sentinel import demo
    assert all(run(pipeline, **e).status == "compliant" for e in demo.clean_db_write())
    flagged = [run(pipeline, **e) for e in demo.db_write_creep()]
    assert all("PUR-001" in ids(r) for r in flagged)
