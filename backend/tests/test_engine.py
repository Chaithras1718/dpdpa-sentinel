import time

from sentinel import demo
from sentinel.config import ConfigError, load_config
from sentinel.models import Event


def run(pipeline, events):
    out = None
    for e in events:
        out, _ = pipeline.process(Event(**e))
    return out


def rule_ids(result):
    return {v["rule_id"] for v in result.violations}


def test_clean_traffic_is_compliant(pipeline):
    for name, (_, kind, fn) in demo.SCENARIOS.items():
        if kind != "good":
            continue
        for _ in range(5):
            res = run(pipeline, fn())
            assert res.status == "compliant", (name, res.violations)


def test_pan_and_mobile_leak(pipeline):
    res = run(pipeline, demo.leak_pan_phone())
    assert rule_ids(res) == {"PII-LOG-002", "PII-LOG-004"}
    for v in res.violations:
        assert v["clause"].startswith("DPDPA Sec.")
        assert v["remediation"]
    blob = str(res.violations)
    assert "XXXX" in blob


def test_evidence_is_masked_never_raw(pipeline):
    pan = demo.fake_pan()
    phone = demo.fake_mobile()
    res = run(pipeline, [{"service": "payment-service", "type": "log", "message": f"failed {phone} {pan}"}])
    blob = str(res.violations)
    assert pan not in blob and phone not in blob


def test_stored_summary_is_redacted(pipeline):
    pan = demo.fake_pan()
    _, rec = pipeline.process(Event(service="s", type="log", message=f"oops {pan}"))
    assert pan not in str(rec) and pan not in str(pipeline.store.get_event(rec["id"]))


def test_aadhaar_third_party_sink_is_critical(pipeline):
    res = run(pipeline, demo.leak_aadhaar_debug())
    assert "PII-LOG-001" in rule_ids(res)
    assert res.risk_level == "critical"


def test_env_dampens_risk(pipeline):
    ev = {"service": "kyc-service", "type": "log", "message": f"aadhaar {demo.fake_aadhaar()}"}
    prod = run(pipeline, [ev | {"env": "prod"}])
    dev = run(pipeline, [ev | {"env": "dev"}])
    assert dev.score < prod.score


def test_purpose_creep_flags_sensitive_and_other_fields(pipeline):
    res = run(pipeline, demo.purpose_creep())
    assert rule_ids(res) == {"PUR-001", "PUR-002"}
    sensitive = next(v for v in res.violations if v["rule_id"] == "PUR-001")
    assert any("aadhaar" in e for e in sensitive["evidence"])
    assert any("fingerprint" in e for e in sensitive["evidence"])


def test_unregistered_and_undeclared_purpose(pipeline):
    res = run(pipeline, [{"service": "signup-service", "type": "api_request", "purpose": "kyc_verification",
                          "fields": ["name"]}])
    assert "PUR-003" in rule_ids(res)
    res = run(pipeline, [{"service": "signup-service", "type": "api_request", "purpose": "made_up", "fields": ["name"]}])
    assert "PUR-003" in rule_ids(res)


def test_consent_missing_then_withdrawn(pipeline):
    req = {"service": "signup-service", "type": "api_request", "purpose": "newsletter", "principal_id": "p1",
           "payload": {"name": "a", "email": "b"}}
    assert "CON-001" in rule_ids(run(pipeline, [req]))
    assert run(pipeline, [{"service": "s", "type": "consent", "principal_id": "p1", "purpose": "newsletter",
                           "action": "granted"}, req]).status == "compliant"
    res = run(pipeline, [{"service": "s", "type": "consent", "principal_id": "p1", "purpose": "newsletter",
                          "action": "withdrawn"}, req])
    assert rule_ids(res) == {"CON-002"}


def test_child_data(pipeline):
    res = run(pipeline, demo.child_ads())
    assert {"CHD-001", "CHD-002"} <= rule_ids(res)
    ok = run(pipeline, [{"service": "order-service", "type": "api_request", "purpose": "order_fulfilment",
                         "principal_age": 15, "parental_consent": True, "fields": ["name"]}])
    assert ok.status == "compliant"


def test_schema_retention_and_encryption(pipeline):
    res = run(pipeline, demo.schema_no_retention())
    assert rule_ids(res) == {"RET-001", "RET-002"}
    res = run(pipeline, [{"service": "s", "type": "schema", "table": "t", "retention": {"ttl_days": 30},
                          "columns": [{"name": "phone"}]}])
    assert res.status == "compliant"


def test_erasure_residual_and_sla(pipeline):
    res = run(pipeline, demo.erasure_residual())
    assert rule_ids(res) == {"ERA-001", "ERA-002"}
    fresh = run(pipeline, [{"service": "s", "type": "erasure", "requested_at": time.time() - 60,
                            "stores": [{"name": "db", "status": "residual"}]}])
    assert rule_ids(fresh) == {"ERA-001"}


def test_transfer(pipeline):
    res = run(pipeline, demo.shadow_transfer())
    assert rule_ids(res) == {"XBR-001", "XBR-002"}
    ok = run(pipeline, [{"service": "s", "type": "transfer", "destination": "api.razorpay.com", "destination_country": "IN"}])
    assert ok.status == "compliant"


def test_issue_deduplication_and_reopen(pipeline):
    for _ in range(3):
        run(pipeline, demo.leak_pan_phone())
    issues = pipeline.store.issues()
    assert len(issues) == 2 and all(i["count"] == 3 for i in issues)
    fp = issues[0]["fingerprint"]
    assert pipeline.store.set_issue_status(fp, "resolved")
    run(pipeline, demo.leak_pan_phone())
    assert next(i for i in pipeline.store.issues() if i["fingerprint"] == fp)["status"] == "open"


def test_service_score_drops_with_open_issues(pipeline, cfg):
    run(pipeline, demo.clean_order())
    before = {s["service"]: s["score"] for s in pipeline.store.service_scores(cfg.service_penalty)}["order-service"]
    run(pipeline, demo.schema_no_retention())
    after = {s["service"]: s["score"] for s in pipeline.store.service_scores(cfg.service_penalty)}["order-service"]
    assert before == 100 and after < before


def test_sanitize_inline_enforcement(pipeline):
    ev = Event(**demo.purpose_creep()[1])
    out = pipeline.engine.sanitize(ev)
    assert set(out["payload"]) == {"name", "email"}
    assert {"aadhaar", "fingerprint", "marital_status"} <= set(out["removed_fields"])
    log_ev = Event(service="s", type="log", message="phone 9876543210", context={"user_phone": "9876543210"})
    out = pipeline.engine.sanitize(log_ev)
    assert "9876543210" not in str(out)


def test_remediation_templates_render(pipeline):
    res = run(pipeline, demo.schema_no_retention())
    ret = next(v for v in res.violations if v["rule_id"] == "RET-001")
    assert "customers" in ret["remediation"] and "{table}" not in ret["snippet"]


def test_bad_config_fails_fast(tmp_path):
    import shutil
    from pathlib import Path
    src = Path(__file__).resolve().parent.parent / "config"
    shutil.copytree(src, tmp_path / "c")
    p = tmp_path / "c" / "rules.yaml"
    p.write_text(p.read_text(encoding="utf-8").replace("kind: pii_text", "kind: nonsense", 1), encoding="utf-8")
    import pytest
    from sentinel.engine import EVALUATORS
    with pytest.raises(ConfigError):
        load_config(tmp_path / "c", known_kinds=set(EVALUATORS))
