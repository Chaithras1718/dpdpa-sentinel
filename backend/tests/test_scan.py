import json
import textwrap
from pathlib import Path

import pytest

from sentinel import scan
from sentinel.config import load_config
from sentinel.demo import fake_aadhaar
from sentinel.engine import EVALUATORS


@pytest.fixture(scope="module")
def cfg():
    return load_config(known_kinds=set(EVALUATORS))


def scan_src(tmp_path, cfg, name, body):
    p = tmp_path / name
    p.write_text(textwrap.dedent(body), encoding="utf-8")
    return scan.scan_file(p, cfg)


def ids(findings):
    return sorted(f.rule_id for f in findings)


def test_python_log_leaks(tmp_path, cfg):
    f = scan_src(tmp_path, cfg, "app.py", """
        import logging
        logger = logging.getLogger(__name__)

        def pay(user, phone, pan_number, aadhaar_no, data):
            logger.info(f"calling {phone}")
            logger.error("pan %s", pan_number)
            print(user.aadhaar_number)
            logger.debug("payload", extra={"email": data["email"]})
            logger.info("kyc %s", data["aadhaar"])
    """)
    assert set(ids(f)) == {"PII-LOG-001", "PII-LOG-002", "PII-LOG-004", "PII-LOG-005"}
    assert all(x.clause.startswith("DPDPA Sec.") and x.remediation for x in f)


def test_python_safe_patterns_not_flagged(tmp_path, cfg):
    f = scan_src(tmp_path, cfg, "ok.py", """
        import logging
        logger = logging.getLogger(__name__)

        def f(user_id, phone, aadhaar, order_id, uid, items):
            logger.info("user %s order %s", user_id, order_id)
            logger.info("masked %s", mask(phone))
            logger.info("last4 %s", phone[-4:])
            logger.info("digest %s", sha256(aadhaar))
            logger.info("count %d", len(items))
            logger.info("uid %s", uid)
            logger.info("phone is required")
            other.process(phone)
    """)
    assert f == []


def test_ignore_comments(tmp_path, cfg):
    f = scan_src(tmp_path, cfg, "i.py", """
        import logging
        logger = logging.getLogger(__name__)
        def f(phone, email):
            logger.info(phone)  # dpdpa-ignore reviewed: internal audit log
            # dpdpa-ignore-next-line
            logger.info(email)
            logger.info(phone)
    """)
    assert len(f) == 1 and f[0].line == 8


def test_javascript_and_java(tmp_path, cfg):
    js = scan_src(tmp_path, cfg, "a.js", """
        function h(req) {
          console.log(`user ${req.body.email} signed up`);
          logger.info("pan", panNumber);
          console.log("masked", maskPhone(phone));
          logger.info("order", orderId);
        }
    """)
    assert ids(js) == ["PII-LOG-002", "PII-LOG-005"]
    java = scan_src(tmp_path, cfg, "A.java", """
        class A { void f() {
          log.info("user {} aadhaar {}", userId, aadhaarNumber);
          log.info("token {}", hash(aadhaarNumber));
        } }
    """)
    assert ids(java) == ["PII-LOG-001"]


def test_multiline_call(tmp_path, cfg):
    f = scan_src(tmp_path, cfg, "m.py", """
        import logging
        log = logging.getLogger("x")
        def f(mobile):
            log.warning(
                "retrying",
                mobile,
            )
    """)
    assert ids(f) == ["PII-LOG-004"]


def test_hardcoded_literal(tmp_path, cfg):
    f = scan_src(tmp_path, cfg, "seed.py", f'AADHAAR = "{fake_aadhaar()}"\nPAN = "ABCPE1234F"\nOK = "order 12345"\n')
    assert ids(f) == ["PII-LOG-001", "PII-LOG-002"]
    assert "XXXX" in f[0].evidence and fake_aadhaar()[:6] not in str(f[0].message)


def test_sql_retention(tmp_path, cfg):
    f = scan_src(tmp_path, cfg, "001.sql", """
        CREATE TABLE customers (
          id BIGINT PRIMARY KEY,
          phone VARCHAR(15),
          email TEXT,
          created_at TIMESTAMP
        );
        CREATE TABLE sessions (id INT, token TEXT, expires_at TIMESTAMP);
        CREATE TABLE leads (id INT, email TEXT, retention_expiry DATE);
    """)
    assert ids(f) == ["RET-001"] and f[0].evidence == "customers"


def test_syntax_error_falls_back(tmp_path, cfg):
    f = scan_src(tmp_path, cfg, "broken.py", "def f(:\n    logger.info(phone)\n")
    assert ids(f) == ["PII-LOG-004"]


def test_discovery_skips_tests_vendor_and_non_source(tmp_path, cfg):
    (tmp_path / "src").mkdir()
    (tmp_path / "tests").mkdir()
    (tmp_path / "node_modules").mkdir()
    bad = "logger.info(phone)\n"
    (tmp_path / "src" / "a.py").write_text(bad)
    (tmp_path / "src" / "test_a.py").write_text(bad)
    (tmp_path / "tests" / "b.py").write_text(bad)
    (tmp_path / "node_modules" / "c.js").write_text("console.log(phone)")
    (tmp_path / "notes.txt").write_text(bad)
    names = [p.name for p in scan.discover([str(tmp_path)], False, [])]
    assert names == ["a.py"]
    assert len(scan.discover([str(tmp_path)], True, [])) == 3
    assert scan.discover([str(tmp_path)], False, ["src/*"]) == []


def test_cli_exit_codes_and_formats(tmp_path, cfg, capsys):
    f = tmp_path / "svc.py"
    f.write_text("import logging\nlogger = logging.getLogger()\ndef f(pan):\n    logger.error(pan)\n")
    assert scan.main([str(f)]) == 1                       # PAN is high
    assert scan.main([str(f), "--fail-on", "critical"]) == 0
    assert scan.main([str(f), "--fail-on", "never"]) == 0
    capsys.readouterr()

    scan.main([str(f), "--format", "json", "--fail-on", "never"])
    data = json.loads(capsys.readouterr().out)
    assert data["count"] == 1 and data["findings"][0]["rule_id"] == "PII-LOG-002"

    out = tmp_path / "r.sarif"
    scan.main([str(f), "--format", "sarif", "--output", str(out), "--fail-on", "never"])
    sarif = json.loads(out.read_text())
    run = sarif["runs"][0]
    assert sarif["version"] == "2.1.0" and run["results"][0]["ruleId"] == "PII-LOG-002"
    assert run["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"] == 4
    assert run["tool"]["driver"]["rules"][0]["id"] == "PII-LOG-002"


def test_medium_findings_do_not_fail_default_gate(tmp_path):
    f = tmp_path / "svc.py"
    f.write_text("import logging\nlogger = logging.getLogger()\ndef f(email):\n    logger.info(email)\n")
    assert scan.main([str(f)]) == 0
    assert scan.main([str(f), "--fail-on", "medium"]) == 1


def test_bad_config_exit_code(tmp_path, capsys):
    (tmp_path / "rules.yaml").write_text("rules: []\n")
    (tmp_path / "purposes.yaml").write_text("purposes: {}\n")
    assert scan.main([".", "--config-dir", str(tmp_path)]) == 2


def test_dogfood_repository_is_clean():
    root = Path(__file__).resolve().parent.parent
    cfg = load_config(known_kinds=set(EVALUATORS))
    findings = scan.scan_paths([str(root / "sentinel")], cfg)
    assert [f for f in findings if scan.SEV_RANK[f.severity] >= 3] == [], findings
