from sentinel.demo import fake_aadhaar, fake_card, fake_pan
from sentinel.detectors import luhn_valid, redact, scan_text, verhoeff_check_digit, verhoeff_valid


def types(text):
    return {(f.type) for f in scan_text(text) if f.confidence >= 0.5}


def test_verhoeff_roundtrip():
    base = "23456789012"
    assert verhoeff_valid(base + verhoeff_check_digit(base))
    assert not verhoeff_valid(base + str((int(verhoeff_check_digit(base)) + 1) % 10))


def test_luhn():
    assert luhn_valid("4111111111111111")
    assert not luhn_valid("4111111111111112")


def test_valid_aadhaar_detected_invalid_ignored():
    a = fake_aadhaar()
    assert "aadhaar" in types(f"aadhaar {a}")
    bad = a[:-1] + str((int(a[-1]) + 1) % 10)
    assert "aadhaar" not in types(f"value {bad}")


def test_pan_requires_valid_entity_code():
    assert "pan" in types(f"PAN {fake_pan()}")
    assert "pan" not in types("code ABCZE1234F")  # 4th char Z is not a valid entity type


def test_card_luhn_gate():
    assert "card" in types(f"card {fake_card()}")
    assert "card" not in types("ref 4111111111111112")


def test_mobile_context_reduces_false_positives():
    assert "mobile" in types("call back on 9876543210")
    assert "mobile" in types("mobile=9876543210")
    assert "mobile" not in types("order_id=ORD9876543210")
    assert "mobile" not in types("user_id=9876543210")
    assert "mobile" in types("+91 98765 43210 requested")
    assert "mobile" in types("9123456789 is the contact")  # starts with 91 but is a plain 10-digit number


def test_request_from_phone_is_still_reported():
    assert "mobile" in types("request from 9876543210")


def test_email_and_overlap():
    found = scan_text("write to 9876543210@upi.example.com now")
    assert [f.type for f in found] == ["email"]


def test_masking_never_exposes_value():
    f = scan_text("phone 9876543210")[0]
    assert f.masked == "XXXXXX3210"
    e = scan_text("mail ravi.k@example.com")[0]
    assert e.masked == "r***@example.com"


def test_redact():
    text = "PAN ABCPE1234F and 9876543210"
    out = redact(text, scan_text(text))
    assert "ABCPE1234F" not in out and "9876543210" not in out
    assert "[REDACTED:PAN]" in out


def test_clean_text_has_no_findings():
    assert scan_text("payment captured amount=499 order_id=ORD123 phone=XXXXXX3210") == []
