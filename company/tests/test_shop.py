import time

import pytest
from fastapi.testclient import TestClient

from shopeasy.app import ShopSettings, create_app
from shopeasy.telemetry import Telemetry


# ------------------------------------------------------------------ the baseline is clean
def test_startup_reports_schema_and_baseline_is_compliant(world):
    assert {e["table"] for e in world.events if e["type"] == "schema"} == {
        "customers", "orders", "analytics_customers", "search_index"}
    assert world.verdicts() == {}


def test_normal_shopping_is_compliant_end_to_end(world):
    assert world.signup(newsletter=True).status_code == 201
    r = world.client.post("/api/orders", json={"email": "asha@example.org", "items": [{"product_id": 1, "qty": 2}],
                                               "address": "12, MG Road, Pune", "pincode": "411001", "pay_method": "upi",
                                               "pay_ref": "asha@okbank"})
    assert r.status_code == 201 and r.json()["total"] == 1798
    world.login("support")
    assert world.client.get("/api/staff/customers").status_code == 200
    world.login("finance")
    assert world.client.get("/api/staff/payments").status_code == 200
    types = {e["type"] for e in world.events}
    assert {"api_request", "consent", "log", "schema"} <= types
    assert world.verdicts() == {}, world.verdicts()


def test_telemetry_never_carries_customer_values_except_log_lines(world):
    world.signup("zoya@example.org", newsletter=True)
    for e in world.events:
        if e["type"] != "log":
            blob = str(e)
            assert "zoya@example.org" not in blob and "9876543210" not in blob, e


# ------------------------------------------------------------------ role-based access
def test_roles_see_only_their_fields(world):
    world.signup()
    world.login("support")
    row = world.client.get("/api/staff/customers").json()[0]
    assert {"name", "email", "phone"} <= set(row) and not ({"address", "dob", "pincode", "id_on_file"} & set(row))
    world.login("finance")
    row = world.client.get("/api/staff/customers").json()[0]
    assert row["email"].startswith("a***@") and "phone" not in row
    world.login("dpo")
    assert world.client.get("/api/staff/customers").status_code == 403
    world.login("admin")
    row = world.client.get("/api/staff/customers").json()[0]
    assert "address" in row and "dob" in row


def test_permissions_are_enforced_on_the_server(world):
    assert world.client.get("/api/staff/customers").status_code == 401
    assert world.client.get("/api/staff/me").status_code == 401
    world.login("support")
    for method, url, body in (("get", "/api/staff/settings", None), ("get", "/api/staff/users", None),
                              ("get", "/api/staff/payments", None), ("get", "/api/staff/registers", None),
                              ("post", "/api/staff/newsletter/send", None),
                              ("post", "/api/staff/erasure/1/execute", None),
                              ("post", "/api/staff/settings", {"key": "debug_logging", "value": True})):
        r = getattr(world.client, method)(url, **({"json": body} if body else {}))
        assert r.status_code == 403, (url, r.status_code)
    world.login("dpo")
    assert world.client.get("/api/staff/registers").status_code == 200
    assert world.client.get("/api/staff/orders").status_code == 403
    world.login("finance")
    assert world.client.post("/api/staff/erasure-request", json={"customer_id": 1}).status_code == 403
    # a denied attempt is itself logged for Sentinel
    assert any(e["type"] == "log" and "access denied" in e["message"] for e in world.events)


def test_login_rules(world):
    assert world.client.post("/api/staff/login", json={"username": "admin", "password": "nope"}).status_code == 401
    for _ in range(5):
        world.client.post("/api/staff/login", json={"username": "finance", "password": "bad"})
    assert world.client.post("/api/staff/login", json={"username": "finance", "password": "bad"}).status_code == 429
    world.client.cookies.clear()
    tampered = world.login("support")
    assert tampered["role"] == "support"
    world.client.cookies.set("shop_session", world.client.cookies.get("shop_session")[:-3] + "xyz")
    assert world.client.get("/api/staff/me").status_code == 401


def test_admin_can_create_users_with_six_digit_passwords_only(world):
    world.login("admin")
    assert world.client.post("/api/staff/users", json={"username": "newhire", "full_name": "New Hire", "role": "support",
                                                       "password": "12ab"}).status_code == 422
    r = world.client.post("/api/staff/users", json={"username": "newhire", "full_name": "New Hire", "role": "support",
                                                    "password": "246810"})
    assert r.status_code == 201
    assert any(u["username"] == "newhire" for u in world.client.get("/api/staff/users").json())
    assert world.client.post("/api/staff/users", json={"username": "newhire", "full_name": "Dup Dup", "role": "dpo",
                                                       "password": "246810"}).status_code == 409


# ------------------------------------------------------------------ public forms
def test_public_validation(world):
    assert world.signup().status_code == 201
    assert world.signup().status_code == 409
    assert world.client.post("/api/signup", json={"name": "A", "email": "bad", "phone": "123"}).status_code == 422
    assert world.client.post("/api/orders", json={"email": "nobody@example.org", "items": [{"product_id": 1, "qty": 1}],
                                                  "address": "12, MG Road", "pincode": "411001", "pay_method": "upi",
                                                  "pay_ref": "x"}).status_code == 404
    assert world.client.post("/api/orders", json={"email": "asha@example.org", "items": [{"product_id": 1, "qty": 9999}],
                                                  "address": "12, MG Road", "pincode": "411001", "pay_method": "upi",
                                                  "pay_ref": "x"}).status_code == 422
    # the answer is identical whether or not the account exists, so it cannot be used to find customers
    a = world.client.post("/api/erasure-request", json={"email": "asha@example.org"}).json()
    b = world.client.post("/api/erasure-request", json={"email": "ghost@example.org"}).json()
    assert a == b


# ------------------------------------------------------------------ erasure is real
def test_erasure_clears_every_store_and_keeps_tax_records(world):
    cid = world.signup("erase.me@example.org", newsletter=True).json()["customer_id"]
    world.client.post("/api/orders", json={"email": "erase.me@example.org", "items": [{"product_id": 3, "qty": 1}],
                                           "address": "5, Park St, Delhi", "pincode": "110001", "pay_method": "card", "pay_ref": "tok_1"})
    world.client.post("/api/erasure-request", json={"email": "erase.me@example.org"})
    world.login("admin")
    reg = world.client.get("/api/staff/registers").json()
    req_id = next(e["id"] for e in reg["erasures"] if e["subject"] == f"cust_{cid}")
    mark = world.mark()
    res = world.client.post(f"/api/staff/erasure/{req_id}/execute").json()
    assert res["status"] == "completed" and all(s["status"] == "cleared" for s in res["stores"])
    assert all(c["id"] != cid for c in world.client.get("/api/staff/customers").json())
    orders = world.client.get("/api/staff/orders").json()
    mine = [o for o in orders if o["customer_id"] == cid]
    assert mine and all(o["ship_address"] == "" for o in mine)          # kept for tax, stripped of identity
    assert world.client.post(f"/api/staff/erasure/{req_id}/execute").status_code == 409   # cannot run twice
    assert world.verdicts(world.since(mark)) == {}


# ------------------------------------------------------------------ every fault switch is caught by Sentinel
def run_scenario(world, switch, action):
    world.set_switch(switch, switch != "analytics_copy_has_retention")
    mark = world.mark()
    action()
    return world.verdicts(world.since(mark))


def test_debug_logging_leak_is_caught(world):
    found = run_scenario(world, "debug_logging", lambda: world.signup("leaky@example.org"))
    assert {"PII-LOG-004", "PII-LOG-005"} <= set(found) and found["PII-LOG-005"] == {"signup-service"}


def test_extra_id_fields_on_signup_are_caught(world):
    found = run_scenario(world, "collect_kyc_on_signup",
                         lambda: world.signup("kyc@example.org", dob="1992-04-17", aadhaar="234567890123"))
    assert {"PUR-001", "PUR-002"} <= set(found)
    # and it only collects them while the switch is on
    world.set_switch("collect_kyc_on_signup", False)
    mark = world.mark()
    world.signup("plain@example.org", dob="1992-04-17", aadhaar="234567890123")
    assert world.verdicts(world.since(mark)) == {}


def test_unvetted_vendor_is_caught(world):
    found = run_scenario(world, "share_with_analytics_partner", lambda: world.signup("track@example.org"))
    assert "XBR-001" in found


def test_stale_marketing_list_emails_people_who_withdrew(world):
    world.signup("opt@example.org", newsletter=True)
    world.set_switch("stale_marketing_list", True)
    world.client.post("/api/newsletter/unsubscribe", json={"email": "opt@example.org"})
    world.login("admin")
    sent = world.client.post("/api/staff/newsletter/send").json()
    assert "stale" in sent["source"]
    assert "CON-002" in world.verdicts()
    # with the bug off, the same job respects the withdrawal
    world.set_switch("stale_marketing_list", False)
    fresh = world.signup("fresh@example.org", newsletter=True).json()["customer_id"]
    world.client.post("/api/newsletter/unsubscribe", json={"email": "fresh@example.org"})
    world.login("admin")
    mark = world.mark()
    world.client.post("/api/staff/newsletter/send")
    sends = [e for e in world.since(mark) if e.get("endpoint") == "/internal/newsletter/send"]
    assert sends and f"cust_{fresh}" not in {e["principal_id"] for e in sends}


def test_forgotten_analytics_copy_is_caught(world):
    cid = world.signup("residue@example.org", newsletter=True).json()["customer_id"]
    world.set_switch("erasure_skips_analytics", True)
    world.client.post("/api/erasure-request", json={"email": "residue@example.org"})
    world.login("admin")
    req_id = next(e["id"] for e in world.client.get("/api/staff/registers").json()["erasures"] if e["subject"] == f"cust_{cid}")
    mark = world.mark()
    res = world.client.post(f"/api/staff/erasure/{req_id}/execute").json()
    assert res["status"] == "incomplete"
    assert [s["name"] for s in res["stores"] if s["status"] == "residual"] == ["analytics_warehouse"]
    assert "ERA-001" in world.verdicts(world.since(mark))


def test_missing_retention_label_is_caught(world):
    mark = world.mark()                      # flipping the switch is what re-reports the schema
    world.set_switch("analytics_copy_has_retention", False)
    found = world.verdicts(world.since(mark))
    assert "RET-001" in found and found["RET-001"] == {"data-platform"}
    mark = world.mark()
    world.set_switch("analytics_copy_has_retention", True)
    assert world.verdicts(world.since(mark)) == {}


def test_demo_traffic_uses_the_real_code_paths(world):
    world.login("admin")
    mark = world.mark()
    out = world.client.post("/api/staff/demo-traffic", json={"customers": 6, "orders": 6}).json()
    assert out["customers_created"] == 6 and out["orders_placed"] > 0
    assert any(e["type"] == "api_request" and e["service"] == "order-service" for e in world.since(mark))
    assert world.client.post("/api/staff/demo-traffic", json={"customers": 999, "orders": 1}).status_code == 422


# ------------------------------------------------------------------ telemetry must never hurt the shop
def test_unreachable_sentinel_does_not_break_requests(tmp_path):
    tel = Telemetry("http://127.0.0.1:9", "k")       # nothing listens on port 9
    settings = ShopSettings(db_path=str(tmp_path / "t.db"), log_file=str(tmp_path / "t.log"), public_rate_per_min=1000)
    with TestClient(create_app(settings, tel)) as c:
        r = c.post("/api/signup", json={"name": "Test User", "email": "t@example.org", "phone": "9876543210"})
        assert r.status_code == 201
        end = time.time() + 8
        while time.time() < end and tel.failed == 0:
            time.sleep(0.2)
        assert tel.failed > 0 and tel.last_error
        assert c.get("/api/products").status_code == 200


def test_public_rate_limit(tmp_path):
    settings = ShopSettings(db_path=str(tmp_path / "r.db"), log_file=str(tmp_path / "r.log"), public_rate_per_min=3,
                            telemetry=False)
    with TestClient(create_app(settings, Telemetry(enabled=False))) as c:
        codes = [c.post("/api/newsletter/unsubscribe", json={"email": "a@example.org"}).status_code for _ in range(5)]
        assert codes[:3] == [200, 200, 200] and 429 in codes[3:]


def test_data_team_username_signs_in_as_admin_with_any_password(world):
    world.client.cookies.clear()
    r = world.client.post("/api/admin/login", json={"username": "DataTeam", "password": "whatever"})
    assert r.status_code == 200 and r.json()["role"] == "admin"
    world.client.cookies.clear()
    assert world.client.post("/api/admin/login", json={"username": "datateam", "password": "other"}).status_code == 200


def test_non_data_team_username_still_needs_its_real_password(world):
    world.client.cookies.clear()
    assert world.client.post("/api/staff/login", json={"username": "support", "password": "anything"}).status_code == 401
    assert world.client.post("/api/staff/login", json={"username": "randomuser", "password": "anything"}).status_code == 401


def test_admin_assigns_roles_and_privacy_team_gets_the_sentinel_permission(world):
    world.login("admin")
    users = world.client.get("/api/staff/users").json()
    support = next(u for u in users if u["username"] == "support")
    assert world.client.post(f"/api/staff/users/{support['id']}/access", json={"role": "privacy"}).status_code == 200
    world.client.cookies.clear()
    me = world.client.post("/api/staff/login", json={"username": "support", "password": "200200"}).json()
    assert me["role"] == "privacy" and "sentinel" in me["permissions"]
    assert world.client.get("/api/staff/payments").status_code == 403  # no business-data powers came with it


def test_privacy_team_compliance_officer_and_admin_hold_the_sentinel_permission():
    from shopeasy import rbac
    assert {r for r in rbac.PERMISSIONS if rbac.can(r, "sentinel")} == {"privacy", "dpo", "admin"}


def test_non_admin_cannot_change_roles_and_last_admin_is_protected(world):
    world.login("support")
    assert world.client.post("/api/staff/users/1/access", json={"role": "privacy"}).status_code == 403
    world.login("admin")
    admin = next(u for u in world.client.get("/api/staff/users").json() if u["username"] == "admin")
    assert world.client.post(f"/api/staff/users/{admin['id']}/access", json={"role": "support"}).status_code == 409


def test_a_disabled_account_loses_access_at_once(world):
    world.login("finance")
    world.login("admin")
    fin = next(u for u in world.client.get("/api/staff/users").json() if u["username"] == "finance")
    world.client.post(f"/api/staff/users/{fin['id']}/access", json={"active": False})
    assert world.client.post("/api/staff/login", json={"username": "finance", "password": "300300"}).status_code == 401


def test_signup_needs_a_six_digit_password_and_starts_with_no_access(world):
    world.client.cookies.clear()
    bad = world.client.post("/api/staff/register", json={"username": "chaithra", "full_name": "Chaithra S", "password": "12ab56"})
    assert bad.status_code == 422
    assert world.client.post("/api/staff/register", json={"username": "chaithra", "full_name": "Chaithra S", "password": "123456"}).status_code == 201
    assert world.client.post("/api/staff/register", json={"username": "chaithra", "full_name": "x y", "password": "654321"}).status_code == 409
    me = world.client.post("/api/staff/login", json={"username": "chaithra", "password": "123456"}).json()
    assert me["role"] == "pending" and me["permissions"] == []
    assert world.client.get("/api/staff/customers").status_code == 403


def test_new_account_appears_in_the_live_list_and_admin_can_promote_it(world):
    world.client.cookies.clear()
    world.client.post("/api/staff/register", json={"username": "ravi", "full_name": "Ravi K", "password": "111222"})
    world.login("admin")
    ravi = next(u for u in world.client.get("/api/staff/users").json() if u["username"] == "ravi")
    assert ravi["role"] == "pending"
    assert world.client.post(f"/api/staff/users/{ravi['id']}/access", json={"role": "privacy"}).status_code == 200
    world.client.cookies.clear()
    assert "sentinel" in world.client.post("/api/staff/login", json={"username": "ravi", "password": "111222"}).json()["permissions"]


def test_admin_created_accounts_also_use_six_digit_passwords(world):
    world.login("admin")
    body = {"username": "meena", "full_name": "Meena R", "role": "finance"}
    assert world.client.post("/api/staff/users", json={**body, "password": "short"}).status_code == 422
    assert world.client.post("/api/staff/users", json={**body, "password": "987654"}).status_code == 201


def test_username_is_generated_from_the_full_name(world):
    world.client.cookies.clear()
    first = world.client.post("/api/staff/register", json={"full_name": "Chaithra S", "password": "123456"})
    assert first.status_code == 201 and first.json()["username"] == "chaithra.s"
    second = world.client.post("/api/staff/register", json={"full_name": "Chaithra S", "password": "654321"})
    assert second.json()["username"] == "chaithra.s2"
    assert world.client.post("/api/staff/login", json={"username": "chaithra.s", "password": "123456"}).status_code == 200
    odd = world.client.post("/api/staff/register", json={"full_name": "  Ñ 9 ", "password": "111111"}).json()["username"]
    assert 3 <= len(odd) <= 31 and odd[0].isalpha()


def test_admin_page_endpoints_are_admin_only_and_reset_passwords(world):
    world.client.cookies.clear()
    assert world.client.get("/admin").status_code == 200  # the page is public; every action behind it is enforced by the API
    world.login("support")
    assert world.client.get("/api/staff/roles").status_code == 403
    assert world.client.get("/api/staff/activity").status_code == 403
    world.login("admin")
    roles = {r["role"]: r for r in world.client.get("/api/staff/roles").json()}
    assert "sentinel" in roles["privacy"]["permissions"] and "sentinel" not in roles["support"]["permissions"]
    users = world.client.get("/api/staff/users").json()
    fin = next(u for u in users if u["username"] == "finance")
    assert world.client.post(f"/api/staff/users/{fin['id']}/password", json={"password": "12ab"}).status_code == 422
    assert world.client.post(f"/api/staff/users/{fin['id']}/password", json={"password": "909090"}).status_code == 200
    world.client.cookies.clear()
    assert world.client.post("/api/staff/login", json={"username": "finance", "password": "909090"}).status_code == 200
    assert world.client.post("/api/staff/login", json={"username": "finance", "password": "300300"}).status_code == 401
    world.login("admin")
    assert any(a["action"] == "reset_password" for a in world.client.get("/api/staff/activity").json())


def test_open_login_switch_accepts_any_password_for_existing_accounts_only(world, monkeypatch):
    world.client.cookies.clear()
    assert world.client.post("/api/admin/login", json={"username": "admin", "password": "wrong1"}).status_code == 401  # off by default
    monkeypatch.setenv("SHOP_OPEN_LOGIN", "1")
    assert world.client.post("/api/admin/login", json={"username": "admin", "password": "anything"}).json()["role"] == "admin"
    assert world.client.post("/api/staff/login", json={"username": "nobody", "password": "anything"}).status_code == 401


def test_admin_and_staff_windows_are_separate_sign_ins(world):
    world.client.cookies.clear()
    # each window refuses the other kind of account
    assert world.client.post("/api/staff/login", json={"username": "admin", "password": "100100"}).status_code == 403
    assert world.client.post("/api/admin/login", json={"username": "support", "password": "200200"}).status_code == 403
    # both can be signed in at once, as different people, without affecting each other
    assert world.client.post("/api/admin/login", json={"username": "admin", "password": "100100"}).status_code == 200
    assert world.client.post("/api/staff/login", json={"username": "privacy", "password": "500500"}).status_code == 200
    assert world.client.get("/api/admin/me").json()["username"] == "admin"
    assert world.client.get("/api/staff/me").json()["username"] == "privacy"
    assert world.client.get("/api/staff/users").status_code == 200       # admin powers come from the admin cookie
    world.client.post("/api/admin/logout")
    assert world.client.get("/api/admin/me").status_code == 401
    assert world.client.get("/api/staff/me").status_code == 200           # signing out of one window leaves the other
    assert world.client.get("/api/staff/users").status_code == 403        # a staff session never gets admin powers


def test_compliance_officer_signs_in_with_the_engine_permission_but_no_business_data(world):
    me = world.login("dpo")
    assert "sentinel" in me["permissions"] and me["role"] == "dpo"
    assert world.client.get("/api/staff/payments").status_code == 403


def test_database_writes_are_reported_and_judged_against_their_purpose(world):
    mark = world.mark()
    world.signup("dbw@example.org")
    writes = [e for e in world.since(mark) if e["type"] == "db_write"]
    assert [(w["table"], w["purpose"]) for w in writes] == [("customers", "account_creation")]
    assert "values" not in writes[0] and "row" not in writes[0]          # column names only, never data
    assert world.verdicts(writes) == {}                                   # a normal signup write is compliant

    world.set_switch("collect_kyc_on_signup", True)                       # the bug: the INSERT now also stores ID data
    mark = world.mark()
    world.signup("dbw2@example.org", dob="1992-04-17", aadhaar="234567890123")
    only_writes = [e for e in world.since(mark) if e["type"] == "db_write"]
    assert "PUR-001" in world.verdicts(only_writes)                       # caught at the database layer by itself


def test_placing_an_order_reports_its_database_write(world):
    world.signup("ord@example.org")
    mark = world.mark()
    r = world.client.post("/api/orders", json={"email": "ord@example.org", "items": [{"product_id": 1, "qty": 1}],
                                               "address": "12 MG Road", "pincode": "560001", "pay_method": "card", "pay_ref": "tok_1"})
    assert r.status_code == 201
    writes = [e for e in world.since(mark) if e["type"] == "db_write"]
    assert [(w["table"], w["purpose"]) for w in writes] == [("orders", "order_fulfilment")]
    assert world.verdicts(writes) == {}
