"""Regression tests for the 2026-12-17 OWASP review (REVIEW-2026-12-17.md).

Each test names the review item it holds in place. If one fails, read that
section of the review before changing the test.
"""

import io
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import pytest  # noqa: E402

from test_security_fixes import (  # noqa: E402
    OPERATOR_PW, _login, _make_app, _make_operator, _make_risk, _oidc_login,
)


@pytest.fixture
def app():
    return _make_app()


# -- 1.1 Request size ---------------------------------------------------------

def test_1_1_anonymous_oversized_body_is_refused_unread():
    app = _make_app(WTF_CSRF_ENABLED=True, MAX_CONTENT_LENGTH=1024 * 1024)
    c = app.test_client()
    big = {"f": (io.BytesIO(b"A" * (3 * 1024 * 1024)), "x.bin")}
    r = c.post("/login", data=big, content_type="multipart/form-data")
    assert r.status_code == 413
    assert b"Request Too Large" in r.data


def test_1_1_ordinary_login_still_works_under_the_cap():
    app = _make_app()
    r = _login(app.test_client())
    assert r.status_code == 302


def test_1_1_db_import_gets_its_own_larger_cap(monkeypatch):
    app = _make_app(MAX_CONTENT_LENGTH=1024, DB_IMPORT_MAX_BYTES=4 * 1024 * 1024)
    c = app.test_client()
    _login(c)
    # Over the global cap, under the import cap: reaches the view, which
    # rejects it as not a SQLite file. That is the view answering, not a 413.
    body = {"db_file": (io.BytesIO(b"not a database" * 1000), "x.db")}
    r = c.post("/settings/db/import", data=body, content_type="multipart/form-data")
    assert r.status_code == 302
    # Over the import cap: refused.
    body = {"db_file": (io.BytesIO(b"A" * (5 * 1024 * 1024)), "x.db")}
    r = c.post("/settings/db/import", data=body, content_type="multipart/form-data")
    assert r.status_code == 413


def test_1_1_the_larger_cap_is_not_open_to_other_routes():
    app = _make_app(MAX_CONTENT_LENGTH=1024, DB_IMPORT_MAX_BYTES=4 * 1024 * 1024)
    c = app.test_client()
    _login(c)
    body = {"f": (io.BytesIO(b"A" * 8192), "x.bin")}
    r = c.post("/users/new", data=body, content_type="multipart/form-data")
    assert r.status_code == 413


def test_1_1_anonymous_upload_to_the_import_url_gets_the_small_cap():
    app = _make_app(WTF_CSRF_ENABLED=True, MAX_CONTENT_LENGTH=1024,
                    DB_IMPORT_MAX_BYTES=4 * 1024 * 1024)
    body = {"db_file": (io.BytesIO(b"A" * 8192), "x.db")}
    r = app.test_client().post("/settings/db/import", data=body,
                               content_type="multipart/form-data")
    assert r.status_code == 413


def test_1_1_operator_upload_to_the_import_url_gets_the_small_cap():
    # CSRF on, so the form is read before the route's admin check, which is
    # the path the cap has to hold on. Signed in through the session directly,
    # since a login POST would need a token.
    app = _make_app(WTF_CSRF_ENABLED=True, MAX_CONTENT_LENGTH=1024,
                    DB_IMPORT_MAX_BYTES=4 * 1024 * 1024)
    op_id = _make_operator(app)
    c = app.test_client()
    from app.models import User, db
    with app.app_context():
        stamp_id = db.session.get(User, op_id).get_id()
    with c.session_transaction() as sess:
        sess["_user_id"] = stamp_id
        sess["_fresh"] = True
    body = {"db_file": (io.BytesIO(b"A" * 8192), "x.db")}
    r = c.post("/settings/db/import", data=body, content_type="multipart/form-data")
    assert r.status_code == 413


# -- 1.2 Owner rights by display name ----------------------------------------

def _pair_from_before(app, name="Pat Smith"):
    """Two users sharing a name, as an older database can hold. Written
    straight to the table, since the app no longer allows it."""
    a = _make_operator(app, "alice", name=name)
    b = _make_operator(app, "bob", name=name)
    return a, b


def test_1_2_a_shared_name_grants_no_owner_rights(app):
    a, _ = _pair_from_before(app)
    rid = _make_risk(app, created_by_id=None, risk_owner="Pat Smith")
    for who in ("alice", "bob"):
        c = app.test_client()
        _login(c, who, OPERATOR_PW)
        assert c.get(f"/risks/{rid}/edit").status_code == 403, who


def test_1_2_the_creator_keeps_rights_whatever_the_name(app):
    a, _ = _pair_from_before(app)
    rid = _make_risk(app, created_by_id=a, risk_owner="Pat Smith")
    c = app.test_client()
    _login(c, "alice", OPERATOR_PW)
    assert c.get(f"/risks/{rid}/edit").status_code == 200
    c = app.test_client()
    _login(c, "bob", OPERATOR_PW)
    assert c.get(f"/risks/{rid}/edit").status_code == 403


def test_1_2_a_unique_owner_name_still_grants_rights(app):
    _make_operator(app, "alice", name="Pat Smith")
    rid = _make_risk(app, created_by_id=None, risk_owner="  pat smith ")
    c = app.test_client()
    _login(c, "alice", OPERATOR_PW)
    assert c.get(f"/risks/{rid}/edit").status_code == 200


def test_1_2_an_inactive_namesake_does_not_block_the_owner(app):
    from app.models import User, db
    _, b = _pair_from_before(app)
    with app.app_context():
        db.session.get(User, b).is_active = False
        db.session.commit()
    rid = _make_risk(app, created_by_id=None, risk_owner="Pat Smith")
    c = app.test_client()
    _login(c, "alice", OPERATOR_PW)
    assert c.get(f"/risks/{rid}/edit").status_code == 200


def test_1_2_admin_cannot_create_a_second_user_with_a_name(app):
    from app.models import User
    _make_operator(app, "alice", name="Pat Smith")
    c = app.test_client()
    _login(c)
    c.post("/users/new", data={"username": "bob", "email": "bob@example.org",
                               "name": "PAT SMITH ", "role": "operator",
                               "password": "Another-Password-1"})
    with app.app_context():
        assert User.query.filter_by(username="bob").first() is None


def test_1_2_admin_cannot_rename_a_user_onto_a_taken_name(app):
    from app.models import User, db
    _make_operator(app, "alice", name="Pat Smith")
    b = _make_operator(app, "bob", name="Bob Jones")
    c = app.test_client()
    _login(c)
    c.post(f"/users/{b}/edit", data={"name": "pat smith", "role": "operator",
                                     "is_active": "on"})
    with app.app_context():
        assert db.session.get(User, b).name == "Bob Jones"
    # Saving a user under their own name, with a case change, is fine.
    c.post(f"/users/{b}/edit", data={"name": "BOB JONES", "role": "operator",
                                     "is_active": "on"})
    with app.app_context():
        assert db.session.get(User, b).name == "BOB JONES"


def test_1_2_sso_sign_up_with_a_taken_name_gets_a_unique_one(app):
    from app.models import User
    _make_operator(app, "alice", name="Pat Smith")
    resp = _oidc_login(app, {"sub": "pat2-sub", "email": "pat2@example.org",
                             "email_verified": True, "name": "Pat Smith"})
    assert resp.status_code == 302 and "/login" not in resp.headers["Location"]
    with app.app_context():
        u = User.query.filter_by(email="pat2@example.org").first()
        assert u.name == "Pat Smith (pat2@example.org)"
        assert User.duplicate_names() == []


def test_1_2_owner_email_is_not_sent_to_one_of_a_pair(app):
    from app.email_utils import _emails_for_name
    _pair_from_before(app)
    with app.app_context():
        assert _emails_for_name("Pat Smith") == []
    _make_operator(app, "carol", name="Carol Ng")
    with app.app_context():
        assert _emails_for_name("carol ng") == ["carol@example.org"]


# -- 1.3 Content Security Policy ----------------------------------------------

def _csp(resp):
    return resp.headers.get("Content-Security-Policy", "")


def test_1_3_pages_carry_a_nonce_policy(app):
    r = app.test_client().get("/login")
    csp = _csp(r)
    assert "script-src 'self' 'nonce-" in csp
    for d in ("object-src 'none'", "base-uri 'self'", "frame-ancestors 'none'",
              "form-action 'self'"):
        assert d in csp
    assert "unsafe-inline" not in csp.split("script-src")[1].split(";")[0]


def test_1_3_every_script_tag_carries_this_requests_nonce(app):
    import re
    c = app.test_client()
    _login(c)
    for path in ("/dashboard", "/risks/", "/risks/new", "/users/", "/settings/",
                 "/reports/trend", "/reports/briefing", "/reports/leverage", "/login"):
        if path == "/login":
            c = app.test_client()
        r = c.get(path)
        assert r.status_code == 200, path
        nonce = re.search(r"'nonce-([^']+)'", _csp(r)).group(1)
        tags = re.findall(rb"<script\b[^>]*>", r.data)
        assert tags, path
        for tag in tags:
            assert f'nonce="{nonce}"'.encode() in tag, (path, tag)


def test_1_3_nonce_changes_per_request(app):
    c = app.test_client()
    a, b = _csp(c.get("/login")), _csp(c.get("/login"))
    assert a and b and a != b


def test_1_3_no_inline_event_handlers_left_in_templates():
    import pathlib
    import re
    root = pathlib.Path(__file__).resolve().parent.parent / "app" / "templates"
    hits = [f"{p.name}: {m.group(0)}" for p in root.rglob("*.html")
            for m in re.finditer(r"\son[a-z]+\s*=", p.read_text())]
    assert hits == []


def test_1_3_report_only_switch(app):
    app2 = _make_app(CSP_REPORT_ONLY=True)
    r = app2.test_client().get("/login")
    assert "Content-Security-Policy" not in r.headers
    assert "nonce-" in r.headers["Content-Security-Policy-Report-Only"]


def test_1_3_json_and_downloads_get_no_page_policy(app):
    c = app.test_client()
    assert "Content-Security-Policy" not in c.get("/health").headers


# -- 2.1 Back links on Splashtop and Jamf triage ------------------------------

@pytest.mark.parametrize("path", ["/splashtop/triage", "/jamf/triage"])
@pytest.mark.parametrize("back", ["//evil.example", "/\\evil.example",
                                  "https://evil.example/", "/\t/evil.example"])
def test_2_1_triage_back_cannot_leave_the_site(app, path, back):
    _make_operator(app)
    c = app.test_client()
    _login(c, "op", OPERATOR_PW)
    r = c.post(path, data={"back": back})
    assert r.status_code == 302
    loc = r.headers["Location"]
    assert "evil.example" not in loc, loc


@pytest.mark.parametrize("path", ["/splashtop/triage", "/jamf/triage"])
def test_2_1_triage_back_keeps_local_paths(app, path):
    _make_operator(app)
    c = app.test_client()
    _login(c, "op", OPERATOR_PW)
    r = c.post(path, data={"back": "/splashtop/?page=2"})
    assert r.headers["Location"].endswith("/splashtop/?page=2")


# -- 2.2 SSO with no group mapped ---------------------------------------------

def test_2_2_shared_tenant_detection():
    from app import oidc_tenant_is_shared as shared
    base = "https://login.microsoftonline.com/{}/v2.0/.well-known/openid-configuration"
    for t in ("common", "organizations", "consumers", "Common"):
        assert shared(base.format(t)), t
    assert not shared(base.format("0b1c2d3e-aaaa-bbbb-cccc-1234567890ab"))
    assert not shared("")


def test_2_2_shared_tenant_without_groups_refuses_sso():
    from app.models import User
    app = _make_app(OIDC_DISCOVERY_URL="https://login.microsoftonline.com/common/v2.0/"
                                       ".well-known/openid-configuration")
    r = _oidc_login(app, {"sub": "s1", "email": "x@outside.example",
                          "email_verified": True, "name": "Outsider"})
    assert "/login" in r.headers["Location"]
    with app.app_context():
        assert User.query.filter_by(email="x@outside.example").first() is None


def test_2_2_shared_tenant_with_a_group_still_works():
    app = _make_app(OIDC_DISCOVERY_URL="https://login.microsoftonline.com/organizations/v2.0/"
                                       ".well-known/openid-configuration",
                    OIDC_VIEWER_GROUP="grp-viewers")
    r = _oidc_login(app, {"sub": "s2", "email": "v@example.org", "email_verified": True,
                          "name": "Vee", "groups": ["grp-viewers"]})
    assert "/login" not in r.headers["Location"]


def test_2_2_own_tenant_without_groups_still_signs_in_as_viewer(app):
    from app.models import User
    r = _oidc_login(app, {"sub": "s3", "email": "t@example.org", "email_verified": True,
                          "name": "Tee"})
    assert "/login" not in r.headers["Location"]
    with app.app_context():
        assert User.query.filter_by(email="t@example.org").first().role == "viewer"


# -- 2.4 Sign-in audit lines ----------------------------------------------------

def _audit_lines(caplog):
    return [r.getMessage() for r in caplog.records if r.getMessage().startswith("AUDIT")]


def test_2_4_local_sign_in_and_out_are_logged(app, caplog):
    caplog.set_level("INFO")
    c = app.test_client()
    _login(c)
    c.post("/logout")
    lines = _audit_lines(caplog)
    assert any(line.startswith("AUDIT sign-in by admin") and "local password" in line
               for line in lines), lines
    assert any(line.startswith("AUDIT sign-out by admin") for line in lines), lines


def test_2_4_failed_sign_in_writes_no_audit_success(app, caplog):
    caplog.set_level("INFO")
    app.test_client().post("/login", data={"username": "admin", "password": "wrong"})
    assert not any("AUDIT sign-in" in line for line in _audit_lines(caplog))


def test_2_4_sso_creation_role_change_and_sign_in_are_logged(caplog):
    caplog.set_level("INFO")
    app = _make_app(OIDC_VIEWER_GROUP="v", OIDC_OPERATOR_GROUP="o")
    info = {"sub": "s4", "email": "r@example.org", "email_verified": True, "name": "Arr"}
    _oidc_login(app, {**info, "groups": ["v"]})
    first = _audit_lines(caplog)
    assert any("SSO account created by r@example.org" in line for line in first), first
    assert any("sign-in by r@example.org" in line and "SSO" in line for line in first), first
    caplog.clear()
    _oidc_login(app, {**info, "groups": ["o"]})
    second = _audit_lines(caplog)
    assert any("SSO role change" in line and "viewer to operator" in line
               for line in second), second


# -- 2.5 No caching of signed-in pages ------------------------------------------

def test_2_5_signed_in_pages_are_no_store(app):
    c = app.test_client()
    _login(c)
    for path in ("/dashboard", "/risks/", "/users/", "/export/excel"):
        assert c.get(path).headers.get("Cache-Control") == "no-store", path


def test_2_5_static_and_anonymous_pages_are_left_alone(app):
    c = app.test_client()
    assert c.get("/login").headers.get("Cache-Control") != "no-store"
    _login(c)
    r = c.get("/static/favicon.svg")
    assert r.status_code == 200
    assert r.headers.get("Cache-Control") != "no-store"


# -- 2.6 X-Forwarded-Host is not trusted ----------------------------------------

def test_2_6_proxyfix_trusts_address_and_scheme_only(app):
    assert app.wsgi_app.x_for == 1 and app.wsgi_app.x_proto == 1
    assert app.wsgi_app.x_host == 0


def test_2_6_forwarded_host_does_not_reach_the_sso_redirect_uri(monkeypatch):
    app = _make_app()

    captured = {}

    class _Fake:
        class oidc:  # noqa: N801
            @staticmethod
            def authorize_redirect(uri):
                captured["uri"] = uri
                from flask import redirect
                return redirect("https://idp.example/authorize")

    app.extensions["oauth"] = _Fake
    c = app.test_client()
    c.get("/auth/oidc/login", base_url="https://skerry.example.org",
          headers={"X-Forwarded-Host": "evil.example", "X-Forwarded-Proto": "https"})
    assert captured["uri"].startswith("https://skerry.example.org/"), captured


# -- 2.3 Sign-in hardening ------------------------------------------------------

# ADMIN_PASSWORD length

def test_2_3_short_admin_password_refuses_to_start():
    with pytest.raises(RuntimeError, match="12 characters"):
        _make_app(ADMIN_PASSWORD="short-pw")


# Per-account throttle

def _throttled_app(**kw):
    return _make_app(RATELIMIT_ENABLED=True, LOGIN_RATE_LIMIT="1000 per minute",
                     LOGIN_USER_RATE_LIMIT="3 per hour", **kw)


def test_2_3_failures_on_one_account_from_many_addresses_are_throttled():
    app = _throttled_app()
    _make_operator(app, "victim1")
    codes = []
    for i in range(5):
        c = app.test_client()
        r = c.post("/login", data={"username": "victim1", "password": "wrong"},
                   environ_base={"REMOTE_ADDR": f"10.0.0.{i + 1}"})
        codes.append(r.status_code)
    assert codes[:3] == [200, 200, 200] and codes[3] == 429, codes


def test_2_3_successful_sign_ins_do_not_count():
    app = _throttled_app()
    _make_operator(app, "busy1")
    for _ in range(5):
        r = app.test_client().post("/login", data={"username": "busy1",
                                                   "password": OPERATOR_PW})
        assert r.status_code == 302


def test_2_3_one_accounts_failures_do_not_throttle_another():
    app = _throttled_app()
    _make_operator(app, "noisy1")
    _make_operator(app, "quiet1", name="Quiet One")
    for _ in range(4):
        app.test_client().post("/login", data={"username": "noisy1", "password": "x"})
    r = app.test_client().post("/login", data={"username": "quiet1", "password": OPERATOR_PW})
    assert r.status_code == 302


# Session counter

def test_2_3_sign_out_ends_a_copied_session():
    app = _make_app()
    a = app.test_client()
    _login(a)
    b = app.test_client()
    b.set_cookie("skerry_session", a.get_cookie("skerry_session").value)
    assert b.get("/dashboard").status_code == 200
    a.post("/logout")
    assert b.get("/dashboard").status_code == 302


# Flask-Login 0.6.3 calls datetime.utcnow() when it sets a remember cookie,
# which Python 3.12 deprecates. Its code, not Skerry's; a warning only.
@pytest.mark.filterwarnings("ignore:datetime.datetime.utcnow:DeprecationWarning")
def test_2_3_sign_out_ends_a_copied_remember_cookie():
    app = _make_app()
    a = app.test_client()
    a.post("/login", data={"username": "admin", "password": __import__(
        "test_security_fixes").ADMIN_PW, "remember": "on"})
    remember = a.get_cookie("skerry_remember").value
    b = app.test_client()
    b.set_cookie("skerry_remember", remember)
    assert b.get("/dashboard").status_code == 200
    a.post("/logout")
    c = app.test_client()
    c.set_cookie("skerry_remember", remember)
    assert c.get("/dashboard").status_code == 302


def test_2_3_cookies_from_before_the_counter_still_work():
    from app.models import User
    app = _make_app()
    c = app.test_client()
    with app.app_context():
        u = User.query.filter_by(username="admin").first()
        old_style = f"{u.id}:{u.session_stamp()}"
    with c.session_transaction() as s:
        s["_user_id"] = old_style
        s["_fresh"] = True
    assert c.get("/dashboard").status_code == 200


def test_2_3_signing_out_twice_from_two_sessions_is_harmless():
    app = _make_app()
    a, b = app.test_client(), app.test_client()
    _login(a)
    _login(b)
    a.post("/logout")
    assert b.get("/dashboard").status_code == 302
    _login(b)
    assert b.get("/dashboard").status_code == 200


# TOTP core

def test_2_3_totp_matches_rfc_6238_test_vectors():
    import base64
    from app import mfa
    secret = base64.b32encode(b"12345678901234567890").decode()
    for t, want in ((59, "94287082"), (1111111109, "07081804"),
                    (1111111111, "14050471"), (1234567890, "89005924"),
                    (2000000000, "69279037"), (20000000000, "65353130")):
        assert mfa.code_at(secret, t // 30, digits=8) == want, t


def test_2_3_a_code_is_accepted_once_and_only_nearby():
    from app import mfa
    secret = mfa.new_secret()
    now = 1_800_000_000
    step = mfa.current_step(now)
    code = mfa.code_at(secret, step)
    assert mfa.matching_step(secret, code, now=now) == step
    assert mfa.matching_step(secret, code, after_step=step, now=now) is None
    assert mfa.matching_step(secret, mfa.code_at(secret, step - 1), now=now) == step - 1
    assert mfa.matching_step(secret, mfa.code_at(secret, step - 3), now=now) is None
    assert mfa.matching_step(secret, "12345", now=now) is None


# MFA sign-in flow

class _Clock:
    """Moves mfa's clock in whole 30-second steps, so each test code is new."""
    def __init__(self, monkeypatch):
        import app.mfa as m
        self.t = 1_800_000_000.0
        monkeypatch.setattr(m.time, "time", lambda: self.t)

    def tick(self):
        self.t += 30


def _mfa_app(**kw):
    return _make_app(LOCAL_MFA_REQUIRED=True, **kw)


def _setup_secret(c):
    with c.session_transaction() as s:
        return s["mfa_setup"]["secret"]


def _enroll(app, c, clock, username="op"):
    """Password, then the forced setup. Returns (secret, recovery codes)."""
    import re
    from app import mfa
    r = c.post("/login", data={"username": username, "password": OPERATOR_PW})
    assert r.headers["Location"].endswith("/login/mfa/setup")
    page = c.get("/login/mfa/setup")
    assert page.status_code == 200 and b'src="data:image/svg+xml' in page.data
    secret = _setup_secret(c)
    r = c.post("/login/mfa/setup",
               data={"code": mfa.code_at(secret, mfa.current_step())})
    assert r.status_code == 200 and b"recovery codes" in r.data
    codes = re.findall(rb'<span class="recovery">([a-z0-9-]+)</span>', r.data)
    assert len(codes) == 10
    return secret, [x.decode() for x in codes]


def test_2_3_required_mfa_forces_setup_before_any_page(monkeypatch):
    clock = _Clock(monkeypatch)
    app = _mfa_app()
    _make_operator(app)
    c = app.test_client()
    c.post("/login", data={"username": "op", "password": OPERATOR_PW})
    assert c.get("/dashboard").status_code == 302     # password alone is not in
    _enroll(app, app.test_client(), clock)


def test_2_3_setup_signs_in_and_stores_the_secret_encrypted(monkeypatch):
    from app.models import User, UserMFA, db
    clock = _Clock(monkeypatch)
    app = _mfa_app()
    op_id = _make_operator(app)
    c = app.test_client()
    secret, _ = _enroll(app, c, clock)
    assert c.get("/dashboard").status_code == 200
    with app.app_context():
        rec = db.session.get(UserMFA, op_id)
        assert secret not in rec.secret_enc
        assert db.session.get(User, op_id).mfa_enabled


def test_2_3_enrolled_sign_in_needs_a_fresh_code(monkeypatch, caplog):
    from app import mfa
    clock = _Clock(monkeypatch)
    app = _mfa_app()
    _make_operator(app)
    secret, _ = _enroll(app, app.test_client(), clock)

    c = app.test_client()
    r = c.post("/login", data={"username": "op", "password": OPERATOR_PW})
    assert r.headers["Location"].endswith("/login/mfa")
    # The code used for setup, same step: refused as a replay.
    r = c.post("/login/mfa", data={"code": mfa.code_at(secret, mfa.current_step())})
    assert r.status_code == 200 and c.get("/dashboard").status_code == 302
    r = c.post("/login/mfa", data={"code": "000000"})
    assert r.status_code == 200
    clock.tick()
    caplog.set_level("INFO")
    r = c.post("/login/mfa", data={"code": mfa.code_at(secret, mfa.current_step())})
    assert r.status_code == 302
    assert c.get("/dashboard").status_code == 200
    assert any("AUDIT sign-in by op" in m and "local password + totp" in m
               for m in (x.getMessage() for x in caplog.records))


def test_2_3_recovery_code_works_once(monkeypatch):
    clock = _Clock(monkeypatch)
    app = _mfa_app()
    _make_operator(app)
    _, codes = _enroll(app, app.test_client(), clock)
    for expect in (302, 200):
        c = app.test_client()
        c.post("/login", data={"username": "op", "password": OPERATOR_PW})
        r = c.post("/login/mfa", data={"code": codes[0].upper()})
        assert r.status_code == expect


def test_2_3_code_step_times_out(monkeypatch):
    import app.routes.auth_routes as ar
    clock = _Clock(monkeypatch)
    app = _mfa_app()
    _make_operator(app)
    secret, _ = _enroll(app, app.test_client(), clock)
    c = app.test_client()
    c.post("/login", data={"username": "op", "password": OPERATOR_PW})
    real = ar.time.time
    monkeypatch.setattr(ar.time, "time", lambda: real() + ar.PENDING_SECONDS + 5)
    r = c.get("/login/mfa")
    assert r.status_code == 302 and r.headers["Location"].endswith("/login")


def test_2_3_password_change_mid_step_voids_it(monkeypatch):
    from app import mfa
    from app.models import User, db
    clock = _Clock(monkeypatch)
    app = _mfa_app()
    op_id = _make_operator(app)
    secret, _ = _enroll(app, app.test_client(), clock)
    c = app.test_client()
    c.post("/login", data={"username": "op", "password": OPERATOR_PW})
    with app.app_context():
        db.session.get(User, op_id).set_password("A-new-password-99")
        db.session.commit()
    clock.tick()
    r = c.post("/login/mfa", data={"code": mfa.code_at(secret, mfa.current_step())})
    assert r.status_code == 302 and r.headers["Location"].endswith("/login")
    assert c.get("/dashboard").status_code == 302


def test_2_3_optional_mode_leaves_unenrolled_users_alone():
    app = _make_app(LOCAL_MFA_REQUIRED=False)
    _make_operator(app)
    r = app.test_client().post("/login", data={"username": "op", "password": OPERATOR_PW})
    assert r.headers["Location"].endswith("/dashboard")


def test_2_3_sso_sign_in_is_not_asked_for_a_code():
    app = _mfa_app()
    r = _oidc_login(app, {"sub": "s-mfa", "email": "sso@example.org",
                          "email_verified": True, "name": "Sso User"})
    assert "/login" not in r.headers["Location"]


def test_2_3_new_secret_key_makes_the_stored_secret_unreadable(monkeypatch):
    from app import mfa
    clock = _Clock(monkeypatch)
    app = _mfa_app()
    _make_operator(app)
    secret, _ = _enroll(app, app.test_client(), clock)
    app.config["SECRET_KEY"] = "a-different-key-" + "k" * 40
    c = app.test_client()
    c.post("/login", data={"username": "op", "password": OPERATOR_PW})
    clock.tick()
    r = c.post("/login/mfa", data={"code": mfa.code_at(secret, mfa.current_step())})
    assert r.status_code == 200 and b"administrator to reset" in r.data


def test_2_3_admin_reset_removes_the_authenticator_and_ends_sessions(monkeypatch):
    from app.models import UserMFA, db
    clock = _Clock(monkeypatch)
    app = _mfa_app()
    op_id = _make_operator(app)
    op = app.test_client()
    _enroll(app, op, clock)
    assert op.get("/dashboard").status_code == 200

    admin_app_client = app.test_client()
    # The admin is a local account too, so it enrolls first.
    from test_security_fixes import ADMIN_PW
    from app import mfa
    admin_app_client.post("/login", data={"username": "admin", "password": ADMIN_PW})
    admin_app_client.get("/login/mfa/setup")
    s = _setup_secret(admin_app_client)
    admin_app_client.post("/login/mfa/setup", data={"code": mfa.code_at(s, mfa.current_step())})

    r = admin_app_client.post(f"/users/{op_id}/mfa/reset")
    assert r.status_code == 302
    with app.app_context():
        assert db.session.get(UserMFA, op_id) is None
    assert op.get("/dashboard").status_code == 302


def test_2_3_operator_cannot_reset_anyone(monkeypatch):
    app = _make_app()
    op_id = _make_operator(app)
    c = app.test_client()
    _login(c, "op", OPERATOR_PW)
    assert c.post(f"/users/{op_id}/mfa/reset").status_code == 403


def test_2_3_command_line_reset(monkeypatch):
    from app.models import UserMFA, db
    clock = _Clock(monkeypatch)
    app = _mfa_app()
    op_id = _make_operator(app)
    _enroll(app, app.test_client(), clock)
    out = app.test_cli_runner().invoke(args=["reset-mfa", "OP"])
    assert out.exit_code == 0, out.output
    with app.app_context():
        assert db.session.get(UserMFA, op_id) is None
    bad = app.test_cli_runner().invoke(args=["reset-mfa", "nobody"])
    assert bad.exit_code != 0


# Account Security page

def test_2_3_new_recovery_codes_need_a_current_code(monkeypatch):
    from app import mfa
    clock = _Clock(monkeypatch)
    app = _mfa_app()
    _make_operator(app)
    c = app.test_client()
    secret, old = _enroll(app, c, clock)
    r = c.post("/account/security/recovery-codes", data={"code": "000000"})
    assert r.status_code == 200 and b"did not match" in r.data
    clock.tick()
    r = c.post("/account/security/recovery-codes",
               data={"code": mfa.code_at(secret, mfa.current_step())})
    assert r.status_code == 200 and b"no longer work" in r.data
    # An old recovery code is now dead.
    d = app.test_client()
    d.post("/login", data={"username": "op", "password": OPERATOR_PW})
    assert d.post("/login/mfa", data={"code": old[1]}).status_code == 200


def test_2_3_move_to_a_new_device(monkeypatch):
    from app import mfa
    clock = _Clock(monkeypatch)
    app = _mfa_app()
    _make_operator(app)
    c = app.test_client()
    old_secret, _ = _enroll(app, c, clock)
    clock.tick()
    r = c.post("/account/security/replace",
               data={"code": mfa.code_at(old_secret, mfa.current_step())})
    assert r.headers["Location"].endswith("/login/mfa/setup")
    c.get("/login/mfa/setup")
    new_secret = _setup_secret(c)
    assert new_secret != old_secret
    clock.tick()
    r = c.post("/login/mfa/setup", data={"code": mfa.code_at(new_secret, mfa.current_step())})
    assert r.status_code == 200
    # The new phone signs in; the old one does not.
    clock.tick()
    d = app.test_client()
    d.post("/login", data={"username": "op", "password": OPERATOR_PW})
    assert d.post("/login/mfa", data={"code": mfa.code_at(old_secret, mfa.current_step())}).status_code == 200
    assert d.post("/login/mfa", data={"code": mfa.code_at(new_secret, mfa.current_step())}).status_code == 302


def test_2_3_signed_in_user_cannot_replace_without_proving_the_old_one(monkeypatch):
    clock = _Clock(monkeypatch)
    app = _mfa_app()
    _make_operator(app)
    c = app.test_client()
    _enroll(app, c, clock)
    r = c.get("/login/mfa/setup")
    assert r.status_code == 302 and r.headers["Location"].endswith("/account/security")


def test_2_3_turn_off_is_refused_when_required(monkeypatch):
    from app import mfa
    clock = _Clock(monkeypatch)
    app = _mfa_app()
    _make_operator(app)
    c = app.test_client()
    secret, _ = _enroll(app, c, clock)
    clock.tick()
    c.post("/account/security/turn-off", data={"code": mfa.code_at(secret, mfa.current_step())})
    from app.models import User
    with app.app_context():
        assert User.query.filter_by(username="op").first().mfa_enabled


def test_2_3_turn_off_works_when_optional(monkeypatch):
    from app import mfa
    from app.models import User
    clock = _Clock(monkeypatch)
    app = _make_app(LOCAL_MFA_REQUIRED=False)
    _make_operator(app)
    c = app.test_client()
    _login(c, "op", OPERATOR_PW)
    c.get("/login/mfa/setup")
    secret = _setup_secret(c)
    c.post("/login/mfa/setup", data={"code": mfa.code_at(secret, mfa.current_step())})
    clock.tick()
    c.post("/account/security/turn-off", data={"code": mfa.code_at(secret, mfa.current_step())})
    with app.app_context():
        assert not User.query.filter_by(username="op").first().mfa_enabled


def test_2_3_pages_render(monkeypatch):
    app = _make_app()
    c = app.test_client()
    _login(c)
    assert c.get("/account/security").status_code == 200
    users = c.get("/users/")
    assert b"No MFA" in users.data
