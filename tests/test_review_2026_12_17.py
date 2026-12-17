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
