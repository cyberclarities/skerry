"""Sending through Microsoft Graph (MAIL_TRANSPORT=graph). See the project
spec SPEC-graph-mail.md and ADMIN_GUIDE.md section 7.3.

Nothing leaves the test: requests.post inside app.graph_mail is replaced
with a recorder that answers the way Entra and Graph do.
"""

import base64
import json
import os
import sys
from datetime import datetime, timedelta, timezone

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from test_security_fixes import _login, _make_app  # noqa: E402

TENANT = "11111111-2222-3333-4444-555555555555"
CLIENT = "66666666-7777-8888-9999-000000000000"
SENDER = "skerry@example.org"
TOKEN_URL = f"https://login.microsoftonline.com/{TENANT}/oauth2/v2.0/token"
SEND_URL = f"https://graph.microsoft.com/v1.0/users/{SENDER}/sendMail"

GRAPH = dict(MAIL_TRANSPORT="graph", MAIL_FROM=SENDER, GRAPH_TENANT_ID=TENANT,
             GRAPH_CLIENT_ID=CLIENT, GRAPH_CLIENT_SECRET="s3cret", GRAPH_CERT_PATH="")


class FakeResponse:
    def __init__(self, status, body=None):
        self.status_code = status
        self._body = body

    def json(self):
        if self._body is None:
            raise ValueError("no body")
        return self._body


class FakeMicrosoft:
    """Answers token and sendMail calls; records every call."""

    def __init__(self):
        self.calls = []
        self.token_reply = FakeResponse(200, {"access_token": "tok-1", "expires_in": 3599})
        self.send_reply = FakeResponse(202)

    def post(self, url, **kw):
        self.calls.append((url, kw))
        return self.token_reply if url == TOKEN_URL else self.send_reply

    def urls(self):
        return [u for u, _ in self.calls]


@pytest.fixture(autouse=True)
def _fresh_token_cache():
    from app import graph_mail
    graph_mail.clear_token_cache()
    yield
    graph_mail.clear_token_cache()


@pytest.fixture
def ms(monkeypatch):
    from app import graph_mail
    fake = FakeMicrosoft()
    monkeypatch.setattr(graph_mail.requests, "post", fake.post)
    return fake


@pytest.fixture
def app():
    return _make_app(**GRAPH)


def _deliver(app, to=("owner@example.org",), subject="Hello", body="Plain & simple"):
    from app.email_utils import deliver
    with app.app_context():
        return deliver(list(to), subject, body)


# ── Readiness ────────────────────────────────────────────────────────────
@pytest.mark.parametrize("change, words", [
    ({"GRAPH_TENANT_ID": ""}, "GRAPH_TENANT_ID is blank"),
    ({"GRAPH_TENANT_ID": "", "GRAPH_CLIENT_ID": ""}, "GRAPH_TENANT_ID and GRAPH_CLIENT_ID are blank"),
    ({"GRAPH_CLIENT_SECRET": ""}, "Neither GRAPH_CERT_PATH nor GRAPH_CLIENT_SECRET"),
    ({"MAIL_FROM": "", "SMTP_FROM": "skerry@localhost"}, "MAIL_FROM is not set"),
    ({"MAIL_TRANSPORT": "pigeon"}, "MAIL_TRANSPORT is 'pigeon'"),
])
def test_missing_settings_are_named(change, words):
    from app.email_utils import mail_configured, mail_problem
    cfg = {**GRAPH, **change}
    assert words in mail_problem(cfg)
    assert not mail_configured(cfg)


def test_complete_graph_settings_are_ready():
    from app.email_utils import mail_configured
    assert mail_configured(GRAPH)
    assert mail_configured({**GRAPH, "GRAPH_CLIENT_SECRET": "", "GRAPH_CERT_PATH": "/x.pem"})


def test_smtp_from_still_works_when_mail_from_is_blank():
    from app.email_utils import mail_configured, mail_from
    cfg = {**GRAPH, "MAIL_FROM": "", "SMTP_FROM": "old@example.org"}
    assert mail_from(cfg) == "old@example.org"
    assert mail_configured(cfg)


def test_smtp_is_still_the_default():
    from app.email_utils import mail_configured, transport
    assert transport({}) == "smtp"
    assert not mail_configured({"SMTP_HOST": ""})
    assert mail_configured({"SMTP_HOST": "mail.example.org"})


def test_incomplete_graph_setup_stops_the_send_with_a_reason(ms):
    app = _make_app(**{**GRAPH, "GRAPH_CLIENT_ID": ""})
    reason = _deliver(app)
    assert "GRAPH_CLIENT_ID is blank" in reason
    assert ms.calls == []


# ── Sending ──────────────────────────────────────────────────────────────
def test_send_signs_in_then_posts_to_the_senders_mailbox(app, ms):
    assert _deliver(app, to=("a@example.org", "b@example.org")) is None
    assert ms.urls() == [TOKEN_URL, SEND_URL]

    token_req = ms.calls[0][1]["data"]
    assert token_req["grant_type"] == "client_credentials"
    assert token_req["scope"] == "https://graph.microsoft.com/.default"
    assert token_req["client_secret"] == "s3cret"

    send = ms.calls[1][1]
    assert send["headers"]["Authorization"] == "Bearer tok-1"
    msg = send["json"]["message"]
    assert msg["subject"] == "Hello"
    assert msg["body"] == {"contentType": "Text", "content": "Plain & simple"}
    assert [r["emailAddress"]["address"] for r in msg["toRecipients"]] == ["a@example.org", "b@example.org"]
    assert send["json"]["saveToSentItems"] is True
    assert send["timeout"] == 30 and ms.calls[0][1]["timeout"] == 30


def test_token_is_reused_until_it_nears_expiry(app, ms):
    _deliver(app)
    _deliver(app)
    assert ms.urls().count(TOKEN_URL) == 1

    ms.token_reply = FakeResponse(200, {"access_token": "tok-2", "expires_in": 200})
    from app import graph_mail
    graph_mail.clear_token_cache()
    _deliver(app)
    _deliver(app)  # 200 seconds is inside the 5 minute margin, so it signs in again
    assert ms.urls().count(TOKEN_URL) == 3


def test_403_names_the_mailbox_and_the_check_to_run(app, ms):
    ms.send_reply = FakeResponse(403, {"error": {"code": "ErrorAccessDenied", "message": "Access is denied."}})
    reason = _deliver(app)
    assert SENDER in reason
    assert "Test-ServicePrincipalAuthorization" in reason
    assert "ErrorAccessDenied" in reason


def test_404_points_at_mail_from(app, ms):
    ms.send_reply = FakeResponse(404, {"error": {"code": "ErrorInvalidUser"}})
    assert "Check MAIL_FROM" in _deliver(app)


def test_401_drops_the_cached_token(app, ms):
    ms.send_reply = FakeResponse(401, {"error": {"code": "InvalidAuthenticationToken"}})
    assert _deliver(app) is not None
    ms.send_reply = FakeResponse(202)
    assert _deliver(app) is None
    assert ms.urls().count(TOKEN_URL) == 2


@pytest.mark.parametrize("code, words", [
    ("AADSTS7000215", "client secret is wrong"),
    ("AADSTS7000222", "client secret has expired"),
    ("AADSTS700016", "No app with GRAPH_CLIENT_ID"),
])
def test_sign_in_failures_are_put_in_words(app, ms, code, words):
    ms.token_reply = FakeResponse(401, {"error": "invalid_client",
                                        "error_description": f"{code}: Something long.\r\nTrace ID: x"})
    reason = _deliver(app)
    assert words in reason and code in reason
    assert ms.urls() == [TOKEN_URL]


def test_unknown_sign_in_failure_keeps_microsofts_first_line(app, ms):
    ms.token_reply = FakeResponse(400, {"error": "invalid_request",
                                        "error_description": "AADSTS12345: New thing.\r\nTrace ID: x"})
    assert "AADSTS12345: New thing." in _deliver(app)


def test_network_failure_is_a_reason_not_a_crash(app, monkeypatch):
    from app import graph_mail

    def boom(*a, **k):
        raise graph_mail.requests.ConnectionError("no route to host")

    monkeypatch.setattr(graph_mail.requests, "post", boom)
    assert "Could not reach Microsoft sign-in" in _deliver(app)


def test_the_secret_never_reaches_the_log(app, ms, caplog):
    ms.send_reply = FakeResponse(403, {"error": {"code": "ErrorAccessDenied"}})
    _deliver(app)
    assert "s3cret" not in caplog.text


# ── Certificate ──────────────────────────────────────────────────────────
@pytest.fixture
def cert_pem(tmp_path):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "skerry-mail")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now).not_valid_after(now + timedelta(days=365))
            .sign(key, hashes.SHA256()))
    path = tmp_path / "skerry-mail.pem"
    path.write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                          serialization.NoEncryption())
        + cert.public_bytes(serialization.Encoding.PEM))
    return path, cert


def _unb64(part):
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


def test_certificate_assertion_is_signed_and_names_the_certificate(cert_pem):
    import hashlib

    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding
    from cryptography.hazmat.primitives.serialization import Encoding

    from app.graph_mail import client_assertion

    path, cert = cert_pem
    jwt = client_assertion(TENANT, CLIENT, str(path), now=1_800_000_000)
    head, body, sig = jwt.split(".")
    header, claims = json.loads(_unb64(head)), json.loads(_unb64(body))

    der = cert.public_bytes(Encoding.DER)
    assert header["alg"] == "RS256"
    assert _unb64(header["x5t#S256"]) == hashlib.sha256(der).digest()
    assert claims["aud"] == TOKEN_URL
    assert claims["iss"] == claims["sub"] == CLIENT
    assert claims["exp"] - claims["nbf"] == 600
    cert.public_key().verify(_unb64(sig), f"{head}.{body}".encode(), padding.PKCS1v15(), hashes.SHA256())


def test_certificate_wins_over_secret(ms, cert_pem):
    app = _make_app(**{**GRAPH, "GRAPH_CERT_PATH": str(cert_pem[0])})
    assert _deliver(app) is None
    data = ms.calls[0][1]["data"]
    assert "client_secret" not in data
    assert data["client_assertion_type"] == "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
    assert data["client_assertion"].count(".") == 2


def test_missing_certificate_file_is_named(ms, tmp_path):
    app = _make_app(**{**GRAPH, "GRAPH_CERT_PATH": str(tmp_path / "nope.pem")})
    reason = _deliver(app)
    assert "Cannot read GRAPH_CERT_PATH" in reason
    assert ms.calls == []


def test_certificate_without_its_key_is_named(ms, cert_pem, tmp_path):
    from cryptography.hazmat.primitives.serialization import Encoding
    only_cert = tmp_path / "cert-only.pem"
    only_cert.write_bytes(cert_pem[1].public_bytes(Encoding.PEM))
    app = _make_app(**{**GRAPH, "GRAPH_CERT_PATH": str(only_cert)})
    assert "no readable private key" in _deliver(app)


# ── Pages ────────────────────────────────────────────────────────────────
def test_settings_page_names_the_transport(app):
    c = app.test_client()
    _login(c)
    html = c.get("/settings/email").get_data(as_text=True)
    assert "through Microsoft Graph" in html and SENDER in html


def test_settings_page_says_what_is_missing():
    app = _make_app(**{**GRAPH, "GRAPH_TENANT_ID": ""})
    c = app.test_client()
    _login(c)
    html = c.get("/settings/email").get_data(as_text=True)
    assert "GRAPH_TENANT_ID is blank" in html
