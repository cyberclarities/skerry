"""Send mail through Microsoft Graph as one mailbox, with app-only auth.

Used when MAIL_TRANSPORT=graph. See ADMIN_GUIDE.md section 7.3 for the
tenant side, and the project spec SPEC-graph-mail.md for why.

The app registration carries no Mail.Send API permission in Entra. Exchange
Online RBAC for Applications grants it, scoped to the one mailbox Skerry
sends from. An Entra grant would be tenant-wide and would override the scope.

Plain requests and cryptography, both already pinned, so the lock file does
not change for this.
"""

import base64
import hashlib
import json
import logging
import threading
import time
import uuid

import requests

log = logging.getLogger(__name__)

LOGIN_HOST = "https://login.microsoftonline.com"
GRAPH_HOST = "https://graph.microsoft.com"
SCOPE = "https://graph.microsoft.com/.default"
ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

# Same limit as SMTP: a dead endpoint must not hang the page that pressed Send.
HTTP_TIMEOUT = 30

# Ask for a new token this long before the old one runs out, so a send never
# goes out with a token that dies on the way.
EXPIRY_MARGIN = 300

_cache = {}
_cache_lock = threading.Lock()


class GraphMailError(Exception):
    """A send that did not go, with the reason in words for the page."""


# -- Configuration ---------------------------------------------------------
def problem(cfg, sender):
    """What is missing for a Graph send, in words, or None when it can go."""
    missing = [name for name in ("GRAPH_TENANT_ID", "GRAPH_CLIENT_ID")
               if not (cfg.get(name) or "").strip()]
    if missing:
        return f"{' and '.join(missing)} {'is' if len(missing) == 1 else 'are'} blank."
    if not (cfg.get("GRAPH_CERT_PATH") or cfg.get("GRAPH_CLIENT_SECRET")):
        return "Neither GRAPH_CERT_PATH nor GRAPH_CLIENT_SECRET is set."
    if not sender or sender.endswith("@localhost") or "@" not in sender:
        return "MAIL_FROM is not set to the mailbox Skerry sends from."
    return None


# -- Token -----------------------------------------------------------------
def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _load_cert(path):
    """The private key and certificate from one PEM file."""
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization

    try:
        with open(path, "rb") as fh:
            pem = fh.read()
    except OSError as exc:
        raise GraphMailError(f"Cannot read GRAPH_CERT_PATH ({path}): {exc.strerror}.") from exc
    try:
        key = serialization.load_pem_private_key(pem, password=None)
    except (ValueError, TypeError) as exc:
        raise GraphMailError(
            "GRAPH_CERT_PATH has no readable private key. It needs the key, "
            "unencrypted, and the certificate in the same PEM file.") from exc
    try:
        cert = x509.load_pem_x509_certificate(pem)
    except ValueError as exc:
        raise GraphMailError(
            "GRAPH_CERT_PATH has no certificate. It needs the key and the "
            "certificate in the same PEM file.") from exc
    return key, cert


def client_assertion(tenant, client_id, cert_path, now=None):
    """A signed JWT that proves Skerry holds the certificate's private key.

    The thumbprint comes from the certificate itself, so there is no
    thumbprint setting to copy wrong.
    """
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding
    from cryptography.hazmat.primitives.serialization import Encoding

    key, cert = _load_cert(cert_path)
    der = cert.public_bytes(Encoding.DER)
    now = int(now if now is not None else time.time())
    header = {
        "alg": "RS256",
        "typ": "JWT",
        "x5t": _b64url(hashlib.sha1(der, usedforsecurity=False).digest()),  # certificate thumbprint, not a security hash
        "x5t#S256": _b64url(hashlib.sha256(der).digest()),
    }
    claims = {
        "aud": f"{LOGIN_HOST}/{tenant}/oauth2/v2.0/token",
        "iss": client_id,
        "sub": client_id,
        "jti": str(uuid.uuid4()),
        "nbf": now,
        "iat": now,
        "exp": now + 600,
    }
    signing_input = ".".join(
        _b64url(json.dumps(part, separators=(",", ":")).encode())
        for part in (header, claims)
    )
    signature = key.sign(signing_input.encode("ascii"), padding.PKCS1v15(), hashes.SHA256())
    return f"{signing_input}.{_b64url(signature)}"


# Entra error codes worth putting in words. Anything else is shown as Entra
# sent it, with its code, so it can still be searched.
_TOKEN_ERRORS = {
    "AADSTS7000215": "The client secret is wrong. Check GRAPH_CLIENT_SECRET: it is the secret's Value, not its Secret ID.",
    "AADSTS7000222": "The client secret has expired. Create a new one and update GRAPH_CLIENT_SECRET.",
    "AADSTS700016": "No app with GRAPH_CLIENT_ID was found in this tenant. Check the client ID and GRAPH_TENANT_ID.",
    "AADSTS90002": "GRAPH_TENANT_ID does not match a tenant.",
    "AADSTS900023": "GRAPH_TENANT_ID is not a valid tenant ID or domain.",
    "AADSTS700027": "The certificate was not accepted. Upload its public part to the app registration, under Certificates & secrets.",
    "AADSTS700024": "The certificate assertion is outside its valid time. Check the host's clock.",
}


def _token_error(resp):
    try:
        body = resp.json()
    except ValueError:
        return f"Sign-in to Microsoft failed (HTTP {resp.status_code})."
    desc = (body.get("error_description") or body.get("error") or "").strip()
    code = desc.split(":", 1)[0] if desc.startswith("AADSTS") else ""
    known = _TOKEN_ERRORS.get(code)
    if known:
        return f"{known} ({code})"
    first = desc.splitlines()[0] if desc else f"HTTP {resp.status_code}"
    return f"Sign-in to Microsoft failed: {first}"


def get_token(cfg, session=requests):
    tenant = cfg["GRAPH_TENANT_ID"].strip()
    client_id = cfg["GRAPH_CLIENT_ID"].strip()
    cert_path = (cfg.get("GRAPH_CERT_PATH") or "").strip()
    cache_key = (tenant, client_id, cert_path or "secret")

    with _cache_lock:
        hit = _cache.get(cache_key)
        if hit and hit[1] - EXPIRY_MARGIN > time.time():
            return hit[0]

    data = {"client_id": client_id, "scope": SCOPE, "grant_type": "client_credentials"}
    if cert_path:
        data["client_assertion_type"] = ASSERTION_TYPE
        data["client_assertion"] = client_assertion(tenant, client_id, cert_path)
    else:
        data["client_secret"] = cfg["GRAPH_CLIENT_SECRET"]

    try:
        resp = session.post(f"{LOGIN_HOST}/{tenant}/oauth2/v2.0/token",
                            data=data, timeout=HTTP_TIMEOUT)
    except requests.RequestException as exc:
        raise GraphMailError(f"Could not reach Microsoft sign-in: {exc}") from exc
    if resp.status_code != 200:
        raise GraphMailError(_token_error(resp))

    body = resp.json()
    token = body["access_token"]
    expires_at = time.time() + int(body.get("expires_in", 3599))
    with _cache_lock:
        _cache[cache_key] = (token, expires_at)
    return token


def clear_token_cache():
    with _cache_lock:
        _cache.clear()


# -- Send ------------------------------------------------------------------
def _send_error(resp, sender):
    try:
        err = resp.json().get("error", {})
    except ValueError:
        err = {}
    code = err.get("code") or f"HTTP {resp.status_code}"
    if resp.status_code == 403:
        return (f"Microsoft refused to let Skerry send as {sender}. The Exchange "
                f"role assignment does not cover that mailbox, or was changed "
                f"less than two hours ago and has not taken effect. Check it "
                f"with Test-ServicePrincipalAuthorization. ({code})")
    if resp.status_code == 404:
        return f"No mailbox {sender} was found in the tenant. Check MAIL_FROM. ({code})"
    msg = (err.get("message") or "").strip()
    return f"Microsoft Graph did not accept the message: {msg or code} ({code})"


def send(cfg, sender, to_addresses, subject, body, session=requests):
    """Send one plain-text message as sender. Raises GraphMailError."""
    token = get_token(cfg, session=session)
    payload = {
        "message": {
            "subject": subject,
            "body": {"contentType": "Text", "content": body},
            "toRecipients": [{"emailAddress": {"address": a}} for a in to_addresses],
        },
        "saveToSentItems": True,
    }
    url = f"{GRAPH_HOST}/v1.0/users/{requests.utils.quote(sender, safe='@')}/sendMail"
    try:
        resp = session.post(url, json=payload, timeout=HTTP_TIMEOUT,
                            headers={"Authorization": f"Bearer {token}"})
    except requests.RequestException as exc:
        raise GraphMailError(f"Could not reach Microsoft Graph: {exc}") from exc

    if resp.status_code == 401:
        # A token revoked or rotated under us. Drop it so the next send signs in again.
        clear_token_cache()
    if resp.status_code != 202:
        raise GraphMailError(_send_error(resp, sender))
