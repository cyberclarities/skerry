"""Authenticator-app second factor (TOTP) for local password accounts.

SSO users get their second factor from the identity provider; this is for the
accounts that sign in with a Skerry password, the bootstrap admin first.

TOTP is RFC 6238 with the defaults every authenticator app uses: SHA-1,
six digits, 30-second steps. It is about thirty lines on the standard
library, so it is written here rather than pulled in as a dependency. The
test vectors from RFC 6238 Appendix B are in tests/test_review_2026_12_17.py.

What is stored, and where:

- The shared secret, in user_mfa.secret_enc, encrypted (Fernet) with a key
  derived from SECRET_KEY. A database download or backup alone does not
  hand over anyone's authenticator. The flip side: change SECRET_KEY and
  every stored secret is unreadable, and those users need a reset
  (Users page, or `flask --app run reset-mfa <username>`).
- Recovery codes, as SHA-256 digests. Each is 50 random bits, so a fast hash
  is enough; a slow one would cost a second per attempt for nothing.
- The last accepted time step, so a code cannot be used twice.
"""

import base64
import hashlib
import hmac
import json
import secrets
import struct
import time

from flask import current_app

DIGITS = 6
STEP_SECONDS = 30
# Accept the step before and after the current one: phone clocks drift, and
# a code typed in the last second of its step arrives in the next.
WINDOW = 1
RECOVERY_CODE_COUNT = 10
ISSUER = "Skerry"


# -- TOTP ---------------------------------------------------------------------

def new_secret():
    """A random 160-bit secret, base32 with no padding, as apps expect."""
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def _key(secret_b32):
    padded = secret_b32.upper() + "=" * (-len(secret_b32) % 8)
    return base64.b32decode(padded)


def code_at(secret_b32, step, digits=DIGITS, digest=hashlib.sha1):
    """The code for one time step (RFC 4226 HOTP over the step counter)."""
    mac = hmac.new(_key(secret_b32), struct.pack(">Q", step), digest).digest()
    offset = mac[-1] & 0x0F
    value = struct.unpack(">I", mac[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(value % (10 ** digits)).zfill(digits)


def current_step(now=None):
    return int((time.time() if now is None else now) // STEP_SECONDS)


def matching_step(secret_b32, code, after_step=0, now=None):
    """The time step this code is valid for, or None.

    Only steps later than after_step count, which is the replay guard: once
    a code is used, it and every earlier code are spent.
    """
    code = "".join(ch for ch in (code or "") if ch.isdigit())
    if len(code) != DIGITS:
        return None
    now_step = current_step(now)
    for step in range(now_step - WINDOW, now_step + WINDOW + 1):
        if step > after_step and hmac.compare_digest(code_at(secret_b32, step), code):
            return step
    return None


def provisioning_uri(secret_b32, account):
    from urllib.parse import quote
    label = quote(f"{ISSUER}:{account}", safe="")
    return (f"otpauth://totp/{label}?secret={secret_b32}&issuer={quote(ISSUER)}"
            f"&algorithm=SHA1&digits={DIGITS}&period={STEP_SECONDS}")


def qr_data_uri(uri):
    """The provisioning URI as an SVG QR code in a data: URI, for an <img>.
    An image, not inline SVG markup, so the template needs no |safe."""
    import segno
    return segno.make(uri, error="m").svg_data_uri(scale=5, border=2)


def grouped(secret_b32):
    """The secret in fours, for typing into an app by hand."""
    return " ".join(secret_b32[i:i + 4] for i in range(0, len(secret_b32), 4))


# -- Secret at rest -------------------------------------------------------------

class SecretUnreadable(Exception):
    """The stored secret will not decrypt: SECRET_KEY changed since setup."""


def _fernet():
    from cryptography.fernet import Fernet
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    raw = HKDF(algorithm=hashes.SHA256(), length=32, salt=b"skerry-mfa",
               info=b"totp-secret").derive(current_app.config["SECRET_KEY"].encode())
    return Fernet(base64.urlsafe_b64encode(raw))


def encrypt_secret(secret_b32):
    return _fernet().encrypt(secret_b32.encode()).decode()


def decrypt_secret(token):
    from cryptography.fernet import InvalidToken
    try:
        return _fernet().decrypt(token.encode()).decode()
    except InvalidToken as exc:
        raise SecretUnreadable() from exc


# -- Recovery codes -------------------------------------------------------------

_ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789"  # no 0/o, 1/l/i


def _normalize(code):
    return "".join(ch for ch in (code or "").lower() if ch.isalnum())


def _digest(code):
    return hashlib.sha256(_normalize(code).encode()).hexdigest()


def new_recovery_codes():
    """(codes to show once, digests to store). Ten codes of ten characters,
    shown as xxxxx-xxxxx."""
    codes = []
    for _ in range(RECOVERY_CODE_COUNT):
        raw = "".join(secrets.choice(_ALPHABET) for _ in range(10))
        codes.append(f"{raw[:5]}-{raw[5:]}")
    return codes, json.dumps([_digest(c) for c in codes])


def use_recovery_code(mfa, code):
    """Spend a recovery code. True when it was valid and unused. Commit is
    the caller's."""
    if len(_normalize(code)) != 10:
        return False
    wanted = _digest(code)
    stored = json.loads(mfa.recovery_hashes or "[]")
    for digest in stored:
        if hmac.compare_digest(digest, wanted):
            stored.remove(digest)
            mfa.recovery_hashes = json.dumps(stored)
            return True
    return False


def recovery_left(mfa):
    return len(json.loads(mfa.recovery_hashes or "[]")) if mfa else 0


# -- Checking a code at sign-in ---------------------------------------------------

def verify(mfa, code):
    """Check an authenticator code or a recovery code for this account.

    Returns "totp", "recovery", or None. Raises SecretUnreadable when the
    stored secret cannot be decrypted. On success the replay guard or the
    spent recovery code is updated; commit is the caller's.
    """
    if _normalize(code).isdigit():
        step = matching_step(decrypt_secret(mfa.secret_enc), code, after_step=mfa.last_step)
        if step is not None:
            mfa.last_step = step
            return "totp"
        return None
    if use_recovery_code(mfa, code):
        return "recovery"
    return None
