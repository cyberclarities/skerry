import time
from datetime import datetime, timezone
from urllib.parse import urlsplit
from flask import (Blueprint, render_template, redirect, url_for,
                   request, flash, current_app, session)
from flask_login import login_user, logout_user, login_required, current_user
from werkzeug.security import check_password_hash, generate_password_hash

from app import mfa
from app.models import db, User, UserMFA
from app.extensions import limiter

auth_bp = Blueprint("auth", __name__)

# Checked against when the username does not exist, so a failed login costs
# the same time either way and response timing does not reveal valid names.
_DUMMY_HASH = generate_password_hash("timing-equalizer")


def _safe_next(next_url, fallback=None):
    """Return next_url only if it is a path on this host; else the fallback.

    Rejects absolute URLs, scheme-relative ones (//host), and the backslash
    and whitespace variants browsers normalize into //host.
    """
    fallback = fallback or url_for("dashboard.index")
    if not next_url or not next_url.startswith("/"):
        return fallback
    if next_url.startswith("//") or any(c in next_url for c in "\\\t\r\n "):
        return fallback
    parsed = urlsplit(next_url)
    if parsed.scheme or parsed.netloc:
        return fallback
    return next_url


# -- Throttles ------------------------------------------------------------------
# Two limits on every sign-in step. Per client address, every attempt counts
# (LOGIN_RATE_LIMIT). Per account, only failures count, shared across the
# password step, the code step, and the code checks on the account page
# (LOGIN_USER_RATE_LIMIT): guesses spread across many addresses at one
# account are slowed down too. The cost is that someone can hold one
# account's sign-in shut for the window by failing on purpose; SSO is
# unaffected, and a restart clears the counts. REVIEW-2026-12-17.md 2.3.

def _account_key():
    pending = session.get("mfa_pending") or {}
    if request.endpoint in ("auth.mfa_verify", "auth.mfa_setup") and pending.get("username"):
        name = pending["username"]
    elif request.blueprint == "account" and current_user.is_authenticated:
        name = current_user.username or current_user.email
    else:
        name = request.form.get("username", "").strip().lower()
    return f"login-user:{name or request.remote_addr}"


def _failed(response):
    # Every failure re-renders its page (200). Success and "start over" are
    # redirects; a throttled request is a 429.
    return response.status_code == 200


def _ip_limit():
    return current_app.config["LOGIN_RATE_LIMIT"]


def _account_limit():
    return current_app.config["LOGIN_USER_RATE_LIMIT"]


def account_throttled(f):
    """Both sign-in throttles, for a view that checks a password or a code."""
    f = limiter.shared_limit(_account_limit, scope="login-user", key_func=_account_key,
                             methods=["POST"], deduct_when=_failed,
                             error_message="Too many sign-in attempts.")(f)
    return limiter.limit(_ip_limit, methods=["POST"],
                         error_message="Too many sign-in attempts.")(f)


# -- Password step --------------------------------------------------------------

PENDING_SECONDS = 300


def _mfa_needed(user):
    return bool(current_app.config.get("LOCAL_MFA_REQUIRED")) or user.mfa_enabled


def _finish_login(user, remember, detail):
    user.last_login = datetime.now(timezone.utc)
    db.session.commit()
    login_user(user, remember=remember)
    _audit("sign-in", user, detail)


def _pending_user():
    """The account that has passed the password step and owes a code, or
    None. The marker lives five minutes, and dies if the password, the
    session version, or the active flag changed in the meantime."""
    p = session.get("mfa_pending")
    if not p:
        return None
    user = db.session.get(User, p.get("uid") or 0)
    fresh = time.time() - p.get("at", 0) <= PENDING_SECONDS
    if not fresh or user is None or not user.is_active or user.get_id() != p.get("id"):
        session.pop("mfa_pending", None)
        return None
    return user


@auth_bp.route("/login", methods=["GET", "POST"])
@account_throttled
def login():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard.index"))

    if request.method == "POST":
        username = request.form.get("username", "").strip().lower()
        password = request.form.get("password", "")
        remember = bool(request.form.get("remember"))

        user = User.query.filter_by(username=username, is_active=True).first()
        if not (user and user.password_hash):
            check_password_hash(_DUMMY_HASH, password)
        elif user.check_password(password):
            next_page = _safe_next(request.args.get("next", ""))
            if _mfa_needed(user):
                # Not signed in yet. The password is proven; the code is owed.
                session["mfa_pending"] = {
                    "uid": user.id, "id": user.get_id(), "username": username,
                    "remember": remember, "next": next_page, "at": int(time.time()),
                }
                session.pop("mfa_setup", None)
                return redirect(url_for("auth.mfa_verify" if user.mfa_enabled
                                        else "auth.mfa_setup"))
            _finish_login(user, remember, "local password")
            return redirect(next_page)

        current_app.logger.warning(
            "Failed login for username=%r from %s", username, request.remote_addr
        )
        flash("Invalid username or password.", "danger")

    return render_template("login.html")


# -- Code step --------------------------------------------------------------------

@auth_bp.route("/login/mfa", methods=["GET", "POST"])
@account_throttled
def mfa_verify():
    user = _pending_user()
    if user is None:
        flash("Sign in again; that step timed out.", "warning")
        return redirect(url_for("auth.login"))
    if not user.mfa_enabled:
        return redirect(url_for("auth.mfa_setup"))

    if request.method == "POST":
        record = user.mfa
        try:
            how = mfa.verify(record, request.form.get("code", ""))
        except mfa.SecretUnreadable:
            current_app.logger.error(
                "MFA secret for %s cannot be decrypted; SECRET_KEY has changed since "
                "it was set up. Reset it on the Users page or with "
                "`flask --app run reset-mfa %s`.", user.username, user.username)
            flash("Your authenticator cannot be checked on this server. Ask an "
                  "administrator to reset it.", "danger")
            return render_template("auth/mfa_verify.html", user=user)
        if how:
            p = session.pop("mfa_pending")
            _finish_login(user, p.get("remember"), f"local password + {how}")
            if how == "recovery":
                left = mfa.recovery_left(record)
                flash(f"Signed in with a recovery code. {left} left. If you have "
                      "lost your authenticator, set up a new one under Account "
                      "Security.", "warning")
            return redirect(p.get("next") or url_for("dashboard.index"))
        current_app.logger.warning(
            "Failed MFA code for username=%r from %s", user.username, request.remote_addr)
        flash("That code did not match. Use the newest code from your app.", "danger")

    return render_template("auth/mfa_verify.html", user=user)


@auth_bp.route("/login/mfa/cancel")
def mfa_cancel():
    session.pop("mfa_pending", None)
    session.pop("mfa_setup", None)
    return redirect(url_for("auth.login"))


# -- Setting up an authenticator --------------------------------------------------

def _setup_subject():
    """Who is setting up: an account mid sign-in that has no authenticator
    yet, or a signed-in local user who has none, or who proved their current
    one on the account page to move to a new device."""
    pending = _pending_user()
    if pending is not None:
        return pending, True
    if current_user.is_authenticated and current_user.password_hash:
        user = db.session.get(User, current_user.id)
        if not user.mfa_enabled or session.get("mfa_replace") == user.id:
            return user, False
    return None, False


@auth_bp.route("/login/mfa/setup", methods=["GET", "POST"])
@account_throttled
def mfa_setup():
    user, signing_in = _setup_subject()
    if user is None:
        return redirect(url_for("auth.login") if not current_user.is_authenticated
                        else url_for("account.security"))
    if signing_in and user.mfa_enabled:
        return redirect(url_for("auth.mfa_verify"))

    held = session.get("mfa_setup") or {}
    if held.get("uid") != user.id:
        held = {"uid": user.id, "secret": mfa.new_secret()}
        session["mfa_setup"] = held
    secret = held["secret"]

    if request.method == "POST":
        step = mfa.matching_step(secret, request.form.get("code", ""))
        if step is not None:
            codes, digests = mfa.new_recovery_codes()
            record = user.mfa
            replacing = record is not None
            if record is None:
                record = UserMFA(user_id=user.id)
                db.session.add(record)
            record.secret_enc = mfa.encrypt_secret(secret)
            record.enabled_at = datetime.now(timezone.utc)
            record.last_step = step
            record.recovery_hashes = digests
            db.session.commit()
            session.pop("mfa_setup", None)
            session.pop("mfa_replace", None)
            _audit("MFA replaced" if replacing else "MFA set up", user)
            next_page = url_for("dashboard.index")
            if signing_in:
                p = session.pop("mfa_pending")
                next_page = p.get("next") or next_page
                _finish_login(user, p.get("remember"), "local password + new authenticator")
            return render_template("auth/recovery_codes.html", codes=codes,
                                   next_page=next_page, first_time=not replacing)
        current_app.logger.warning(
            "Failed MFA setup code for username=%r from %s", user.username, request.remote_addr)
        flash("That code did not match. Check that the phone's time is set "
              "automatically, then try the newest code.", "danger")

    uri = mfa.provisioning_uri(secret, user.username or user.email)
    return render_template("auth/mfa_setup.html", user=user, signing_in=signing_in,
                           qr=mfa.qr_data_uri(uri), key=mfa.grouped(secret),
                           required=bool(current_app.config.get("LOCAL_MFA_REQUIRED")))


@auth_bp.route("/logout", methods=["POST"])
@login_required
def logout():
    _audit("sign-out", current_user)
    # End this user's sessions everywhere, not just this browser's cookie. A
    # copied session or remember cookie stops working now, rather than when
    # its lifetime runs out. REVIEW-2026-12-17.md 2.3.
    user = db.session.get(User, current_user.id)
    user.end_sessions()
    db.session.commit()
    logout_user()
    flash("You have been logged out.", "info")
    return redirect(url_for("auth.login"))


def _audit(event, user, detail=None):
    """One AUDIT line per sign-in, sign-out, and SSO account change, in the
    same shape as the database download line, so one search finds them all.
    REVIEW-2026-12-17.md 2.4."""
    current_app.logger.warning(
        "AUDIT %s by %s (user id %s, role %s)%s from %s",
        event, user.username or user.email, user.id, user.role,
        f", {detail}" if detail else "", request.remote_addr)


# ── OIDC flow ────────────────────────────────────────────────────────────────

def _role_from_groups(groups: list, cfg) -> str | None:
    admin_grp = cfg.get("OIDC_ADMIN_GROUP", "")
    op_grp = cfg.get("OIDC_OPERATOR_GROUP", "")
    viewer_grp = cfg.get("OIDC_VIEWER_GROUP", "")

    if not any([admin_grp, op_grp, viewer_grp]):
        return "viewer"

    if admin_grp and admin_grp in groups:
        return "admin"
    if op_grp and op_grp in groups:
        return "operator"
    if viewer_grp and viewer_grp in groups:
        return "viewer"

    return None


@auth_bp.route("/auth/oidc/login")
def oidc_login():
    oauth = current_app.extensions.get("oauth")
    if not oauth:
        flash("SSO is not configured.", "danger")
        return redirect(url_for("auth.login"))
    redirect_uri = url_for("auth.oidc_callback", _external=True)
    return oauth.oidc.authorize_redirect(redirect_uri)


@auth_bp.route("/auth/oidc/callback")
def oidc_callback():
    oauth = current_app.extensions.get("oauth")
    if not oauth:
        return redirect(url_for("auth.login"))

    try:
        token = oauth.oidc.authorize_access_token()
        userinfo = token.get("userinfo") or oauth.oidc.userinfo()
    except Exception as exc:
        current_app.logger.error("OIDC callback error: %s", exc)
        flash("SSO login failed. Please try again.", "danger")
        return redirect(url_for("auth.login"))

    sub = userinfo.get("sub")
    email = (userinfo.get("email") or "").strip().lower()
    name = userinfo.get("name") or email

    if not sub or not email:
        current_app.logger.warning("OIDC login refused: token missing sub or email.")
        flash("SSO login failed: the identity provider did not supply an "
              "account identifier and email address.", "danger")
        return redirect(url_for("auth.login"))

    groups = userinfo.get("groups") or token.get("groups") or []
    if not groups and "_claim_names" in userinfo and "groups" in userinfo["_claim_names"]:
        current_app.logger.warning(
            "OIDC: groups claim omitted for %s (>150 groups / overage). "
            "Configure a dedicated app group in Azure AD to stay under the limit.",
            email,
        )

    from app import oidc_groups_configured, oidc_tenant_is_shared
    if (not oidc_groups_configured(current_app.config)
            and oidc_tenant_is_shared(current_app.config.get("OIDC_DISCOVERY_URL"))):
        current_app.logger.error(
            "OIDC login refused for %s: multi-tenant discovery URL with no group "
            "mapping would admit any Microsoft account.", email)
        flash("SSO sign-in is not set up safely on this server. Contact an "
              "administrator.", "danger")
        return redirect(url_for("auth.login"))

    role = _role_from_groups(groups, current_app.config)
    if role is None:
        current_app.logger.warning(
            "OIDC login denied for %s: not a member of any authorized group.", email
        )
        flash(
            "Your account is not authorized to access this application. "
            "Contact an administrator.",
            "danger",
        )
        return redirect(url_for("auth.login"))

    created = False
    user = User.query.filter_by(oidc_sub=sub).first()
    if not user:
        user = User.query.filter_by(email=email).first()
        if user:
            # Binding an SSO identity to an existing account on email alone
            # hands that account to anyone whose token carries the address.
            # Link only when the provider vouches for the email, and never
            # re-point an account already bound to a different identity.
            if user.oidc_sub and user.oidc_sub != sub:
                current_app.logger.warning(
                    "OIDC login refused for %s: account is bound to a "
                    "different SSO identity.", email)
                flash("This account is linked to a different SSO identity. "
                      "Contact an administrator.", "danger")
                return redirect(url_for("auth.login"))
            if userinfo.get("email_verified") is not True:
                # The sub is logged so an admin can link the account by hand
                # (users.oidc_sub); see ADMIN_GUIDE 4.6.
                current_app.logger.warning(
                    "OIDC login refused for %s: existing local account and the "
                    "provider did not assert email_verified (sub=%s).", email, sub)
                flash("An account with this email already exists. An "
                      "administrator must link it to SSO before you can sign "
                      "in this way.", "danger")
                return redirect(url_for("auth.login"))
            user.oidc_sub = sub
        else:
            created = True
            # Display names must be unique (they grant owner rights), and the
            # IdP's name claim is not. A clash takes the email as a suffix,
            # which is unique; an admin can tidy it on the Users page.
            if User.name_taken(name):
                current_app.logger.warning(
                    "OIDC sign-up for %s: display name %r is taken; using the "
                    "email to keep it unique.", email, name)
                name = f"{name} ({email})"
            user = User(email=email, name=name, oidc_sub=sub, role=role, is_active=True)
            db.session.add(user)

    if not user.is_active:
        flash("Your account is disabled. Contact an administrator.", "danger")
        return redirect(url_for("auth.login"))

    old_role = user.role
    if any([
        current_app.config.get("OIDC_ADMIN_GROUP"),
        current_app.config.get("OIDC_OPERATOR_GROUP"),
        current_app.config.get("OIDC_VIEWER_GROUP"),
    ]):
        user.role = role

    user.last_login = datetime.now(timezone.utc)
    db.session.commit()
    login_user(user)
    if created:
        _audit("SSO account created", user)
    elif old_role != user.role:
        _audit("SSO role change", user, f"{old_role} to {user.role} by group membership")
    _audit("sign-in", user, "SSO")
    return redirect(url_for("dashboard.index"))
