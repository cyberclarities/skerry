from datetime import datetime, timezone
from urllib.parse import urlsplit
from flask import (Blueprint, render_template, redirect, url_for,
                   request, flash, current_app)
from flask_login import login_user, logout_user, login_required, current_user
from werkzeug.security import check_password_hash, generate_password_hash

from app.models import db, User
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


@auth_bp.route("/login", methods=["GET", "POST"])
@limiter.limit(
    lambda: current_app.config["LOGIN_RATE_LIMIT"],
    methods=["POST"],
    error_message="Too many sign-in attempts.",
)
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
            user.last_login = datetime.now(timezone.utc)
            db.session.commit()
            login_user(user, remember=remember)
            _audit("sign-in", user, "local password")
            next_page = _safe_next(request.args.get("next", ""))
            return redirect(next_page)

        current_app.logger.warning(
            "Failed login for username=%r from %s", username, request.remote_addr
        )
        flash("Invalid username or password.", "danger")

    return render_template("login.html")


@auth_bp.route("/logout", methods=["POST"])
@login_required
def logout():
    _audit("sign-out", current_user)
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
