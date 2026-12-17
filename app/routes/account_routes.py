"""Account Security: a signed-in user's own authenticator (app/mfa.py).

Every action here that changes the authenticator first takes a current code
from it, so a session left open on a desk is not enough to move someone's
second factor to another phone.
"""

from flask import (Blueprint, current_app, flash, redirect, render_template,
                   request, session, url_for)
from flask_login import current_user, login_required

from app import mfa
from app.models import User, db
from app.routes.auth_routes import _audit, account_throttled

account_bp = Blueprint("account", __name__, url_prefix="/account")


def _me():
    return db.session.get(User, current_user.id)


def _code_ok(user):
    """True when the submitted authenticator code is good. Recovery codes do
    not count here: they are for getting in, not for changing the setup."""
    record = user.mfa
    code = request.form.get("code", "")
    try:
        step = mfa.matching_step(mfa.decrypt_secret(record.secret_enc), code,
                                 after_step=record.last_step)
    except mfa.SecretUnreadable:
        flash("Your authenticator cannot be checked on this server. Ask an "
              "administrator to reset it.", "danger")
        return False
    if step is None:
        current_app.logger.warning("Failed MFA code on Account Security for %r from %s",
                                   user.username, request.remote_addr)
        flash("That code did not match. Use the newest code from your app.", "danger")
        return False
    record.last_step = step
    return True


def _page(user):
    return render_template(
        "account/security.html", user=user, record=user.mfa,
        left=mfa.recovery_left(user.mfa),
        required=bool(current_app.config.get("LOCAL_MFA_REQUIRED")))


@account_bp.route("/security")
@login_required
def security():
    return _page(_me())


@account_bp.route("/security/recovery-codes", methods=["POST"])
@login_required
@account_throttled
def new_recovery_codes():
    user = _me()
    if not user.mfa_enabled:
        return redirect(url_for("account.security"))
    if not _code_ok(user):
        db.session.commit()
        return _page(user)
    codes, digests = mfa.new_recovery_codes()
    user.mfa.recovery_hashes = digests
    db.session.commit()
    _audit("MFA recovery codes replaced", user)
    return render_template("auth/recovery_codes.html", codes=codes,
                           next_page=url_for("account.security"), first_time=False)


@account_bp.route("/security/replace", methods=["POST"])
@login_required
@account_throttled
def replace():
    user = _me()
    if not user.mfa_enabled:
        return redirect(url_for("auth.mfa_setup"))
    if not _code_ok(user):
        db.session.commit()
        return _page(user)
    db.session.commit()
    # The old authenticator keeps working until the new one is confirmed.
    session["mfa_replace"] = user.id
    session.pop("mfa_setup", None)
    return redirect(url_for("auth.mfa_setup"))


@account_bp.route("/security/turn-off", methods=["POST"])
@login_required
@account_throttled
def turn_off():
    user = _me()
    if current_app.config.get("LOCAL_MFA_REQUIRED"):
        flash("This server requires an authenticator for password sign-in.", "warning")
        return redirect(url_for("account.security"))
    if not user.mfa_enabled:
        return redirect(url_for("account.security"))
    if not _code_ok(user):
        db.session.commit()
        return _page(user)
    db.session.delete(user.mfa)
    db.session.commit()
    _audit("MFA turned off", user)
    flash("Authenticator removed. Sign-in now takes your password only.", "warning")
    return redirect(url_for("account.security"))
