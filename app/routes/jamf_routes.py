"""Jamf posture: the findings queue, the Mac list, and raising risks.

    /jamf/                  posture headline and the findings queue
    /jamf/computers         every Mac Jamf reports, with its posture
    /jamf/elevate           GET the pre-filled form, POST creates the risk
    /jamf/triage            bulk Triaged / Dismissed / back to New
    /jamf/baseline          set the macOS N / N-1 baseline and check-in window (admin)
    /jamf/sync              manual pull (admin)
    /jamf/runs              sync history, baseline, and setup (admin)
    /jamf/test-connection   credential check (admin)

Same permissions as the other queues: read for anyone signed in, triage and
raising risks for operators, baseline, sync and credentials for admins.
"""

from datetime import date
from math import ceil

from flask import (
    Blueprint,
    abort,
    current_app,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    url_for,
)
from flask_login import current_user, login_required
from sqlalchemy import or_
from sqlalchemy.exc import IntegrityError

from app import app_settings
from app.decorators import admin_required, log_audit, operator_required
from app.jamf import elevate as elevate_mod
from app.jamf import posture
from app.jamf.client import JamfError
from app.jamf.ingest import client_from_config, run_sync, start_background_sync
from app.models import db
from app.models_jamf import (
    CHECKS,
    INGEST_DISMISSED,
    INGEST_ELEVATED,
    INGEST_NEW,
    INGEST_TRIAGED,
    STATE_OPEN,
    JamfComputer,
    JamfElevation,
    JamfFinding,
    JamfSyncRun,
)
from app.routes.ingest_routes import _csf_subcategories
from app.routes.risk_routes import (
    CONTROL_TYPES,
    RISK_CATEGORIES,
    STATUSES,
    TREATMENTS,
    VELOCITIES,
    _lookup,
    _next_risk_id,
)
from app.scoring import CONTROL_EFFECTIVENESS_LABELS, IMPACT_LABELS, LIKELIHOOD_LABELS

jamf_bp = Blueprint("jamf", __name__, url_prefix="/jamf")

ROWS_PER_PAGE = 100
MAX_SELECTION = 500
STATE_FILTERS = {
    "": (INGEST_NEW, INGEST_TRIAGED),
    "new": (INGEST_NEW,),
    "triaged": (INGEST_TRIAGED,),
    "dismissed": (INGEST_DISMISSED,),
    "elevated": (INGEST_ELEVATED,),
    "all": (INGEST_NEW, INGEST_TRIAGED, INGEST_DISMISSED, INGEST_ELEVATED),
}


def _page(query):
    total = query.count()
    page = max(1, request.args.get("page", 1, type=int))
    pages = max(1, ceil(total / ROWS_PER_PAGE))
    page = min(page, pages)
    rows = query.offset((page - 1) * ROWS_PER_PAGE).limit(ROWS_PER_PAGE).all()
    return rows, total, page, pages


@jamf_bp.route("/")
@login_required
def index():
    a = request.args
    f = {
        "state": a.get("state", "") if a.get("state", "") in STATE_FILTERS else "",
        "check": a.get("check", "") if a.get("check", "") in CHECKS else "",
        "closed": a.get("closed") == "1",
        "q": (a.get("q") or "").strip(),
    }
    q = JamfFinding.query.join(JamfComputer).filter(
        JamfFinding.ingest_state.in_(STATE_FILTERS[f["state"]]))
    if not f["closed"]:
        q = q.filter(JamfFinding.state == STATE_OPEN)
    if f["check"]:
        q = q.filter(JamfFinding.check_key == f["check"])
    if f["q"]:
        like = f"%{f['q']}%"
        q = q.filter(or_(JamfComputer.name.ilike(like), JamfComputer.serial_number.ilike(like),
                         JamfComputer.username.ilike(like)))
    q = q.order_by(JamfFinding.check_key, JamfComputer.name)
    rows, total, page, pages = _page(q)
    baseline = posture.Baseline.from_settings()
    return render_template(
        "jamf/index.html", rows=rows, f=f, total=total, page=page, pages=pages,
        checks=CHECKS, counts=posture.counts(baseline), baseline=baseline,
        stale_days=posture.stale_days_setting(), history=posture.history(30),
        last_run=JamfSyncRun.query.order_by(JamfSyncRun.started_at.desc()).first(),
        elevations=JamfElevation.query.order_by(JamfElevation.created_at.desc()).limit(10).all(),
    )


@jamf_bp.route("/computers")
@login_required
def computers():
    term = (request.args.get("q") or "").strip()
    gone = request.args.get("gone") == "1"
    q = JamfComputer.query
    if not gone:
        q = q.filter(JamfComputer.present.is_(True))
    if term:
        like = f"%{term}%"
        q = q.filter(or_(JamfComputer.name.ilike(like), JamfComputer.serial_number.ilike(like),
                         JamfComputer.username.ilike(like), JamfComputer.os_version.ilike(like)))
    rows, total, page, pages = _page(q.order_by(JamfComputer.name))
    failing = {}
    for finding in JamfFinding.query.filter(
            JamfFinding.state == STATE_OPEN,
            JamfFinding.computer_id.in_([r.id for r in rows] or [-1])).all():
        failing.setdefault(finding.computer_id, []).append(finding)
    return render_template("jamf/computers.html", rows=rows, failing=failing, q=term,
                           gone=gone, total=total, page=page, pages=pages)


@jamf_bp.route("/elevate", methods=["GET", "POST"])
@operator_required
def elevate():
    ids = request.values.getlist("finding_ids", type=int)
    if not ids:
        flash("Select at least one finding to raise a risk from.", "warning")
        return redirect(url_for("jamf.index"))
    if len(ids) > MAX_SELECTION:
        flash(f"Selection is capped at {MAX_SELECTION} findings. Narrow it first.", "warning")
        return redirect(url_for("jamf.index"))
    rows = elevate_mod.selected(ids)
    if not rows:
        abort(404)
    already = [r for r in rows if r.elevation_id]
    if len(already) == len(rows):
        flash("Every finding selected is already on a risk.", "info")
        return redirect(url_for("jamf.index"))

    if request.method == "POST" and request.form.get("confirm_elevate") == "1":
        try:
            risk, elevation, skipped = elevate_mod.elevate(
                rows, request.form, current_user, _next_risk_id())
        except IntegrityError:
            db.session.rollback()
            flash("That risk ID was taken by a save at the same moment. Nothing was "
                  "changed; submit again.", "warning")
            return redirect(url_for("jamf.index"))
        log_audit(risk, current_user, "created")
        log_audit(risk, current_user, "updated", {"jamf_elevation": (
            None, f"{elevation.computer_count} Mac(s) from Jamf: {elevation.scope_label}")})
        db.session.commit()
        msg = f"Risk {risk.risk_id} created from {elevation.computer_count} Mac(s) in Jamf."
        if skipped:
            msg += f" {len(skipped)} already on a risk were left alone."
        flash(msg, "success")
        from app import ticketing
        send = ticketing.auto_send_new(risk, current_user)
        if send is not None:
            db.session.commit()
            ticketing.flash_auto_send(send)
        return redirect(url_for("risks.detail", risk_pk=risk.id))

    eligible = [r for r in rows if not r.elevation_id]
    return render_template(
        "jamf/elevate_form.html",
        proposal=elevate_mod.build_proposal(eligible),
        findings=eligible, already=already,
        form_action=url_for("jamf.elevate"), id_field="finding_ids",
        cancel_url=url_for("jamf.index"),
        next_id=_next_risk_id(), today=date.today().isoformat(),
        risk_categories=RISK_CATEGORIES, control_types=CONTROL_TYPES,
        velocities=VELOCITIES, treatments=TREATMENTS, statuses=STATUSES,
        threat_actors=_lookup("threat_actor_type"),
        attack_vectors=_lookup("attack_vector"),
        risk_owners=_lookup("risk_owner"),
        likelihood_labels=LIKELIHOOD_LABELS, impact_labels=IMPACT_LABELS,
        effectiveness_labels=CONTROL_EFFECTIVENESS_LABELS,
        nist_subcategories=_csf_subcategories(),
    )


@jamf_bp.route("/triage", methods=["POST"])
@operator_required
def triage():
    ids = request.form.getlist("finding_ids", type=int)
    action = request.form.get("action")
    reason = (request.form.get("reason") or "").strip() or None
    state = {"triage": INGEST_TRIAGED, "dismiss": INGEST_DISMISSED,
             "reopen": INGEST_NEW}.get(action)
    back = request.form.get("back") or url_for("jamf.index")
    if not back.startswith("/") or back.startswith("//"):
        back = url_for("jamf.index")
    if not ids or state is None:
        flash("Select at least one finding and an action.", "warning")
        return redirect(back)
    if state == INGEST_DISMISSED and not reason:
        flash("Dismissing needs a reason. It is kept with the finding.", "warning")
        return redirect(back)
    changed = elevate_mod.set_state(elevate_mod.selected(ids[:MAX_SELECTION]), state,
                                    current_user, reason)
    db.session.commit()
    flash(f"{changed} finding(s) marked {state}.", "success")
    return redirect(back)


@jamf_bp.route("/baseline", methods=["POST"])
@admin_required
def baseline():
    current = (request.form.get("os_current") or "").strip()
    previous = (request.form.get("os_previous") or "").strip()
    stale_raw = (request.form.get("stale_days") or "").strip()
    problems = posture.validate_baseline(current, previous)
    if not stale_raw.isdigit() or not 1 <= int(stale_raw) <= 365:
        problems.append("Check-in window must be a whole number of days, 1 to 365.")
    if problems:
        for p in problems:
            flash(p, "danger")
        return redirect(url_for("jamf.runs"))
    changed = app_settings.set_many({
        app_settings.JAMF_OS_CURRENT: current,
        app_settings.JAMF_OS_PREVIOUS: previous,
        app_settings.JAMF_STALE_DAYS: str(int(stale_raw)),
    }, current_user)
    # The checks run against stored inventory, so a new bar applies now,
    # without waiting for the next pull.
    opened, closed = posture.evaluate()
    db.session.commit()
    if changed:
        flash(f"Baseline saved. Re-checked every Mac: {opened} finding(s) opened, "
              f"{closed} closed.", "success")
    else:
        flash("Nothing changed.", "info")
    return redirect(url_for("jamf.runs"))


@jamf_bp.route("/sync", methods=["POST"])
@admin_required
def sync():
    try:
        client_from_config(current_app.config)
    except JamfError:
        run = run_sync(current_app, trigger="manual", user_id=current_user.id)
        flash(f"Sync failed: {run.error_message}", "danger")
        return redirect(url_for("jamf.runs"))
    thread, message = start_background_sync(current_app._get_current_object(),
                                            user_id=current_user.id)
    flash(message, "info" if thread else "warning")
    return redirect(url_for("jamf.runs"))


@jamf_bp.route("/runs")
@admin_required
def runs():
    cfg = current_app.config
    history = JamfSyncRun.query.order_by(JamfSyncRun.started_at.desc()).limit(50).all()
    return render_template(
        "jamf/runs.html", runs=history,
        configured=_configured(cfg),
        jamf_url=cfg.get("JAMF_URL") or "not set",
        os_current=app_settings.get(app_settings.JAMF_OS_CURRENT),
        os_previous=app_settings.get(app_settings.JAMF_OS_PREVIOUS),
        stale_days=posture.stale_days_setting(),
        schedule_enabled=cfg.get("JAMF_SYNC_ENABLED"),
        schedule_hour=cfg.get("JAMF_SYNC_HOUR", 5),
        schedule_minute=cfg.get("JAMF_SYNC_MINUTE", 15),
        running=any(r.status == "running" for r in history),
        versions=_versions_seen(),
    )


@jamf_bp.route("/test-connection", methods=["POST"])
@admin_required
def test_connection():
    try:
        client = client_from_config(current_app.config)
    except Exception as exc:  # noqa: BLE001
        return jsonify({"ok": False, "message": str(exc)})
    ok, message = client.test_connection()
    return jsonify({"ok": ok, "message": message})


def _configured(cfg):
    return bool(cfg.get("JAMF_URL") and cfg.get("JAMF_CLIENT_ID")
                and cfg.get("JAMF_CLIENT_SECRET"))


def _versions_seen():
    """macOS versions in the fleet, newest first, with counts. Helps an admin
    pick the baseline from what is actually out there."""
    rows = (db.session.query(JamfComputer.os_version, db.func.count(JamfComputer.id))
            .filter(JamfComputer.present.is_(True))
            .group_by(JamfComputer.os_version).all())
    return sorted(rows, key=lambda r: posture.parse_version(r[0]) or (-1, 0, 0), reverse=True)
