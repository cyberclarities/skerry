"""Splashtop vulnerability queue: review, triage, and elevate to risk.

    /splashtop/                 the queue, one row per CVE
    /splashtop/cve/<cve_id>     one CVE, with Splashtop's summary
    /splashtop/elevate          GET the pre-filled form, POST creates the risk
    /splashtop/triage           bulk Triaged / Dismissed / back to New
    /splashtop/sync             manual pull (admin)
    /splashtop/runs             sync history and setup (admin)
    /splashtop/test-connection  credential check (admin)

Same permissions as the Spotlight queue: read for anyone signed in,
triage and elevation for operators, sync and credentials for admins.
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

from app.decorators import admin_required, log_audit, operator_required
from app.models import db
from app.models_splashtop import (
    INGEST_DISMISSED,
    INGEST_ELEVATED,
    INGEST_NEW,
    INGEST_TRIAGED,
    STATE_OPEN,
    SplashtopElevation,
    SplashtopSyncRun,
    SplashtopVulnerability,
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
from app.splashtop import elevate as elevate_mod
from app.splashtop.client import SplashtopError
from app.splashtop.ingest import client_from_config, run_sync, start_background_sync

splashtop_bp = Blueprint("splashtop", __name__, url_prefix="/splashtop")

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


def _filters():
    a = request.args
    return {
        "state": a.get("state", "") if a.get("state", "") in STATE_FILTERS else "",
        "level": (a.get("level") or "").lower(),
        "kev": a.get("kev") == "1",
        "closed": a.get("closed") == "1",
        "q": (a.get("q") or "").strip(),
    }


@splashtop_bp.route("/")
@login_required
def index():
    f = _filters()
    V = SplashtopVulnerability
    q = V.query.filter(V.ingest_state.in_(STATE_FILTERS[f["state"]]))
    if not f["closed"]:
        q = q.filter(V.state == STATE_OPEN)
    if f["level"]:
        q = q.filter(V.cvss_level == f["level"])
    if f["kev"]:
        q = q.filter(V.in_cisa_kev.is_(True))
    if f["q"]:
        like = f"%{f['q']}%"
        q = q.filter(or_(V.cve_id.ilike(like), V.ai_summary.ilike(like)))
    q = q.order_by(V.in_cisa_kev.desc(), V.cvss.desc(), V.computers_count.desc(), V.cve_id)

    total = q.count()
    page = max(1, request.args.get("page", 1, type=int))
    pages = max(1, ceil(total / ROWS_PER_PAGE))
    rows = q.offset((min(page, pages) - 1) * ROWS_PER_PAGE).limit(ROWS_PER_PAGE).all()
    return render_template("splashtop/index.html", rows=rows, f=f, total=total,
                           page=min(page, pages), pages=pages, totals=_totals(),
                           last_run=_last_run())


@splashtop_bp.route("/cve/<cve_id>")
@login_required
def cve_detail(cve_id):
    row = SplashtopVulnerability.query.filter_by(cve_id=cve_id.upper()).first_or_404()
    return render_template("splashtop/cve_detail.html", row=row)


@splashtop_bp.route("/elevate", methods=["GET", "POST"])
@operator_required
def elevate():
    ids = request.values.getlist("vuln_ids", type=int)
    if not ids:
        flash("Select at least one CVE to elevate.", "warning")
        return redirect(url_for("splashtop.index"))
    if len(ids) > MAX_SELECTION:
        flash(f"Selection is capped at {MAX_SELECTION} CVEs. Narrow it first.", "warning")
        return redirect(url_for("splashtop.index"))
    rows = elevate_mod.selected(ids)
    if not rows:
        abort(404)
    already = [r for r in rows if r.elevation_id]
    if len(already) == len(rows):
        flash("Every CVE selected is already on a risk.", "info")
        return redirect(url_for("splashtop.index"))

    if request.method == "POST" and request.form.get("confirm_elevate") == "1":
        try:
            risk, elevation, skipped = elevate_mod.elevate(
                rows, request.form, current_user, _next_risk_id())
        except IntegrityError:
            db.session.rollback()
            flash("That risk ID was taken by a save at the same moment. Nothing was "
                  "changed; submit again.", "warning")
            return redirect(url_for("splashtop.index"))
        log_audit(risk, current_user, "created")
        log_audit(risk, current_user, "updated", {"splashtop_elevation": (
            None, f"{elevation.cve_count} Splashtop CVE(s): {elevation.scope_label}")})
        db.session.commit()
        msg = f"Risk {risk.risk_id} created from {elevation.cve_count} Splashtop CVE(s)."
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
        "splashtop/elevate_form.html",
        proposal=elevate_mod.build_proposal(eligible),
        findings=eligible, already=already,
        form_action=url_for("splashtop.elevate"), id_field="vuln_ids",
        cancel_url=url_for("splashtop.index"),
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


@splashtop_bp.route("/triage", methods=["POST"])
@operator_required
def triage():
    ids = request.form.getlist("vuln_ids", type=int)
    action = request.form.get("action")
    reason = (request.form.get("reason") or "").strip() or None
    state = {"triage": INGEST_TRIAGED, "dismiss": INGEST_DISMISSED,
             "reopen": INGEST_NEW}.get(action)
    back = request.form.get("back") or url_for("splashtop.index")
    if not back.startswith("/"):
        back = url_for("splashtop.index")
    if not ids or state is None:
        flash("Select at least one CVE and an action.", "warning")
        return redirect(back)
    if state == INGEST_DISMISSED and not reason:
        flash("Dismissing needs a reason. It is kept with the CVE.", "warning")
        return redirect(back)
    changed = elevate_mod.set_state(elevate_mod.selected(ids[:MAX_SELECTION]), state,
                                    current_user, reason)
    db.session.commit()
    flash(f"{changed} CVE(s) marked {state}.", "success")
    return redirect(back)


@splashtop_bp.route("/sync", methods=["POST"])
@admin_required
def sync():
    try:
        client_from_config(current_app.config)
    except SplashtopError:
        run = run_sync(current_app, trigger="manual", user_id=current_user.id)
        flash(f"Sync failed: {run.error_message}", "danger")
        return redirect(url_for("splashtop.runs"))
    thread, message = start_background_sync(current_app._get_current_object(),
                                            user_id=current_user.id)
    flash(message, "info" if thread else "warning")
    return redirect(url_for("splashtop.runs"))


@splashtop_bp.route("/runs")
@admin_required
def runs():
    cfg = current_app.config
    history = SplashtopSyncRun.query.order_by(SplashtopSyncRun.started_at.desc()).limit(50).all()
    return render_template(
        "splashtop/runs.html", runs=history,
        configured=bool(cfg.get("SPLASHTOP_API_TOKEN")),
        region=cfg.get("SPLASHTOP_REGION", "us"),
        team_id=cfg.get("SPLASHTOP_TEAM_ID") or "discovered from the token",
        severities=", ".join(cfg.get("SPLASHTOP_SEVERITIES") or ()),
        include_kev=cfg.get("SPLASHTOP_INCLUDE_KEV"),
        schedule_enabled=cfg.get("SPLASHTOP_SYNC_ENABLED"),
        schedule_hour=cfg.get("SPLASHTOP_SYNC_HOUR", 5),
        schedule_minute=cfg.get("SPLASHTOP_SYNC_MINUTE", 45),
        running=any(r.status == "running" for r in history),
        elevations=SplashtopElevation.query.order_by(
            SplashtopElevation.created_at.desc()).limit(25).all(),
    )


@splashtop_bp.route("/test-connection", methods=["POST"])
@admin_required
def test_connection():
    try:
        client = client_from_config(current_app.config)
    except Exception as exc:  # noqa: BLE001
        return jsonify({"ok": False, "message": str(exc)})
    ok, message = client.test_connection()
    return jsonify({"ok": ok, "message": message})


def _totals():
    V = SplashtopVulnerability
    open_q = V.query.filter(V.state == STATE_OPEN)
    return {
        "new": open_q.filter(V.ingest_state == INGEST_NEW).count(),
        "triaged": open_q.filter(V.ingest_state == INGEST_TRIAGED).count(),
        "kev": open_q.filter(V.in_cisa_kev.is_(True),
                             V.ingest_state.in_((INGEST_NEW, INGEST_TRIAGED))).count(),
        "elevated": V.query.filter(V.ingest_state == INGEST_ELEVATED).count(),
        "dismissed": V.query.filter(V.ingest_state == INGEST_DISMISSED).count(),
    }


def _last_run():
    return SplashtopSyncRun.query.order_by(SplashtopSyncRun.started_at.desc()).first()
