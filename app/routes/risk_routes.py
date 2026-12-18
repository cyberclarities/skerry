import io
from datetime import date
from flask import (Blueprint, render_template, redirect, url_for,
                   request, flash, abort, jsonify, send_file)
from flask_login import login_required, current_user
from sqlalchemy import func, or_
from sqlalchemy.exc import IntegrityError
from app.models import (db, AuditLog, Risk, TrendLog, TicketSend, VulnerabilityFinding,
                        NISTCSFReference, LookupItem, User)
from app.decorators import admin_required, operator_required, log_audit
from app.routes.auth_routes import _safe_next
from app.scoring import LIKELIHOOD_LABELS, IMPACT_LABELS, CONTROL_EFFECTIVENESS_LABELS
from app.action_request import PRIORITY_LEVELS, build_context, suggested_defaults

risks_bp = Blueprint("risks", __name__, url_prefix="/risks")

RISK_CATEGORIES = [
    "Infrastructure", "Application", "Data", "Identity & Access",
    "Supply Chain", "Compliance", "Physical", "People", "Third Party",
]
# Threat actors, attack vectors, intel sources, and risk owners are now
# managed from Settings → Lookup Lists and loaded from the database.
# The remaining lists below are structural / fixed and are not user-configurable.
CONTROL_TYPES = ["Preventive", "Detective", "Corrective", "Compensating", "None"]
TEST_RESULTS = ["Pass", "Fail", "Not Tested"]
ASSURANCE_SOURCES = [
    "Self-Assessment", "Internal Audit", "Vulnerability Scan",
    "Penetration Test", "Third-Party Assessment",
]
VELOCITIES = ["Rapid", "Moderate", "Slow"]
DETECTION_CAPABILITIES = ["Full", "Partial", "Minimal", "None"]
TREATMENTS = ["Mitigate", "Accept", "Transfer", "Avoid"]
STATUSES = ["Open", "In Progress", "Closed", "Accepted"]
FREQUENCIES = ["Monthly", "Quarterly", "Annually"]
VULN_SEVERITIES = ["Critical", "High", "Medium", "Low"]
VULN_STATUSES = ["Open", "Remediated"]
def _require_edit_rights(risk):
    """Abort 403 unless the current user may change this risk.

    Admins may change any risk. Operators may change risks they created, or
    risks whose owner field matches their display name, when that name
    belongs to them alone. A risk with no owner needs an admin; there is no
    silent fallthrough.
    """
    if not _can_edit(risk):
        abort(403)


def _can_edit(risk):
    """True when the current user may change this risk (see above). Also
    used by the register to decide which rows get a checkbox and an
    editable CSF cell."""
    if not current_user.is_authenticated or not current_user.is_operator:
        return False
    if current_user.is_admin:
        return True
    if risk.created_by_id == current_user.id:
        return True
    # The owner field is free text, so it grants rights only when it names
    # this user and no other active user. See User.sole_active_by_name.
    if not risk.risk_owner:
        return False
    return _sole_owner_id(risk.risk_owner) == current_user.id


def _sole_owner_id(owner_text):
    """User id for an owner name, or None. Cached for the request, because
    the register asks once per row and most rows share a handful of owners."""
    from flask import g
    cache = g.setdefault("_owner_ids", {})
    key = owner_text.strip().lower()
    if key not in cache:
        user = User.sole_active_by_name(owner_text)
        cache[key] = user.id if user else None
    return cache[key]


# ── CSF mapping from the register ────────────────────────────────────────
def _csf_lookup():
    """subcategory code -> its reference row, for labels and validation."""
    return {r.subcategory_code: r for r in NISTCSFReference.query.all()}


def _csf_picker_groups(lookup):
    """[(group label, [(code, label), ...]), ...] for the picker, grouped by
    category in code order, each group labeled with its function."""
    groups = {}
    for code in sorted(lookup):
        ref = lookup[code]
        key = (ref.function_code, ref.category_code)
        label = f"{ref.function_name} · {ref.category_code} {ref.category_name}"
        desc = (ref.description or "").strip()
        if len(desc) > 90:
            desc = desc[:87].rstrip() + "..."
        groups.setdefault(key, (label, []))[1].append((code, f"{code}  {desc}"))
    return [groups[k] for k in sorted(groups)]


def _apply_csf(risk, ref):
    """Set the risk's CSF mapping from one subcategory reference row (or
    clear it when ref is None). The subcategory decides the category and
    function, so the three can never disagree. Returns the audit diff."""
    new = (ref.function_code, ref.category_code, ref.subcategory_code) if ref else (None, None, None)
    old = (risk.nist_csf_function, risk.nist_csf_category, risk.nist_csf_subcategory)
    risk.nist_csf_function, risk.nist_csf_category, risk.nist_csf_subcategory = new
    return {
        "nist_csf_function": (old[0], new[0]),
        "nist_csf_category": (old[1], new[1]),
        "nist_csf_subcategory": (old[2], new[2]),
    }


def _csf_from_form(lookup):
    """The submitted subcategory: a reference row, None to clear, or abort
    400 for a code that is not in the CSF reference."""
    code = (request.form.get("subcategory") or "").strip()
    if not code:
        return None
    if code not in lookup:
        abort(400)
    return lookup[code]


@risks_bp.route("/<int:risk_pk>/csf", methods=["POST"])
@operator_required
def set_csf(risk_pk):
    """Set one risk's CSF mapping from the register, without opening it."""
    risk = db.get_or_404(Risk, risk_pk)
    _require_edit_rights(risk)
    ref = _csf_from_form(_csf_lookup())
    log_audit(risk, current_user, "updated", _apply_csf(risk, ref))
    db.session.commit()
    flash(f"{risk.risk_id} mapped to {ref.subcategory_code}." if ref
          else f"{risk.risk_id}: CSF mapping cleared.", "success")
    return redirect(_safe_next(request.form.get("back"), url_for("risks.list_risks")))


@risks_bp.route("/csf/bulk", methods=["POST"])
@operator_required
def set_csf_bulk():
    """Set one CSF mapping on every risk checked in the register.

    Each risk gets the same edit-rights check as editing it: a risk this
    user may not change is skipped and counted, never changed.
    """
    back = _safe_next(request.form.get("back"), url_for("risks.list_risks"))
    ids = request.form.getlist("risk_ids", type=int)
    if not ids:
        flash("No risks selected.", "warning")
        return redirect(back)
    ref = _csf_from_form(_csf_lookup())
    changed = skipped = 0
    for risk in Risk.query.filter(Risk.id.in_(ids)).order_by(Risk.id):
        if not _can_edit(risk):
            skipped += 1
            continue
        log_audit(risk, current_user, "updated", _apply_csf(risk, ref))
        changed += 1
    db.session.commit()
    target = ref.subcategory_code if ref else "no CSF mapping"
    message = f"{changed} risk{'s' if changed != 1 else ''} set to {target}."
    if skipped:
        message += (f" {skipped} left unchanged: you can only change risks you "
                    f"created or own.")
    flash(message, "success" if changed else "warning")
    return redirect(back)


def _lookup(category):
    """Pull active lookup values for a given category from the database."""
    return [
        item.value for item in
        LookupItem.query
        .filter_by(category=category, is_active=True)
        .order_by(LookupItem.display_order, LookupItem.value)
        .all()
    ]


def _next_risk_id():
    from flask import current_app
    prefix = current_app.config.get("RISK_ID_PREFIX", "SKR")
    last = (
        db.session.query(Risk.risk_id)
        .filter(Risk.risk_id.like(f"{prefix}-%"))
        .order_by(Risk.id.desc())
        .first()
    )
    if last:
        try:
            seq = int(last[0].split("-")[1]) + 1
        except (IndexError, ValueError):
            seq = Risk.query.count() + 1
    else:
        seq = 1
    return f"{prefix}-{seq:03d}"


def _nist_choices():
    functions = db.session.query(
        NISTCSFReference.function_code,
        NISTCSFReference.function_name,
    ).distinct().order_by(NISTCSFReference.function_code).all()
    categories = db.session.query(
        NISTCSFReference.category_code,
        NISTCSFReference.category_name,
        NISTCSFReference.function_code,
    ).distinct().order_by(NISTCSFReference.category_code).all()
    subcategories = db.session.query(
        NISTCSFReference.subcategory_code,
        NISTCSFReference.description,
        NISTCSFReference.category_code,
    ).order_by(NISTCSFReference.subcategory_code).all()
    return functions, categories, subcategories


def _form_context():
    functions, categories, subcategories = _nist_choices()
    return dict(
        risk_categories=RISK_CATEGORIES,
        threat_actors=_lookup("threat_actor_type"),
        attack_vectors=_lookup("attack_vector"),
        intel_sources=_lookup("threat_intel_source"),
        risk_owners=_lookup("risk_owner"),
        control_types=CONTROL_TYPES,
        test_results=TEST_RESULTS,
        assurance_sources=ASSURANCE_SOURCES,
        velocities=VELOCITIES,
        detection_capabilities=DETECTION_CAPABILITIES,
        treatments=TREATMENTS,
        statuses=STATUSES,
        frequencies=FREQUENCIES,
        likelihood_labels=LIKELIHOOD_LABELS,
        impact_labels=IMPACT_LABELS,
        effectiveness_labels=CONTROL_EFFECTIVENESS_LABELS,
        nist_functions=functions,
        nist_categories=categories,
        nist_subcategories=subcategories,
    )


DESK_FILTERS = ("sent", "not_sent", "failed")


def desk_states(risk_ids=None):
    """Where each risk stands with the Service Desk, from its sends.

    Returns {risk pk: {"state", "sent_at", "number", "sends"}}. state is
    "sent" when any send went through, "failed" when every send failed. A
    risk with no sends is not in the map. sent_at and number come from the
    newest send that went through, since that is the incident a person will
    look for. One query for the whole register, not one per row.
    """
    query = TicketSend.query
    if risk_ids is not None:
        if not risk_ids:
            return {}
        query = query.filter(TicketSend.risk_id.in_(risk_ids))
    states = {}
    for s in query.order_by(TicketSend.sent_at.desc(), TicketSend.id.desc()):
        st = states.setdefault(s.risk_id, {"state": "failed", "sent_at": None,
                                           "number": None, "sends": 0})
        st["sends"] += 1
        if s.ok and st["state"] != "sent":
            st.update(state="sent", sent_at=s.sent_at, number=s.ticket_number)
        elif s.ok and not st["number"] and s.ticket_number:
            # The newest send's number was never typed in; an older send's
            # number still tells a person which incident to open.
            st["number"] = s.ticket_number
    return states


UNASSIGNED = "__none__"


def _action_owner_choices():
    """Distinct action owners in the register, for the filter dropdown.

    Free text, so the same person can be typed two ways; names are merged
    case-insensitively and the first spelling seen is the one shown.
    """
    seen = {}
    for (name,) in db.session.query(Risk.action_owner).filter(Risk.action_owner.isnot(None)):
        name = name.strip()
        if name and name.lower() not in seen:
            seen[name.lower()] = name
    return sorted(seen.values(), key=str.lower)


@risks_bp.route("/")
@login_required
def list_risks():
    q = request.args.get("q", "").strip()
    rag_filter = request.args.get("rag", "")
    cat_filter = request.args.get("category", "")
    # Several statuses can be ticked at once; none ticked means all. Values
    # outside STATUSES are dropped rather than trusted.
    status_filters = [s for s in request.args.getlist("status") if s in STATUSES]
    # Hide closed is on by default. The form sends a hidden hide_closed=0
    # ahead of the switch, so a switch turned off still says so; the last
    # value wins. With nothing in the address (the sidebar link, a bookmark
    # from before), closed risks are hidden, unless the person asked for
    # Closed by status, which would otherwise show an empty page.
    hide_values = request.args.getlist("hide_closed")
    if hide_values:
        hide_closed = hide_values[-1] in ("1", "on", "true", "yes")
    else:
        hide_closed = "Closed" not in status_filters
    owner_filter = request.args.get("owner", "").strip()
    # Action owner is an exact pick from the dropdown, or the sentinel for
    # risks with nobody assigned. Case and stray spaces are ignored so
    # "J. Smith" and "j. smith " land together.
    action_owner_filter = request.args.get("action_owner", "").strip()
    appetite_filter = request.args.get("appetite", "")
    desk_filter = request.args.get("desk", "")
    if desk_filter not in DESK_FILTERS:
        desk_filter = ""

    query = Risk.query

    if q:
        query = query.filter(
            or_(
                Risk.risk_id.ilike(f"%{q}%"),
                Risk.threat_description.ilike(f"%{q}%"),
                Risk.asset_system.ilike(f"%{q}%"),
                Risk.risk_owner.ilike(f"%{q}%"),
                Risk.action_owner.ilike(f"%{q}%"),
            )
        )
    if cat_filter:
        query = query.filter(Risk.risk_category == cat_filter)
    if status_filters:
        query = query.filter(Risk.status.in_(status_filters))
    if hide_closed:
        # A risk with no status set is not closed, so it stays visible.
        query = query.filter(or_(Risk.status != "Closed", Risk.status.is_(None)))
    if owner_filter:
        query = query.filter(Risk.risk_owner.ilike(f"%{owner_filter}%"))
    if action_owner_filter == UNASSIGNED:
        query = query.filter(or_(Risk.action_owner.is_(None), func.trim(Risk.action_owner) == ""))
    elif action_owner_filter:
        query = query.filter(
            func.lower(func.trim(Risk.action_owner)) == action_owner_filter.lower()
        )

    risks = query.order_by(Risk.id.asc()).all()

    # In-Python filters for computed fields
    if rag_filter:
        risks = [r for r in risks if r.rag_status == rag_filter]
    if appetite_filter == "yes":
        risks = [r for r in risks if r.exceeds_risk_appetite]
    elif appetite_filter == "no":
        risks = [r for r in risks if not r.exceeds_risk_appetite]

    # Service Desk: the column shows while ticketing is on, and stays after
    # it is switched off if anything was ever sent, so the history does not
    # vanish from the register.
    from app import ticketing
    desk = desk_states([r.id for r in risks])
    show_desk = ticketing.status()["enabled"] or TicketSend.query.first() is not None
    if desk_filter == "not_sent":
        risks = [r for r in risks if r.id not in desk]
    elif desk_filter:
        risks = [r for r in risks if desk.get(r.id, {}).get("state") == desk_filter]

    # The CSF column labels every code, and the picker lists all of them.
    csf = _csf_lookup()
    table_ctx = dict(risks=risks, can_edit=_can_edit, csf=csf, desk=desk, show_desk=show_desk)

    # For HTMX partial requests
    if request.headers.get("HX-Request"):
        return render_template("partials/risk_table.html", **table_ctx)

    return render_template(
        "risks/list.html",
        **table_ctx,
        csf_groups=_csf_picker_groups(csf),
        risk_categories=RISK_CATEGORIES,
        statuses=STATUSES,
        q=q,
        rag_filter=rag_filter,
        cat_filter=cat_filter,
        status_filters=status_filters,
        hide_closed=hide_closed,
        owner_filter=owner_filter,
        action_owner_filter=action_owner_filter,
        action_owners=_action_owner_choices(),
        unassigned=UNASSIGNED,
        appetite_filter=appetite_filter,
        desk_filter=desk_filter,
        desk_ticket=ticketing.status(),
        bulk_send_max=BULK_SEND_MAX,
    )


@risks_bp.route("/<int:risk_pk>")
@login_required
def detail(risk_pk):
    risk = db.get_or_404(Risk, risk_pk)
    audit_entries = risk.audit_log.limit(50).all()
    trend_entries = risk.trend_entries.all()
    vulnerability_findings = risk.vulnerability_findings.all()
    from app import ticketing
    return render_template(
        "risks/detail.html",
        risk=risk,
        can_edit=_can_edit(risk),
        ticket=ticketing.status(),
        ticket_sends=risk.ticket_sends.limit(20).all(),
        audit_entries=audit_entries,
        trend_entries=trend_entries,
        vulnerability_findings=vulnerability_findings,
        vuln_severities=VULN_SEVERITIES,
        vuln_statuses=VULN_STATUSES,
        likelihood_labels=LIKELIHOOD_LABELS,
        impact_labels=IMPACT_LABELS,
        effectiveness_labels=CONTROL_EFFECTIVENESS_LABELS,
    )


@risks_bp.route("/new", methods=["GET", "POST"])
@operator_required
def new_risk():
    if request.method == "POST":
        # _next_risk_id reads the last ID and adds one, so two saves at once
        # can pick the same ID. The unique constraint catches it; retry with
        # a fresh number instead of returning a 500.
        for _attempt in range(3):
            risk = Risk(risk_id=_next_risk_id(), created_by_id=current_user.id)
            _populate_risk(risk, request.form)
            db.session.add(risk)
            try:
                db.session.flush()
                break
            except IntegrityError:
                db.session.rollback()
        else:
            flash("Could not allocate a risk ID. Please save again.", "danger")
            return redirect(url_for("risks.new_risk"))
        log_audit(risk, current_user, "created")
        _auto_trend_entry(risk)
        db.session.commit()
        flash(f"Risk {risk.risk_id} created.", "success")
        _auto_send(risk)
        return redirect(url_for("risks.detail", risk_pk=risk.id))

    ctx = _form_context()
    ctx["risk"] = None
    ctx["next_id"] = _next_risk_id()
    return render_template("risks/form.html", **ctx)


@risks_bp.route("/<int:risk_pk>/edit", methods=["GET", "POST"])
@operator_required
def edit_risk(risk_pk):
    risk = db.get_or_404(Risk, risk_pk)
    _require_edit_rights(risk)

    if request.method == "POST":
        old = _snapshot(risk)
        _populate_risk(risk, request.form)
        changes = _diff(old, _snapshot(risk))
        if changes:
            log_audit(risk, current_user, "updated", changes)
            _auto_trend_entry(risk)
        db.session.commit()
        flash(f"Risk {risk.risk_id} updated.", "success")
        return redirect(url_for("risks.detail", risk_pk=risk.id))

    ctx = _form_context()
    ctx["risk"] = risk
    return render_template("risks/form.html", **ctx)


def _auto_send(risk):
    """Send a just-saved risk to the Service Desk when the auto-send rule
    covers it. Runs after the risk is committed, so a mail failure can
    never undo the save."""
    from app import ticketing
    send = ticketing.auto_send_new(risk, current_user)
    if send is not None:
        db.session.commit()
        ticketing.flash_auto_send(send)


# ── Service Desk ─────────────────────────────────────────────────────────
TICKET_NUMBER_MAX = 50


@risks_bp.route("/<int:risk_pk>/ticket/send", methods=["POST"])
@operator_required
def send_ticket(risk_pk):
    """Send the saved risk to the Service Desk. SWSD opens a new incident
    for every email, so a second send must be confirmed. The check is here,
    not only in the page, so a replayed form cannot open a duplicate."""
    from app import ticketing
    risk = db.get_or_404(Risk, risk_pk)
    _require_edit_rights(risk)
    back = redirect(url_for("risks.detail", risk_pk=risk.id) + "#service-desk")

    st = ticketing.status()
    if not st["enabled"]:
        abort(404)
    if st["reason"]:
        flash(st["reason"], "danger")
        return back
    if ticketing.previous_sends(risk) and request.form.get("confirm_resend") != "1":
        flash(f"{risk.risk_id} has already been sent. Confirm the resend to "
              "open a second incident.", "warning")
        return back

    send = ticketing.send_risk(risk, current_user, trigger="manual")
    db.session.commit()
    if send.ok:
        flash(f"{risk.risk_id} sent to the Service Desk at {send.recipient}. "
              "Add the incident number here once it arrives.", "success")
    else:
        flash(f"The send failed: {send.error}", "danger")
    return back


# Exchange Online holds one mailbox to 30 messages a minute and throttles
# past it (Microsoft Learn, "Outbound spam sending limits"). 25 keeps one
# batch under that with room for the daily notices from the same mailbox.
BULK_SEND_MAX = 25


@risks_bp.route("/ticket/bulk", methods=["POST"])
@operator_required
def send_tickets_bulk():
    """Send the risks checked in the register to the Service Desk.

    Built for working through older risks that never went. It never resends:
    a risk with a send that went through is skipped, since SWSD would open a
    second incident and a resend from a list cannot be confirmed one by one.
    Each risk gets the same edit-rights check as its Send button. At most
    BULK_SEND_MAX go per click, oldest Risk ID first.

    Each send is committed as it goes, so if the request dies partway the
    record still matches what reached the desk. The batch stops at the first
    failure: when mail is down, every send after it would fail the same way
    and fill the risk pages with failed rows.
    """
    from app import ticketing
    back = _safe_next(request.form.get("back"), url_for("risks.list_risks"))
    st = ticketing.status()
    if not st["enabled"]:
        abort(404)
    if st["reason"]:
        flash(st["reason"], "danger")
        return redirect(back)
    ids = request.form.getlist("risk_ids", type=int)
    if not ids:
        flash("No risks selected.", "warning")
        return redirect(back)

    already = {pk for pk, d in desk_states(ids).items() if d["state"] == "sent"}
    sent, failed, not_mine, held = [], None, 0, 0
    for risk in Risk.query.filter(Risk.id.in_(ids)).order_by(Risk.id):
        if risk.id in already:
            continue
        if not _can_edit(risk):
            not_mine += 1
            continue
        if failed or len(sent) >= BULK_SEND_MAX:
            held += 1
            continue
        send = ticketing.send_risk(risk, current_user, trigger="bulk")
        db.session.commit()
        if send.ok:
            sent.append(risk.risk_id)
        else:
            failed = (risk.risk_id, send.error)

    parts = []
    if sent:
        parts.append(f"Sent {len(sent)} risk{'s' if len(sent) != 1 else ''} to the Service Desk "
                     f"at {st['address']}: {', '.join(sent)}. Add each incident number on "
                     "its risk page once it arrives.")
    if failed:
        parts.append(f"{failed[0]} failed: {failed[1]}. Stopped there.")
    if already:
        n = len(already)
        parts.append(f"{n} already sent, left alone. Resend from the risk page if you need "
                     "a second incident.")
    if not_mine:
        parts.append(f"{not_mine} skipped: you can only send risks you created or own.")
    if held:
        parts.append(f"{held} not sent yet" + (f" (the limit is {BULK_SEND_MAX} at a time)"
                                              if not failed else "") +
                     ". They still show as Not sent; send them next.")
    if not parts:
        parts.append("Nothing to send.")
    flash(" ".join(parts), "danger" if failed else ("success" if sent else "warning"))
    return redirect(back)


@risks_bp.route("/<int:risk_pk>/ticket/<int:send_pk>/number", methods=["POST"])
@operator_required
def set_ticket_number(risk_pk, send_pk):
    """Record the incident number SWSD gave a send. Blank clears it."""
    from datetime import datetime, timezone
    risk = db.get_or_404(Risk, risk_pk)
    _require_edit_rights(risk)
    send = db.get_or_404(TicketSend, send_pk)
    if send.risk_id != risk.id:
        abort(404)

    number = " ".join((request.form.get("ticket_number") or "").split())
    if len(number) > TICKET_NUMBER_MAX:
        flash(f"An incident number is at most {TICKET_NUMBER_MAX} characters.", "danger")
        return redirect(url_for("risks.detail", risk_pk=risk.id) + "#service-desk")

    old = send.ticket_number
    if (old or "") != number:
        send.ticket_number = number or None
        send.ticket_number_set_at = datetime.now(timezone.utc)
        send.ticket_number_set_by_id = current_user.id
        log_audit(risk, current_user, "updated", {"service_desk_incident": (old, number or None)})
        db.session.commit()
        flash("Incident number saved." if number else "Incident number cleared.", "success")
    return redirect(url_for("risks.detail", risk_pk=risk.id) + "#service-desk")


@risks_bp.route("/<int:risk_pk>/delete", methods=["POST"])
@admin_required
def delete_risk(risk_pk):
    risk = db.get_or_404(Risk, risk_pk)
    risk_id = risk.risk_id
    _retire_history(risk)
    db.session.delete(risk)
    db.session.commit()
    flash(f"Risk {risk_id} deleted.", "warning")
    if request.headers.get("HX-Request"):
        return "", 200
    return redirect(url_for("risks.list_risks"))


@risks_bp.route("/<int:risk_pk>/trend", methods=["POST"])
@operator_required
def add_trend(risk_pk):
    risk = db.get_or_404(Risk, risk_pk)
    _require_edit_rights(risk)
    review_date_str = request.form.get("review_date") or str(date.today())
    reviewer = request.form.get("reviewer", current_user.name)
    notes = request.form.get("notes", "")
    test_result = request.form.get("control_test_result", "")

    try:
        review_date = date.fromisoformat(review_date_str)
    except ValueError:
        review_date = date.today()

    residual = risk.residual_risk_score
    rag = risk.rag_status

    # Compute change vs prior
    prior = risk.trend_entries.order_by(TrendLog.review_date.desc()).first()
    change = None
    if prior and residual is not None and prior.residual_score is not None:
        change = round(residual - prior.residual_score, 1)

    entry = TrendLog(
        risk_id=risk.id,
        review_date=review_date,
        residual_score=residual,
        rag_status=rag,
        change_vs_prior=change,
        reviewer=reviewer,
        control_test_result=test_result,
        notes=notes,
    )
    risk.last_reviewed = review_date
    db.session.add(entry)
    db.session.commit()
    flash("Trend entry added.", "success")
    return redirect(url_for("risks.detail", risk_pk=risk.id))


@risks_bp.route("/<int:risk_pk>/vulnerability", methods=["POST"])
@operator_required
def add_vulnerability(risk_pk):
    """Add one vulnerability finding (typically one CVE) to a risk.

    Backs the vulnerability evidence table and open/High/oldest-open counts
    on the Risk Action Request exports — this is the source of that data, not
    a field on the export form.
    """
    risk = db.get_or_404(Risk, risk_pk)
    _require_edit_rights(risk)

    date_found_str = request.form.get("date_found", "").strip()
    try:
        date_found = date.fromisoformat(date_found_str) if date_found_str else None
    except ValueError:
        date_found = None

    finding = VulnerabilityFinding(
        risk_id=risk.id,
        cve_id=request.form.get("cve_id", "").strip() or None,
        severity=request.form.get("severity", "").strip() or None,
        expert_rating=request.form.get("expert_rating", "").strip() or None,
        vulnerable_product=request.form.get("vulnerable_product", "").strip() or None,
        remediation=request.form.get("remediation", "").strip() or None,
        date_found=date_found,
        status=request.form.get("status", "Open").strip() or "Open",
    )
    db.session.add(finding)
    log_audit(risk, current_user, "updated", {"vulnerability_finding": (None, finding.cve_id or "added")})
    db.session.commit()
    flash("Vulnerability finding added.", "success")
    return redirect(url_for("risks.detail", risk_pk=risk.id))


def _remove_vulnerabilities(risk, findings):
    """Take vulnerability rows off a risk. Returns (removed, still_open, released).

    Each row's staged Spotlight or Splashtop finding goes back to the queue
    as New, the same as when a risk is deleted. A closed finding sitting in
    New is out of sight in the queue's default view, and if Spotlight ever
    reports it open again it shows up there instead of staying linked to a
    risk that no longer tracks it.

    Removing a row says nothing about whether the machine was fixed. Nothing
    here marks anything Remediated. The audit log keeps one line per row,
    host and status included, so the risk's history still says which
    machines it covered and what state they were in when they came off.
    """
    from app.models_splashtop import SplashtopVulnerability
    from app.models_spotlight import SpotlightFinding
    from app.splashtop.elevate import release as release_splashtop
    from app.spotlight.elevate import release_findings

    ids = [f.id for f in findings]
    released = 0
    for start in range(0, len(ids), 500):
        chunk = ids[start:start + 500]
        released += release_findings(
            SpotlightFinding.query.filter(SpotlightFinding.vuln_finding_id.in_(chunk)),
            risk.risk_id)
        released += release_splashtop(
            SplashtopVulnerability.query.filter(
                SplashtopVulnerability.vuln_finding_id.in_(chunk)),
            risk.risk_id)
    still_open = 0
    for f in findings:
        if f.status != "Remediated":
            still_open += 1
        label = " | ".join(p for p in (f.cve_id, f.vulnerable_product) if p) or "finding"
        log_audit(risk, current_user, "updated",
                  {"Vulnerability finding removed": (f"{label} ({f.status or 'no status'})", None)})
        db.session.delete(f)
    return len(findings), still_open, released


@risks_bp.route("/<int:risk_pk>/vulnerability/<int:vuln_pk>/delete", methods=["POST"])
@operator_required
def delete_vulnerability(risk_pk, vuln_pk):
    risk = db.get_or_404(Risk, risk_pk)
    _require_edit_rights(risk)
    finding = VulnerabilityFinding.query.filter_by(id=vuln_pk, risk_id=risk.id).first_or_404()
    _, _, released = _remove_vulnerabilities(risk, [finding])
    db.session.commit()
    flash("Vulnerability finding removed."
          + (" Its finding is back in the ingest queue as New." if released else ""),
          "success")
    return redirect(url_for("risks.detail", risk_pk=risk.id))


@risks_bp.route("/<int:risk_pk>/vulnerabilities/remove", methods=["POST"])
@operator_required
def remove_vulnerabilities(risk_pk):
    """Bulk version of delete_vulnerability: the rows ticked on the risk page.

    Ids that are not this risk's rows are ignored rather than trusted.
    """
    risk = db.get_or_404(Risk, risk_pk)
    _require_edit_rights(risk)
    ids = {int(v) for v in request.form.getlist("vuln_ids") if v.isdigit()}
    findings = (VulnerabilityFinding.query
                .filter(VulnerabilityFinding.risk_id == risk.id,
                        VulnerabilityFinding.id.in_(ids or [-1]))
                .all())
    if not findings:
        flash("No findings were selected.", "warning")
        return redirect(url_for("risks.detail", risk_pk=risk.id) + "#vuln-findings")
    removed, still_open, released = _remove_vulnerabilities(risk, findings)
    db.session.commit()
    msg = f"Removed {removed} finding{'s' if removed != 1 else ''} from {risk.risk_id}."
    if still_open:
        msg += (f" {still_open} {'was' if still_open == 1 else 'were'} still Open, "
                "not Remediated.")
    if released:
        msg += f" {released} went back to the ingest queue as New."
    flash(msg, "success")
    return redirect(url_for("risks.detail", risk_pk=risk.id) + "#vuln-findings")


@risks_bp.route("/<int:risk_pk>/decision-request")
@operator_required
def decision_request(risk_pk):
    """Old address of the export, kept so bookmarks and links still land."""
    return redirect(url_for("risks.action_request", risk_pk=risk_pk), code=301)


@risks_bp.route("/<int:risk_pk>/action-request", methods=["GET", "POST"])
@operator_required
def action_request(risk_pk):
    """Generate a Risk Action Request for one risk: two .docx files in a zip.

    The request asks the CIO and CISO to mandate a course of action. GET
    shows a short form for the fields that belong to this request rather
    than the risk (who it goes to, accountable executive, priority, the
    ask, background, issue, RACI); everything else is pulled from the risk
    record. POST renders the documents and returns them as a download.
    Nothing here is written back to the risk, apart from an audit entry.
    """
    risk = db.get_or_404(Risk, risk_pk)
    _require_edit_rights(risk)

    if request.method == "POST":
        ctx = build_context(risk, request.form)

        import os
        import zipfile
        from docxtpl import DocxTemplate
        from flask import current_app

        exports_dir = os.path.join(current_app.root_path, "templates", "exports")
        stamp = date.today().isoformat()

        exec_summary = DocxTemplate(os.path.join(exports_dir, "risk_exec_summary_template.docx"))
        exec_summary.render(ctx)
        exec_out = io.BytesIO()
        exec_summary.save(exec_out)
        exec_name = f"{risk.risk_id}_Risk_Action_Request_{stamp}.docx"

        evidence = DocxTemplate(os.path.join(exports_dir, "risk_supporting_evidence_template.docx"))
        evidence.render(ctx)
        evidence_out = io.BytesIO()
        evidence.save(evidence_out)
        evidence_name = f"{risk.risk_id}_Supporting_Evidence_{stamp}.docx"

        zip_out = io.BytesIO()
        with zipfile.ZipFile(zip_out, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr(exec_name, exec_out.getvalue())
            zf.writestr(evidence_name, evidence_out.getvalue())
        zip_out.seek(0)

        filename = f"Risk_Action_Request_{risk.risk_id}_{stamp}.zip"
        log_audit(risk, current_user, "exported", {"action_request": (None, filename)})
        db.session.commit()
        return send_file(
            zip_out, download_name=filename, as_attachment=True,
            mimetype="application/zip",
        )

    defaults = suggested_defaults(risk, current_user)
    return render_template(
        "risks/action_request_form.html",
        risk=risk,
        defaults=defaults,
        priority_levels=PRIORITY_LEVELS,
        likelihood_labels=LIKELIHOOD_LABELS,
        impact_labels=IMPACT_LABELS,
    )


@risks_bp.route("/api/nist/categories")
@login_required
def api_nist_categories():
    function_code = request.args.get("function", "")
    cats = (
        NISTCSFReference.query
        .filter_by(function_code=function_code)
        .with_entities(NISTCSFReference.category_code, NISTCSFReference.category_name)
        .distinct()
        .order_by(NISTCSFReference.category_code)
        .all()
    )
    return jsonify([{"code": c.category_code, "name": c.category_name} for c in cats])


@risks_bp.route("/api/nist/subcategories")
@login_required
def api_nist_subcategories():
    category_code = request.args.get("category", "")
    subs = (
        NISTCSFReference.query
        .filter_by(category_code=category_code)
        .with_entities(NISTCSFReference.subcategory_code, NISTCSFReference.description)
        .order_by(NISTCSFReference.subcategory_code)
        .all()
    )
    return jsonify([{"code": s.subcategory_code, "desc": s.description} for s in subs])


# ── Helpers ──────────────────────────────────────────────────────────────────

def _populate_risk(risk: Risk, form):
    """Map form fields onto a Risk instance."""

    def _date(key):
        val = form.get(key, "").strip()
        if val:
            try:
                return date.fromisoformat(val)
            except ValueError:
                pass
        return None

    def _int(key):
        val = form.get(key, "").strip()
        return int(val) if val and val.isdigit() else None

    def _float(key):
        val = form.get(key, "").strip()
        try:
            return float(val) if val else None
        except ValueError:
            return None

    def _bool(key):
        return form.get(key) in ("on", "true", "1", "yes")

    risk.risk_category = form.get("risk_category", "").strip() or None
    risk.asset_system = form.get("asset_system", "").strip() or None
    risk.business_process = form.get("business_process", "").strip() or None
    risk.threat_description = form.get("threat_description", "").strip() or None
    risk.vulnerability_detail = form.get("vulnerability_detail", "").strip() or None
    risk.threat_actor_type = form.get("threat_actor_type", "").strip() or None
    risk.attack_vector = form.get("attack_vector", "").strip() or None
    risk.threat_intel_source = form.get("threat_intel_source", "").strip() or None
    raw_likelihood = _int("likelihood")
    raw_impact = _int("impact")
    risk.likelihood = raw_likelihood if raw_likelihood in range(1, 6) else None
    risk.impact = raw_impact if raw_impact in range(1, 6) else None
    risk.existing_controls = form.get("existing_controls", "").strip() or None
    risk.control_type = form.get("control_type", "").strip() or None
    raw_ce = _int("control_effectiveness")
    risk.control_effectiveness = raw_ce if raw_ce in range(1, 6) else None
    risk.last_control_test_date = _date("last_control_test_date")
    risk.control_test_result = form.get("control_test_result", "").strip() or None
    risk.assurance_source = form.get("assurance_source", "").strip() or None
    risk.risk_velocity = form.get("risk_velocity", "").strip() or None
    risk.detection_capability = form.get("detection_capability", "").strip() or None
    risk.risk_owner = form.get("risk_owner", "").strip() or None
    risk.escalation_path = form.get("escalation_path", "").strip() or None

    # Accept sign-off — admin only
    if current_user.is_admin:
        risk.acceptance_sign_off_by = form.get("acceptance_sign_off_by", "").strip() or None
        risk.acceptance_sign_off_date = _date("acceptance_sign_off_date")

    risk.min_financial_exposure = _float("min_financial_exposure")
    risk.max_financial_exposure = _float("max_financial_exposure")
    risk.regulatory_obligation = form.get("regulatory_obligation", "").strip() or None
    risk.related_incident_ref = form.get("related_incident_ref", "").strip() or None
    risk.treatment = form.get("treatment", "").strip() or None
    risk.remediation_action = form.get("remediation_action", "").strip() or None
    risk.action_owner = form.get("action_owner", "").strip() or None
    risk.due_date = _date("due_date")
    status = form.get("status", "").strip()
    risk.status = status if status in STATUSES else (risk.status or "Open")
    risk.date_identified = _date("date_identified") or date.today()
    risk.last_reviewed = _date("last_reviewed")
    risk.review_frequency = form.get("review_frequency", "").strip() or None
    risk.board_reporting_flag = _bool("board_reporting_flag")
    risk.evidence_links = form.get("evidence_links", "").strip() or None
    risk.notes_history = form.get("notes_history", "").strip() or None
    risk.nist_csf_function = form.get("nist_csf_function", "").strip() or None
    risk.nist_csf_category = form.get("nist_csf_category", "").strip() or None
    risk.nist_csf_subcategory = form.get("nist_csf_subcategory", "").strip() or None


def _retire_history(risk: Risk):
    """Keep a deleted risk's history, under a key no live risk can ever hold.

    Audit and trend rows are not cascaded on delete (see Risk.audit_log). But
    SQLite reuses the highest row id once that row is deleted, so leaving the
    rows on the old id would hand them to the next risk created. Instead:

    1. Write a "deleted" audit entry carrying the readable risk_id.
    2. Move every audit, trend and service desk send row for the risk to the negative of that
       entry's own id. Entry ids are never reused, so the key is unique to
       this deletion. To read the trail later:
           SELECT * FROM audit_log WHERE risk_id = -<id of the deleted entry>
    3. Clear Spotlight links to the risk. Those are plain integers with no
       foreign key, so after a reuse they would point at the wrong risk.
       SpotlightElevation.risk_ref keeps the readable reference. The staged
       findings go back to the queue as New: the risk that was tracking
       them is gone, and the CVE is still there.
    """
    from app.models_spotlight import SpotlightElevation, SpotlightFinding
    from app.spotlight.elevate import release_findings

    entry = AuditLog(risk_id=risk.id, user_id=current_user.id, action="deleted",
                     field_name="risk_id", old_value=risk.risk_id)
    db.session.add(entry)
    db.session.flush()
    tombstone = -entry.id

    for model in (AuditLog, TrendLog, TicketSend):
        model.query.filter_by(risk_id=risk.id).update(
            {"risk_id": tombstone}, synchronize_session=False)
    vuln_ids = [v.id for v in risk.vulnerability_findings]
    SpotlightElevation.query.filter_by(risk_id=risk.id).update(
        {"risk_id": None}, synchronize_session=False)
    staged = SpotlightFinding.query.filter(
        db.or_(SpotlightFinding.risk_id == risk.id,
               SpotlightFinding.vuln_finding_id.in_(vuln_ids or [-1])))
    release_findings(staged, risk.risk_id)

    # Same for Splashtop.
    from app.models_splashtop import SplashtopElevation, SplashtopVulnerability
    from app.splashtop.elevate import release as release_splashtop
    SplashtopElevation.query.filter_by(risk_id=risk.id).update(
        {"risk_id": None}, synchronize_session=False)
    release_splashtop(SplashtopVulnerability.query.filter(
        db.or_(SplashtopVulnerability.risk_id == risk.id,
               SplashtopVulnerability.vuln_finding_id.in_(vuln_ids or [-1]))),
        risk.risk_id)

    # And Jamf posture findings, which link to the risk directly.
    from app.jamf.elevate import release as release_jamf
    from app.models_jamf import JamfElevation, JamfFinding
    JamfElevation.query.filter_by(risk_id=risk.id).update(
        {"risk_id": None}, synchronize_session=False)
    release_jamf(JamfFinding.query.filter(JamfFinding.risk_id == risk.id), risk.risk_id)


def _snapshot(risk: Risk) -> dict:
    """Capture a dict snapshot of key risk fields for diffing."""
    fields = [
        "risk_category", "asset_system", "business_process", "threat_description",
        "vulnerability_detail", "threat_actor_type", "attack_vector",
        "threat_intel_source", "likelihood", "impact", "existing_controls",
        "control_type", "control_effectiveness", "last_control_test_date",
        "control_test_result", "assurance_source", "risk_velocity",
        "detection_capability", "risk_owner", "escalation_path",
        "acceptance_sign_off_by", "acceptance_sign_off_date",
        "min_financial_exposure", "max_financial_exposure",
        "regulatory_obligation", "related_incident_ref", "treatment",
        "remediation_action", "action_owner", "due_date", "status",
        "date_identified", "last_reviewed", "review_frequency",
        "board_reporting_flag", "evidence_links", "notes_history",
        "nist_csf_function", "nist_csf_category", "nist_csf_subcategory",
    ]
    return {f: getattr(risk, f) for f in fields}


def _diff(old: dict, new: dict) -> dict:
    return {
        k: (old[k], new[k])
        for k in old
        if str(old[k]) != str(new[k])
    }


def _auto_trend_entry(risk: Risk):
    """Add a trend log entry when likelihood/impact/effectiveness changes."""
    residual = risk.residual_risk_score
    if residual is None:
        return
    entry = TrendLog(
        risk_id=risk.id,
        review_date=date.today(),
        residual_score=residual,
        rag_status=risk.rag_status,
        reviewer=current_user.name,
        control_test_result=risk.control_test_result,
        notes="Auto-logged on save.",
    )
    # Set change vs prior
    prior = (
        TrendLog.query.filter_by(risk_id=risk.id)
        .order_by(TrendLog.review_date.desc())
        .first()
    )
    if prior and prior.residual_score is not None:
        entry.change_vs_prior = round(residual - prior.residual_score, 1)
    db.session.add(entry)
