import csv
import io
from datetime import date

from flask import Blueprint, Response, current_app, render_template, request
from flask_login import login_required
from app import assurance
from app import new_findings as nf
from app import vuln_reports as vr
from app.models import Risk, TrendLog, NISTCSFReference
from app.scoring import CONTROL_EFFECTIVENESS_LABELS

reports_bp = Blueprint("reports", __name__, url_prefix="/reports")

NIST_FUNCTIONS = [
    ("GV", "Govern"),
    ("ID", "Identify"),
    ("PR", "Protect"),
    ("DE", "Detect"),
    ("RS", "Respond"),
    ("RC", "Recover"),
]


@reports_bp.route("/overdue")
@login_required
def overdue():
    risks = Risk.query.filter(Risk.status.notin_(["Closed", "Accepted"])).all()
    overdue_risks = [r for r in risks if r.is_overdue]
    overdue_risks.sort(key=lambda r: r.days_overdue or 0, reverse=True)
    return render_template("reports/overdue.html", risks=overdue_risks)


@reports_bp.route("/trend")
@login_required
def trend():
    risks = Risk.query.order_by(Risk.risk_id).all()
    # Build trend data: {risk_id: [TrendLog entries]}
    trend_data = {}
    for risk in risks:
        entries = risk.trend_entries.order_by(TrendLog.review_date.asc()).all()
        if entries:
            trend_data[risk.risk_id] = {
                "risk": risk,
                "entries": entries,
            }
    return render_template("reports/trend.html", trend_data=trend_data)


@reports_bp.route("/csf-coverage")
@login_required
def csf_coverage():
    risks = Risk.query.all()

    function_stats = {}
    for func_code, func_name in NIST_FUNCTIONS:
        func_risks = [r for r in risks if r.nist_csf_function == func_code]
        residuals = [r.residual_risk_score for r in func_risks if r.residual_risk_score is not None]
        function_stats[func_code] = {
            "name": func_name,
            "total": len(func_risks),
            "red": sum(1 for r in func_risks if r.rag_status == "RED"),
            "amber": sum(1 for r in func_risks if r.rag_status == "AMBER"),
            "green": sum(1 for r in func_risks if r.rag_status == "GREEN"),
            "exceeds_appetite": sum(1 for r in func_risks if r.exceeds_risk_appetite),
            "overdue": sum(1 for r in func_risks if r.is_overdue),
            "avg_residual": round(sum(residuals) / len(residuals), 1) if residuals else None,
            "not_mapped": func_code not in [r.nist_csf_function for r in risks],
        }

    # Category-level breakdown
    all_categories = (
        NISTCSFReference.query
        .with_entities(
            NISTCSFReference.function_code,
            NISTCSFReference.category_code,
            NISTCSFReference.category_name,
        )
        .distinct()
        .order_by(NISTCSFReference.function_code, NISTCSFReference.category_code)
        .all()
    )

    category_stats = {}
    for fc, cc, cn in all_categories:
        cat_risks = [r for r in risks if r.nist_csf_category == cc]
        residuals = [r.residual_risk_score for r in cat_risks if r.residual_risk_score is not None]
        category_stats[cc] = {
            "function_code": fc,
            "name": cn,
            "total": len(cat_risks),
            "red": sum(1 for r in cat_risks if r.rag_status == "RED"),
            "amber": sum(1 for r in cat_risks if r.rag_status == "AMBER"),
            "green": sum(1 for r in cat_risks if r.rag_status == "GREEN"),
            "avg_residual": round(sum(residuals) / len(residuals), 1) if residuals else None,
            "not_mapped": len(cat_risks) == 0,
        }

    unmapped = [r for r in risks if not r.nist_csf_function]

    return render_template(
        "reports/csf_coverage.html",
        function_stats=function_stats,
        category_stats=category_stats,
        nist_functions=NIST_FUNCTIONS,
        unmapped=unmapped,
    )


def _thresholds():
    return (current_app.config.get("RAG_RED_THRESHOLD", 15),
            current_app.config.get("RAG_AMBER_THRESHOLD", 9))


@reports_bp.route("/controls")
@login_required
def controls():
    """Control Assurance: risks whose residual score leans on controls that
    were never tested, were last tested over a year ago, or failed."""
    today = date.today()
    red_t, amber_t = _thresholds()
    risks = Risk.query.all()
    rows = assurance.unproven_controls(risks, today, red_t, amber_t)
    red_only = request.args.get("basis") == "red"
    shown = [r for r in rows if r["inherent_rag"] == "RED"] if red_only else rows
    active = [r for r in risks if assurance.is_active(r)]
    states = [assurance.control_assurance(r, today) for r in active]
    return render_template(
        "reports/controls.html",
        rows=shown,
        red_only=red_only,
        all_count=len(rows),
        red_count=sum(1 for r in rows if r["inherent_rag"] == "RED"),
        tested_count=states.count(assurance.TESTED),
        no_claim_count=states.count(None),
        stale_days=assurance.STALE_TEST_DAYS,
        effectiveness_labels=CONTROL_EFFECTIVENESS_LABELS,
    )


@reports_bp.route("/briefing")
@login_required
def briefing():
    """The Cyber Risk Briefing, live from the register. Prints on two Letter
    pages: the brief, then Go deeper. See app/briefing.py.

    ?period= takes 30d, 3m, 6m or 12m, the same windows as Cairn's leadership
    report. Anything else falls back to 30 days."""
    from app.briefing import build_briefing
    return render_template("reports/briefing.html",
                           b=build_briefing(request.args.get("period", "")))


@reports_bp.route("/reviews")
@login_required
def reviews():
    """Reviews Due: risks past their review date, and accepted risks due for
    another look in the next 30 days."""
    today = date.today()
    risks = Risk.query.all()
    return render_template(
        "reports/reviews.html",
        past_due=assurance.reviews_past_due(risks, today),
        acceptances=assurance.acceptances_due(risks, today),
        window=assurance.ACCEPTANCE_WINDOW_DAYS,
        no_frequency=sum(1 for r in risks
                         if assurance.is_active(r) and not r.review_frequency),
        intervals=assurance.REVIEW_INTERVAL_DAYS,
    )


# -- Vulnerability reports ------------------------------------------------------
LEVERAGE_PAGE_ROWS = 50


def _csv_text(value):
    """A cell a spreadsheet will not run. Fix titles come from the scanner,
    and a title starting with = or @ would otherwise open as a formula."""
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


@reports_bp.route("/leverage")
@login_required
def leverage():
    """Remediation Leverage: open Spotlight findings grouped by the fix that
    closes them, ranked by a reward score the page prints in full."""
    scope = request.args.get("scope", "all")
    if scope not in vr.SCOPES:
        scope = "all"
    sort = request.args.get("sort", "score")
    if sort not in vr.LEVERAGE_SORTS:
        sort = "score"
    internet_only = request.args.get("internet") == "1"
    data = vr.leverage(scope=scope, internet_only=internet_only, sort=sort)

    if request.args.get("format") == "csv":
        buf = io.StringIO()
        out = csv.writer(buf)
        out.writerow(["Rank", "Fix", "Fix ID", "Reference", "Products", "Findings",
                      "Hosts", "CVEs", "KEV findings", "Internet-facing hosts",
                      "Reward score", "Score per host", "Register risks", "Link"])
        for r in data["rows"]:
            out.writerow([r["rank"], _csv_text(vr.fix_label(r)), _csv_text(r["rem_id"]),
                          _csv_text(r["reference"]), _csv_text("; ".join(r["products"])),
                          r["findings"], r["hosts"], r["cves"], r["kev"],
                          r["internet_hosts"], round(r["score"]), round(r["per_host"], 1),
                          _csv_text("; ".join(k["ref"] for k in r["risks"])),
                          _csv_text(r["link"])])
        name = f"remediation-leverage-{date.today().isoformat()}.csv"
        return Response(buf.getvalue(), mimetype="text/csv",
                        headers={"Content-Disposition": f'attachment; filename="{name}"'})

    show_all = request.args.get("all") == "1"
    from app.routes.ingest_routes import MAX_SELECTION
    return render_template(
        "reports/leverage.html",
        d=data,
        rows=data["rows"] if show_all else data["rows"][:LEVERAGE_PAGE_ROWS],
        show_all=show_all,
        page_rows=LEVERAGE_PAGE_ROWS,
        scope=scope, scopes=vr.SCOPES, sort=sort, internet_only=internet_only,
        terms=vr.scoring_terms(),
        fix_label=vr.fix_label,
        max_selection=MAX_SELECTION,
    )


@reports_bp.route("/aging")
@login_required
def aging():
    """Vulnerability Aging: how long open findings have been on our hosts,
    and how fast we close the ones we fix. One source at a time."""
    source = request.args.get("source", "spotlight")
    if source not in vr.SOURCES:
        source = "spotlight"
    targets = current_app.config.get("VULN_FIX_TARGETS") or {}
    return render_template(
        "reports/aging.html",
        a=vr.aging(source, targets=targets),
        source=source, sources=vr.SOURCES,
        buckets=vr.AGE_BUCKETS, old_days=vr.OLD_DAYS,
        window=vr.FIX_WINDOW_DAYS,
    )


@reports_bp.route("/process-health")
@login_required
def process_health():
    """Process Health: whether the triage and patch process is keeping up,
    as opposed to what is vulnerable."""
    from app.routes.ingest_routes import MAX_SELECTION
    return render_template(
        "reports/health.html",
        h=vr.health(),
        late_days=vr.TRIAGE_LATE_DAYS,
        stale_days=vr.STALE_HOST_DAYS,
        fix_label=vr.fix_label,
        max_selection=MAX_SELECTION,
    )


@reports_bp.route("/new-findings")
@login_required
def new_findings():
    """New Findings: what each source's latest sync (or a recent window)
    stored for the first time. New CVEs, CVEs spreading to new hosts, new
    Splashtop CVEs, and Macs newly failing a Jamf check."""
    period = request.args.get("period", "last")
    if period not in nf.PERIODS:
        period = "last"
    data = nf.report(period)

    if request.args.get("format") == "csv":
        buf = io.StringIO()
        out = csv.writer(buf)
        out.writerow(["Source", "Asset", "CVE / Check", "Severity", "CISA KEV",
                      "Exploit status", "Product / Detail", "Fix", "First seen by Skerry (UTC)",
                      "Open now", "Internet-facing", "Triage state", "New to estate",
                      "Register risk"])

        def yn(value):
            return "" if value is None else ("Yes" if value else "No")

        for r in nf.detail_rows(data):
            out.writerow([r["source"], _csv_text(r["asset"]), _csv_text(r["item"]),
                          r["severity"] or "", yn(r["kev"]), r["exploit"] or "",
                          _csv_text(r["product"]), _csv_text(r["fix"]),
                          r["first_seen"].strftime("%Y-%m-%d %H:%M") if r["first_seen"] else "",
                          yn(r["open"]), yn(r["internet"]), r["triage"] or "",
                          yn(r["new_to_estate"]), _csv_text(r["risks"])])
        name = f"new-findings-{period}-{date.today().isoformat()}.csv"
        return Response(buf.getvalue(), mimetype="text/csv",
                        headers={"Content-Disposition": f'attachment; filename="{name}"'})

    return render_template("reports/new_findings.html", d=data, period=period,
                           periods=nf.PERIODS, hosts_shown=nf.HOSTS_SHOWN)
