"""New Findings: what the last ingest brought in that we had not seen before.

Read-only, like the other vulnerability reports. Nothing here writes to a
finding, a host, or a risk.

"New" has one meaning on this page, and it is ours, not the scanner's: the
first time Skerry stored the row. For Spotlight that is `first_ingested_at`,
for Splashtop and Jamf it is `first_seen_at`. A CVE published two years ago
that landed on a server last night is new here, because it is new to us.

Three things the page says out loud rather than hides:

* **New to the estate is not the same as new on a host.** A CVE already
  open on forty workstations that shows up on a forty-first is a spread. A
  CVE no host has ever carried is a first sighting. The Spotlight table
  marks the difference, because they call for different conversations.
  A CVE an operator deleted as noise before the window is not a first
  sighting either; the deletion is the proof we saw it.

* **The first sync is a baseline, not news.** Everything it stores reads as
  new. When a window reaches back to a source's first sync, the page says
  so instead of handing over a wall of "new" findings that were always there.

* **Reopens are not counted here.** A finding that closed and came back
  reopens on its original row, and the row keeps its first date. Spotlight
  reopens are on Process Health. Splashtop and Jamf reopen in place without
  a date, so a window cannot place them.
"""

from collections import defaultdict
from datetime import datetime, timedelta, timezone

from .models import db
from .models_jamf import CHECKS, JamfComputer, JamfFinding, JamfSyncRun
from .models_jamf import STATE_OPEN as JAMF_OPEN
from .models_splashtop import STATE_OPEN as SPLASHTOP_OPEN
from .models_splashtop import SplashtopSyncRun, SplashtopVulnerability
from .models_spotlight import (
    EXPLOIT_STATUS_LABELS,
    INGEST_NEW,
    SpotlightDeletion,
    SpotlightFinding,
    SpotlightHost,
    SpotlightSyncRun,
)
from .vuln_reports import (
    ACTIVELY_USED,
    OPEN,
    SEVERITY_ORDER,
    _chunks,
    _first_product,
    _naive,
    _remediation_names,
    _risk_refs,
    _sev,
    _split,
    finding_points,
)

PERIODS = {
    "last": "Latest sync",
    "1d": "Last 24 hours",
    "7d": "Last 7 days",
    "30d": "Last 30 days",
}
PERIOD_DAYS = {"1d": 1, "7d": 7, "30d": 30}
DONE = ("success", "partial")   # a run that finished; partial still stored rows
HOSTS_SHOWN = 5                 # host names listed per CVE before "and N more"
LIST_LIMIT = 50                 # Splashtop rows and Jamf Macs per check on the page
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITY_ORDER)}


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _runs(Run):
    return Run.query.filter(Run.status.in_(DONE), Run.finished_at.isnot(None))


def window(Run, period, now=None):
    """The window one source is read over, or None if it has never
    finished a sync.

    "last" is that source's own latest finished run, start to finish, so a
    sync still running does not leak half its rows into the report. The
    other periods count back from now.
    """
    now = now or _now()
    latest = _runs(Run).order_by(Run.started_at.desc()).first()
    if latest is None:
        return None
    first = _runs(Run).order_by(Run.started_at.asc()).first()
    if period == "last":
        start, end, run = _naive(latest.started_at), _naive(latest.finished_at), latest
    else:
        start, end, run = now - timedelta(days=PERIOD_DAYS.get(period, 7)), None, None
    return {
        "start": start, "end": end, "run": run, "latest": latest,
        # The window reaches the first sync: what it stored is a baseline.
        "baseline": _naive(first.started_at) >= start,
    }


def _in_window(column, w):
    conds = [column >= w["start"]]
    if w["end"] is not None:
        conds.append(column <= w["end"])
    return conds


# -- Spotlight ----------------------------------------------------------------------
def _known_before(cves, start):
    """CVEs Skerry had already seen before `start`: on a row stored earlier,
    or deleted from the queue earlier."""
    F, D = SpotlightFinding, SpotlightDeletion
    known = set()
    for chunk in _chunks(cves):
        known.update(c for (c,) in db.session.query(F.cve_id).filter(
            F.cve_id.in_(chunk), F.first_ingested_at < start).distinct())
        known.update(c for (c,) in db.session.query(D.cve_id).filter(
            D.cve_id.in_(chunk), D.deleted_at < start).distinct())
    return known


def _spotlight(w):
    F, H = SpotlightFinding, SpotlightHost
    rows = (db.session.query(
                F.id, F.aid, F.hostname, F.cve_id, F.cve_severity, F.cve_base_score,
                F.exprt_rating, F.exploit_status, F.is_cisa_kev, F.cisa_due_date,
                F.cve_published_date, F.product_name_version, F.remediation_ids,
                F.remediation_title, F.spotlight_status, F.is_suppressed,
                F.ingest_state, F.risk_id, F.first_ingested_at,
                H.internet_exposure, H.asset_criticality, H.product_type_desc)
            .outerjoin(H, H.id == F.host_id)
            .filter(*_in_window(F.first_ingested_at, w))
            .order_by(F.cve_id, F.hostname)
            .all())

    cves = {r.cve_id for r in rows if r.cve_id}
    known = _known_before(cves, w["start"])
    fix_names = _remediation_names({i for r in rows for i in _split(r.remediation_ids)})
    risks = _risk_refs({r.risk_id for r in rows if r.risk_id})

    groups = {}
    detail = []
    for r in rows:
        cve = r.cve_id or "(no CVE id)"
        is_open = r.spotlight_status in OPEN and not r.is_suppressed
        internet = (r.internet_exposure or "").strip().lower() == "yes"
        server = r.product_type_desc in ("Server", "Domain Controller")
        rem_ids = _split(r.remediation_ids)
        fix = next((fix_names[i].title for i in rem_ids if i in fix_names and fix_names[i].title),
                   None) or (_split(r.remediation_title) or [None])[0]
        g = groups.get(cve)
        if g is None:
            g = groups[cve] = {
                "cve_id": r.cve_id, "severity": _sev(r.cve_severity),
                "base_score": r.cve_base_score, "exprt": _sev(r.exprt_rating) or None,
                "exploit_status": r.exploit_status,
                "exploit_label": EXPLOIT_STATUS_LABELS.get(r.exploit_status, "Unknown"),
                "kev": bool(r.is_cisa_kev), "cisa_due": r.cisa_due_date,
                "published": r.cve_published_date.date() if r.cve_published_date else None,
                "new_to_estate": bool(r.cve_id) and r.cve_id not in known,
                "findings": 0, "open": 0, "in_new": 0, "internet": 0, "servers": 0,
                "points": 0.0, "hosts": [], "products": [], "fix": None,
                "risks": {},
            }
        g["findings"] += 1
        g["kev"] = g["kev"] or bool(r.is_cisa_kev)
        if is_open:
            g["open"] += 1
            g["points"] += finding_points(r.cve_severity, r.is_cisa_kev, r.exploit_status,
                                          r.internet_exposure, r.asset_criticality)
            if internet:
                g["internet"] += 1
            if server:
                g["servers"] += 1
        if r.ingest_state == INGEST_NEW:
            g["in_new"] += 1
        g["hosts"].append({"name": r.hostname or r.aid, "aid": r.aid, "internet": internet})
        product = _first_product(r.product_name_version)
        if product and product not in g["products"]:
            g["products"].append(product)
        g["fix"] = g["fix"] or fix
        if r.risk_id in risks:
            g["risks"][r.risk_id] = risks[r.risk_id]
        detail.append({
            "source": "Spotlight", "asset": r.hostname or r.aid, "item": r.cve_id,
            "severity": _sev(r.cve_severity), "kev": bool(r.is_cisa_kev),
            "exploit": EXPLOIT_STATUS_LABELS.get(r.exploit_status, "Unknown"),
            "product": r.product_name_version, "fix": fix,
            "first_seen": _naive(r.first_ingested_at),
            "open": is_open, "internet": internet, "triage": r.ingest_state,
            "new_to_estate": g["new_to_estate"],
            "risks": risks[r.risk_id]["ref"] if r.risk_id in risks else "",
        })

    out = []
    for g in groups.values():
        g["risks"] = sorted(g["risks"].values(), key=lambda k: k["ref"] or "")
        g["more_hosts"] = max(0, len(g["hosts"]) - HOSTS_SHOWN)
        g["hosts"] = g["hosts"][:HOSTS_SHOWN]
        out.append(g)
    # What to look at first: known-exploited, then in active use, then a
    # first sighting over a spread, then severity, then how much it touches.
    out.sort(key=lambda g: (not g["kev"], g["exploit_status"] != ACTIVELY_USED,
                            not g["new_to_estate"], SEVERITY_RANK.get(g["severity"], 9),
                            -g["points"], -g["findings"], g["cve_id"] or ""))

    new_hosts = SpotlightHost.query.filter(*_in_window(SpotlightHost.created_at, w)).count()
    return {
        "rows": out, "detail": detail,
        "findings": len(rows),
        "open": sum(g["open"] for g in out),
        "cves": len(out),
        "new_to_estate": sum(1 for g in out if g["new_to_estate"]),
        "kev": sum(1 for g in out if g["kev"]),
        "actively_used": sum(1 for g in out if g["exploit_status"] == ACTIVELY_USED),
        "internet": sum(g["internet"] for g in out),
        "in_new": sum(g["in_new"] for g in out),
        "new_hosts": new_hosts,
    }


# -- Splashtop ------------------------------------------------------------------------
def _splashtop(w):
    V = SplashtopVulnerability
    rows = V.query.filter(*_in_window(V.first_seen_at, w)).all()
    rows.sort(key=lambda v: (not v.in_cisa_kev, SEVERITY_RANK.get(_sev(v.cvss_level), 9),
                             -(v.computers_count or 0), v.cve_id))
    detail = [{
        "source": "Splashtop", "asset": f"{v.computers_count or 0} computers",
        "item": v.cve_id, "severity": _sev(v.cvss_level), "kev": bool(v.in_cisa_kev),
        "exploit": None, "product": None, "fix": v.remediation_status_label,
        "first_seen": _naive(v.first_seen_at), "open": v.state == SPLASHTOP_OPEN,
        "internet": None, "triage": v.ingest_state, "new_to_estate": True, "risks": "",
    } for v in rows]
    return {
        "rows": rows[:LIST_LIMIT], "total": len(rows), "detail": detail,
        "kev": sum(1 for v in rows if v.in_cisa_kev),
        "computers": max((v.computers_count or 0 for v in rows), default=0),
    }


# -- Jamf -----------------------------------------------------------------------------
def _jamf(w):
    J, C = JamfFinding, JamfComputer
    rows = (db.session.query(J, C.name)
            .outerjoin(C, C.id == J.computer_id)
            .filter(*_in_window(J.first_seen_at, w))
            .order_by(J.check_key, C.name)
            .all())
    by_check = defaultdict(list)
    detail = []
    for f, name in rows:
        by_check[f.check_key].append({"computer": name or "Unknown", "detail": f.detail,
                                      "open": f.state == JAMF_OPEN,
                                      "triage": f.ingest_state})
        detail.append({
            "source": "Jamf", "asset": name or "Unknown",
            "item": CHECKS.get(f.check_key, (f.check_key,))[0], "severity": None,
            "kev": None, "exploit": None, "product": f.detail, "fix": None,
            "first_seen": _naive(f.first_seen_at), "open": f.state == JAMF_OPEN,
            "internet": None, "triage": f.ingest_state, "new_to_estate": None, "risks": "",
        })
    checks = [{
        "key": key, "label": CHECKS.get(key, (key,))[0], "count": len(macs),
        "open": sum(1 for m in macs if m["open"]),
        "macs": macs[:LIST_LIMIT], "more": max(0, len(macs) - LIST_LIMIT),
    } for key, macs in by_check.items()]
    checks.sort(key=lambda c: -c["count"])
    return {"checks": checks, "total": len(rows), "detail": detail}


# -- The report -------------------------------------------------------------------------
def report(period="last", now=None):
    if period not in PERIODS:
        period = "last"
    now = now or _now()
    out = {"period": period, "period_label": PERIODS[period], "sources": []}
    for key, label, Run, build in (
        ("spotlight", "Spotlight", SpotlightSyncRun, _spotlight),
        ("splashtop", "Splashtop", SplashtopSyncRun, _splashtop),
        ("jamf", "Jamf", JamfSyncRun, _jamf),
    ):
        w = window(Run, period, now)
        out[key] = None if w is None else {"window": w, **build(w)}
        if w is not None:
            out["sources"].append(label)
    return out


def detail_rows(data):
    """Every new row across the sources, one per finding, for the CSV."""
    rows = []
    for key in ("spotlight", "splashtop", "jamf"):
        if data.get(key):
            rows.extend(data[key]["detail"])
    return rows
