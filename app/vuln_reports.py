"""The vulnerability reports: Remediation Leverage, Vulnerability Aging, and
Process Health.

Read-only. Nothing here writes to a finding, a host, or a risk.

Three rules run through all of it:

* **Age is our exposure, not the CVE's.** A finding's age runs from the day
  the scanner first saw it on our host. A CVE published two years ago that
  landed on a new server last week is a last-week problem. For Splashtop and
  Jamf that day is the first sync that saw it, which understates age for
  anything already present on the first sync. The pages say so, and those
  sources are never mixed into the Spotlight numbers.

* **Fixes overlap, so their rows do not add up.** A finding that lists two
  fixes counts under both. The totals come from the findings, counted once,
  and the "share of score" figure is the union of what the top fixes close,
  not the sum of their rows.

* **The score is arithmetic anyone can check.** The weights are constants
  below and the page prints them. Change them here, in code, where the
  change is reviewed, not in a settings box.
"""

from collections import Counter
from datetime import date, datetime, timedelta, timezone
from math import ceil
from statistics import median

from .models import Risk, db
from .models_jamf import CHECKS, STATE_OPEN as JAMF_OPEN, JamfComputer, JamfFinding
from .models_splashtop import STATE_OPEN as SPLASHTOP_OPEN, SplashtopVulnerability
from .models_spotlight import (
    INGEST_NEW,
    SpotlightFinding,
    SpotlightHost,
    SpotlightRemediation,
)

OPEN = ("open", "reopen")   # Spotlight's open states, as spotlight.ingest has them

# -- Reward score ---------------------------------------------------------------
SEVERITY_ORDER = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
SEVERITY_POINTS = {"CRITICAL": 10, "HIGH": 5, "MEDIUM": 2, "LOW": 1}
KEV_MULTIPLIER = 3              # on CISA's Known Exploited Vulnerabilities list
ACTIVELY_USED_MULTIPLIER = 2    # Spotlight exploit_status 90, "Actively used"
INTERNET_MULTIPLIER = 2         # host internet_exposure is "Yes"
CRITICAL_ASSET_MULTIPLIER = 1.5  # host asset_criticality is Critical or High
ACTIVELY_USED = 90
HIGH_CRITICALITY = ("CRITICAL", "HIGH")

SCOPES = {
    "all": ("All hosts", None),
    "servers": ("Servers", ("Server", "Domain Controller")),
    "workstations": ("Workstations", ("Workstation",)),
}
LEVERAGE_SORTS = {
    "score": lambda r: r["score"],
    "per_host": lambda r: r["per_host"],
    "findings": lambda r: r["findings"],
    "hosts": lambda r: r["hosts"],
    "kev": lambda r: r["kev"],
}
TOP_N = 10           # "top fixes" for the share-of-score figure and Process Health
BRIEFING_FIXES = 5   # rows in the briefing's Go deeper table
NO_FIX = ""          # bucket for findings Spotlight lists no fix for

# -- Ages -----------------------------------------------------------------------
AGE_BUCKETS = ((0, 30, "0–30 days"), (31, 90, "31–90"), (91, 180, "91–180"),
               (181, 365, "181–365"), (366, None, "Over 365"))
TRIAGE_BUCKETS = ((0, 7, "0–7 days"), (8, 14, "8–14 days"), (15, 30, "15–30 days"),
                  (31, 60, "31–60 days"), (61, None, "Over 60 days"))
OLD_DAYS = 180           # "open over 180 days"
FIX_WINDOW_DAYS = 90     # time to fix looks at findings closed in this window
TRIAGE_LATE_DAYS = 14    # New for longer than this is a backlog, not a queue
STALE_HOST_DAYS = 30     # host not seen for this long, still holding findings
MONTHS = 6               # opened vs. closed chart
LIST_LIMIT = 25
REOPEN_LIMIT = 10      # Process Health shows the oldest few; the count covers the rest


# -- small helpers -------------------------------------------------------------
def _naive(dt):
    """UTC, without tzinfo. Rows written by the sync carry a timezone and
    rows read back from SQLite do not; subtracting one from the other
    raises."""
    if dt is None:
        return None
    if dt.tzinfo is not None:
        dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt


def _age(dt, today):
    """Whole days from the day of `dt` to today, the way days_open counts."""
    dt = _naive(dt)
    return (today - dt.date()).days if dt else None


def _bucket(days, buckets):
    for lo, hi, label in buckets:
        if days >= lo and (hi is None or days <= hi):
            return label
    return buckets[0][2]   # a date in the future reads as brand new


def _split(value):
    return [p.strip() for p in (value or "").split(",") if p.strip()]


def _first_product(value):
    return (value or "").split(", ")[0] or None


def _sev(value):
    return (value or "").strip().upper()


def _spotlight_open():
    """Open, unsuppressed Spotlight findings. The same population the
    briefing's aging chart counts."""
    return (SpotlightFinding.spotlight_status.in_(OPEN),
            SpotlightFinding.is_suppressed.isnot(True))


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def finding_points(severity, kev, exploit_status, internet_exposure, criticality):
    """The reward for closing one finding. See the module constants."""
    points = SEVERITY_POINTS.get(_sev(severity), 0)
    if kev:
        points *= KEV_MULTIPLIER
    if exploit_status == ACTIVELY_USED:
        points *= ACTIVELY_USED_MULTIPLIER
    if (internet_exposure or "").strip().lower() == "yes":
        points *= INTERNET_MULTIPLIER
    if _sev(criticality) in HIGH_CRITICALITY:
        points *= CRITICAL_ASSET_MULTIPLIER
    return points


def scoring_terms():
    """The weights, for the page to print beside the table."""
    return {
        "severity": SEVERITY_POINTS,
        "kev": KEV_MULTIPLIER,
        "actively_used": ACTIVELY_USED_MULTIPLIER,
        "internet": INTERNET_MULTIPLIER,
        "critical_asset": CRITICAL_ASSET_MULTIPLIER,
    }


def _chunks(values, size=500):
    values = list(values)
    for start in range(0, len(values), size):
        yield values[start:start + size]


# -- Remediation Leverage -------------------------------------------------------
def leverage(scope="all", internet_only=False, sort="score"):
    """Open Spotlight findings grouped by the fix that closes them.

    One pass over the open findings, a handful of columns each: on a large
    tenant that is tens of thousands of short tuples, not ORM objects.
    """
    F, H = SpotlightFinding, SpotlightHost
    query = (db.session.query(
                F.id, F.aid, F.cve_id, F.cve_severity, F.is_cisa_kev,
                F.exploit_status, F.remediation_ids, F.product_name_version,
                F.risk_id, F.elevation_id, H.internet_exposure, H.asset_criticality)
             .outerjoin(H, H.id == F.host_id)
             .filter(*_spotlight_open()))
    types = SCOPES.get(scope, SCOPES["all"])[1]
    if types:
        query = query.filter(H.product_type_desc.in_(types))
    if internet_only:
        query = query.filter(H.internet_exposure == "Yes")

    fixes, points = {}, {}
    total_score = 0.0
    total = kev_findings = 0
    hosts_all = set()
    for row in query:
        p = finding_points(row.cve_severity, row.is_cisa_kev, row.exploit_status,
                           row.internet_exposure, row.asset_criticality)
        total += 1
        total_score += p
        points[row.id] = p
        hosts_all.add(row.aid)
        if row.is_cisa_kev:
            kev_findings += 1
        internet = (row.internet_exposure or "").strip().lower() == "yes"
        product = _first_product(row.product_name_version)
        for rem_id in _split(row.remediation_ids) or [NO_FIX]:
            fx = fixes.get(rem_id)
            if fx is None:
                fx = fixes[rem_id] = {
                    "rem_id": rem_id, "finding_ids": [], "eligible_ids": [],
                    "hosts": set(), "cves": set(), "kev": 0, "internet": set(),
                    "score": 0.0, "risk_ids": set(), "products": Counter(),
                }
            fx["finding_ids"].append(row.id)
            if not row.elevation_id:
                fx["eligible_ids"].append(row.id)
            fx["hosts"].add(row.aid)
            if row.cve_id:
                fx["cves"].add(row.cve_id)
            if row.is_cisa_kev:
                fx["kev"] += 1
            if internet:
                fx["internet"].add(row.aid)
            fx["score"] += p
            if row.risk_id:
                fx["risk_ids"].add(row.risk_id)
            if product:
                fx["products"][product] += 1

    no_fix = fixes.pop(NO_FIX, None)
    names = _remediation_names(fixes.keys())
    risks = _risk_refs({rid for fx in fixes.values() for rid in fx["risk_ids"]})

    rows = []
    for fx in fixes.values():
        hosts = len(fx["hosts"])
        named = names.get(fx["rem_id"])
        linked = [risks[rid] for rid in sorted(fx["risk_ids"]) if rid in risks]
        rows.append({
            "rem_id": fx["rem_id"],
            "title": named.title if named and named.title else None,
            "reference": named.reference if named else None,
            "link": _first_link(named.link) if named else None,
            "products": [p for p, _n in fx["products"].most_common(2)],
            "findings": len(fx["finding_ids"]),
            "finding_ids": fx["finding_ids"],
            "eligible_ids": fx["eligible_ids"],
            "hosts": hosts,
            "cves": len(fx["cves"]),
            "kev": fx["kev"],
            "internet_hosts": len(fx["internet"]),
            "score": fx["score"],
            "per_host": fx["score"] / hosts if hosts else 0.0,
            "risks": linked,
        })

    # Ranked by score for the top-N figures, whatever the display sort.
    by_score = sorted(rows, key=lambda r: (r["score"], r["findings"]), reverse=True)
    for rank, r in enumerate(by_score, 1):
        r["rank"] = rank
    top = by_score[:TOP_N]
    covered = set()
    for r in top:
        covered.update(r["finding_ids"])
    top_share = (sum(points[i] for i in covered) / total_score) if total_score else None

    key = LEVERAGE_SORTS.get(sort, LEVERAGE_SORTS["score"])
    rows.sort(key=lambda r: (key(r), r["score"]), reverse=True)

    return {
        "rows": rows,
        "top": top,
        "total_findings": total,
        "total_hosts": len(hosts_all),
        "total_score": total_score,
        "distinct_fixes": len(rows),
        "kev_findings": kev_findings,
        "top_share": top_share,
        "top_covered": len(covered),
        "no_fix": ({"findings": len(no_fix["finding_ids"]), "hosts": len(no_fix["hosts"]),
                    "score": no_fix["score"]} if no_fix else None),
        "unnamed": sum(1 for r in rows if not r["title"]),
        "max_score": by_score[0]["score"] if by_score else 0,
    }


def _remediation_names(rem_ids):
    out = {}
    for chunk in _chunks(rem_ids):
        for row in SpotlightRemediation.query.filter(SpotlightRemediation.rem_id.in_(chunk)):
            out[row.rem_id] = row
    return out


def _risk_refs(risk_pks):
    """pk -> (pk, risk_id, status) for risks that still exist. A finding can
    point at a risk an admin has since deleted; that fix is not on the
    register, whatever the stale id says."""
    out = {}
    for chunk in _chunks(risk_pks):
        for pk, ref, status in (db.session.query(Risk.id, Risk.risk_id, Risk.status)
                                .filter(Risk.id.in_(chunk))):
            out[pk] = {"pk": pk, "ref": ref, "status": status}
    return out


def _first_link(value):
    link = _split(value)[0] if value else None
    return link if link and link.lower().startswith(("https://", "http://")) else None


def fix_label(row):
    """What to call a fix on the page and in the CSV."""
    if row.get("title"):
        return row["title"]
    if row.get("products"):
        return f"Fix {row['rem_id']} ({row['products'][0]})"
    return f"Fix {row['rem_id']}"


# -- Vulnerability Aging ---------------------------------------------------------
SOURCES = {
    "spotlight": "Spotlight",
    "splashtop": "Splashtop",
    "jamf": "Jamf",
}


def aging(source="spotlight", targets=None, today=None):
    today = today or date.today()
    targets = targets or {}
    if source == "splashtop":
        return _aging_splashtop(today, targets)
    if source == "jamf":
        return _aging_jamf(today)
    return _aging_spotlight(today, targets)


def _grid(pairs, today, order):
    """(group, first_seen) pairs to an age grid. Returns rows in `order`
    (plus any group not in it, after), column totals, and the oldest age."""
    labels = [b[2] for b in AGE_BUCKETS]
    counts, unknown = {}, 0
    oldest = None
    over_old = 0
    for group, seen in pairs:
        days = _age(seen, today)
        if days is None:
            unknown += 1
            continue
        oldest = days if oldest is None else max(oldest, days)
        if days > OLD_DAYS:
            over_old += 1
        row = counts.setdefault(group, dict.fromkeys(labels, 0))
        row[_bucket(days, AGE_BUCKETS)] += 1
    groups = [g for g in order if g in counts] + sorted(g for g in counts if g not in order)
    rows = [{"group": g, "cells": [counts[g][label] for label in labels],
             "total": sum(counts[g].values())} for g in groups]
    col_totals = [sum(r["cells"][i] for r in rows) for i in range(len(labels))]
    return {"labels": labels, "rows": rows, "col_totals": col_totals,
            "total": sum(col_totals), "unknown": unknown, "oldest": oldest,
            "over_old": over_old}


def _fix_times(triples, targets, order):
    """(group, first_seen, closed) triples to median and 90th-percentile
    days to fix, and the share closed within target."""
    spans = {}
    for group, start, end in triples:
        start, end = _naive(start), _naive(end)
        if not start or not end:
            continue
        spans.setdefault(group, []).append(max((end.date() - start.date()).days, 0))
    groups = [g for g in order if g in spans] + sorted(g for g in spans if g not in order)
    rows = []
    for g in groups:
        days = sorted(spans[g])
        target = targets.get(g)
        rows.append({
            "group": g,
            "closed": len(days),
            "median": median(days),
            "p90": days[max(ceil(0.9 * len(days)) - 1, 0)],
            "target": target,
            "on_time": (sum(1 for d in days if d <= target) / len(days)) if target else None,
        })
    return rows


def _month_starts(today, n=MONTHS):
    starts = []
    y, m = today.year, today.month
    for _ in range(n):
        starts.append(date(y, m, 1))
        y, m = (y, m - 1) if m > 1 else (y - 1, 12)
    return list(reversed(starts))


def _monthly(opened, closed, today):
    """Counts per calendar month, oldest first. The current month is partial
    and flagged as such."""
    starts = _month_starts(today)
    keys = [(s.year, s.month) for s in starts]
    o, c = Counter(), Counter()
    for dt in opened:
        dt = _naive(dt)
        if dt:
            o[(dt.year, dt.month)] += 1
    for dt in closed:
        dt = _naive(dt)
        if dt:
            c[(dt.year, dt.month)] += 1
    peak = max([o[k] for k in keys] + [c[k] for k in keys] + [1])
    return [{"label": s.strftime("%b"), "opened": o[k], "closed": c[k],
             "opened_pct": round(100 * o[k] / peak), "closed_pct": round(100 * c[k] / peak),
             "partial": k == keys[-1]} for s, k in zip(starts, keys)]


def _window_start(today, days):
    return datetime.combine(today - timedelta(days=days), datetime.min.time())


def spotlight_fix_times(today, targets):
    """Median and 90th-percentile days to fix, by severity, for Spotlight
    findings closed in the last FIX_WINDOW_DAYS. Expired findings are not
    fixes and are left out."""
    F = SpotlightFinding
    since = _window_start(today, FIX_WINDOW_DAYS)
    closed = (db.session.query(F.cve_severity, F.created_timestamp, F.closed_timestamp)
              .filter(F.spotlight_status == "closed", F.closed_timestamp >= since))
    return _fix_times(((_sev(s), a, b) for s, a, b in closed), targets, SEVERITY_ORDER)


def _aging_spotlight(today, targets):
    F = SpotlightFinding
    open_rows = db.session.query(F.cve_severity, F.created_timestamp).filter(*_spotlight_open())
    grid = _grid(((_sev(s) or "UNKNOWN", c) for s, c in open_rows), today, SEVERITY_ORDER)

    fix_rows = spotlight_fix_times(today, targets)

    start = datetime.combine(_month_starts(today)[0], datetime.min.time())
    opened_dts = [r[0] for r in db.session.query(F.created_timestamp)
                  .filter(F.created_timestamp >= start)]
    closed_dts = [r[0] for r in db.session.query(F.closed_timestamp)
                  .filter(F.spotlight_status == "closed", F.closed_timestamp >= start)]
    last30 = _window_start(today, 30)
    net = (sum(1 for d in opened_dts if _naive(d) >= last30)
           - sum(1 for d in closed_dts if _naive(d) >= last30))

    longest = (F.query.filter(*_spotlight_open(), F.created_timestamp.isnot(None))
               .order_by(F.created_timestamp.asc()).limit(LIST_LIMIT).all())
    names = _remediation_names({_split(f.remediation_ids)[0] for f in longest
                                if _split(f.remediation_ids)})
    longest_rows = []
    for f in longest:
        ids = _split(f.remediation_ids)
        named = names.get(ids[0]) if ids else None
        host = f.host
        longest_rows.append({
            "cve": f.cve_id, "host": f.hostname or f.aid, "aid": f.aid,
            "product": _first_product(f.product_name_version),
            "days": f.days_open, "severity": f.severity_title,
            "kev": bool(f.is_cisa_kev),
            "internet": bool(host and (host.internet_exposure or "").lower() == "yes"),
            "fix": (named.title if named and named.title else
                    (_split(f.remediation_title)[0] if f.remediation_title else None)),
        })

    crit = next((r for r in fix_rows if r["group"] == "CRITICAL"), None)
    return {
        "source": "spotlight", "grid": grid, "fix_rows": fix_rows,
        "monthly": _monthly(opened_dts, closed_dts, today), "net_30": net,
        "longest": longest_rows, "group_label": "Severity",
        "critical_fix": crit, "count_noun": "findings",
        "age_from": "the day Spotlight first saw it on the host",
        "understated": False,
    }


def _aging_splashtop(today, targets):
    V = SplashtopVulnerability
    open_rows = db.session.query(V.cvss_level, V.first_seen_at).filter(V.state == SPLASHTOP_OPEN)
    grid = _grid(((_sev(s) or "UNKNOWN", c) for s, c in open_rows), today, SEVERITY_ORDER)
    since = _window_start(today, FIX_WINDOW_DAYS)
    closed = (db.session.query(V.cvss_level, V.first_seen_at, V.closed_at)
              .filter(V.state != SPLASHTOP_OPEN, V.closed_at >= since))
    fix_rows = _fix_times(((_sev(s), a, b) for s, a, b in closed), targets, SEVERITY_ORDER)
    start = datetime.combine(_month_starts(today)[0], datetime.min.time())
    opened_dts = [r[0] for r in db.session.query(V.first_seen_at).filter(V.first_seen_at >= start)]
    closed_dts = [r[0] for r in db.session.query(V.closed_at)
                  .filter(V.state != SPLASHTOP_OPEN, V.closed_at >= start)]
    last30 = _window_start(today, 30)
    net = (sum(1 for d in opened_dts if _naive(d) >= last30)
           - sum(1 for d in closed_dts if _naive(d) >= last30))
    longest = (V.query.filter(V.state == SPLASHTOP_OPEN, V.first_seen_at.isnot(None))
               .order_by(V.first_seen_at.asc()).limit(LIST_LIMIT).all())
    rows = [{"cve": v.cve_id, "computers": v.computers_count or 0,
             "days": _age(v.first_seen_at, today), "severity": v.severity_title,
             "kev": bool(v.in_cisa_kev), "status": v.remediation_status_label}
            for v in longest]
    crit = next((r for r in fix_rows if r["group"] == "CRITICAL"), None)
    return {
        "source": "splashtop", "grid": grid, "fix_rows": fix_rows,
        "monthly": _monthly(opened_dts, closed_dts, today), "net_30": net,
        "longest": rows, "group_label": "Severity", "critical_fix": crit,
        "count_noun": "CVEs",
        "age_from": "the first Skerry sync that saw it",
        "understated": True,
    }


def _aging_jamf(today):
    J = JamfFinding
    label = {k: v[0] for k, v in CHECKS.items()}
    order = [label[k] for k in CHECKS]
    open_rows = db.session.query(J.check_key, J.first_seen_at).filter(J.state == JAMF_OPEN)
    grid = _grid(((label.get(k, k), s) for k, s in open_rows), today, order)
    since = _window_start(today, FIX_WINDOW_DAYS)
    closed = (db.session.query(J.check_key, J.first_seen_at, J.closed_at)
              .filter(J.state != JAMF_OPEN, J.closed_at >= since))
    fix_rows = _fix_times(((label.get(k, k), a, b) for k, a, b in closed), {}, order)
    start = datetime.combine(_month_starts(today)[0], datetime.min.time())
    opened_dts = [r[0] for r in db.session.query(J.first_seen_at).filter(J.first_seen_at >= start)]
    closed_dts = [r[0] for r in db.session.query(J.closed_at)
                  .filter(J.state != JAMF_OPEN, J.closed_at >= start)]
    last30 = _window_start(today, 30)
    net = (sum(1 for d in opened_dts if _naive(d) >= last30)
           - sum(1 for d in closed_dts if _naive(d) >= last30))
    longest = (db.session.query(J, JamfComputer.name)
               .outerjoin(JamfComputer, JamfComputer.id == J.computer_id)
               .filter(J.state == JAMF_OPEN, J.first_seen_at.isnot(None))
               .order_by(J.first_seen_at.asc()).limit(LIST_LIMIT).all())
    rows = [{"computer": name or "Unknown", "check": label.get(f.check_key, f.check_key),
             "detail": f.detail, "days": _age(f.first_seen_at, today)}
            for f, name in longest]
    return {
        "source": "jamf", "grid": grid, "fix_rows": fix_rows,
        "monthly": _monthly(opened_dts, closed_dts, today), "net_30": net,
        "longest": rows, "group_label": "Check", "critical_fix": None,
        "count_noun": "failed checks",
        "age_from": "the first Skerry sync that saw it",
        "understated": True,
    }


# -- Process Health ----------------------------------------------------------------
def health(today=None):
    today = today or date.today()
    F, H = SpotlightFinding, SpotlightHost

    # Triage backlog: waiting since it entered our queue, not since Spotlight
    # first saw it. This measures us, not the patch cycle.
    labels = [b[2] for b in TRIAGE_BUCKETS]
    buckets = {label: {"findings": 0, "crit_high": 0} for label in labels}
    oldest_wait = None
    late = 0
    for sev, entered in (db.session.query(F.cve_severity, F.first_ingested_at)
                         .filter(*_spotlight_open(), F.ingest_state == INGEST_NEW)):
        days = _age(entered, today)
        if days is None:
            continue
        oldest_wait = days if oldest_wait is None else max(oldest_wait, days)
        if days > TRIAGE_LATE_DAYS:
            late += 1
        b = buckets[_bucket(days, TRIAGE_BUCKETS)]
        b["findings"] += 1
        if _sev(sev) in ("CRITICAL", "HIGH"):
            b["crit_high"] += 1
    cutoff = _window_start(today, TRIAGE_LATE_DAYS)
    other_late = {
        "Splashtop": SplashtopVulnerability.query.filter(
            SplashtopVulnerability.state == SPLASHTOP_OPEN,
            SplashtopVulnerability.ingest_state == INGEST_NEW,
            SplashtopVulnerability.first_seen_at < cutoff).count(),
        "Jamf": JamfFinding.query.filter(
            JamfFinding.state == JAMF_OPEN, JamfFinding.ingest_state == INGEST_NEW,
            JamfFinding.first_seen_at < cutoff).count(),
    }

    # Reopened: Spotlight says it was closed and is back.
    reopen_q = F.query.filter(F.spotlight_status == "reopen", F.is_suppressed.isnot(True))
    reopened_count = reopen_q.count()
    reopened = reopen_q.order_by(F.created_timestamp.asc()).limit(REOPEN_LIMIT).all()
    by_product = Counter(_first_product(p) for (p,) in
                         db.session.query(F.product_name_version)
                         .filter(F.spotlight_status == "reopen", F.is_suppressed.isnot(True)))
    clusters = [(p, n) for p, n in by_product.most_common(3) if p and n > 1]

    # Stale hosts: not seen lately, still carrying open findings.
    stale_cut = _window_start(today, STALE_HOST_DAYS)
    stale_q = (db.session.query(H.hostname, H.aid, H.last_seen, H.product_type_desc,
                                db.func.count(F.id).label("n"))
               .join(F, F.host_id == H.id)
               .filter(*_spotlight_open(), H.last_seen.isnot(None), H.last_seen < stale_cut)
               .group_by(H.id))
    stale_all = sorted(stale_q.all(), key=lambda r: r.n, reverse=True)
    stale = [{"host": r.hostname or r.aid, "aid": r.aid, "type": r.product_type_desc,
              "last_seen_days": _age(r.last_seen, today), "open": r.n}
             for r in stale_all[:LIST_LIMIT]]

    lev = leverage()
    unregistered = [r for r in lev["top"] if not r["risks"]]

    return {
        "triage": [{"label": label, **buckets[label]} for label in labels],
        "triage_late": late, "oldest_wait": oldest_wait, "other_late": other_late,
        "reopened_count": reopened_count, "reopened": reopened, "clusters": clusters,
        "stale": stale, "stale_count": len(stale_all),
        "stale_findings": sum(r.n for r in stale_all),
        "unregistered": unregistered, "top_n": len(lev["top"]),
    }


# -- The one-page briefing -----------------------------------------------------------
def plain_fix_name(row):
    """A fix as a trustee should read it: its name, or the product it updates.
    Never a bare remediation ID."""
    if row.get("title"):
        return row["title"]
    if row.get("products"):
        return f"the {row['products'][0]} update"
    return "an unnamed fix"


def briefing_summary(targets=None, today=None):
    """What the briefing carries from the vulnerability reports: the single
    fix that closes the most exposure, the top few for its second page, how
    many of the top fixes are not on the register, and time to fix against
    target for Critical and High."""
    today = today or date.today()
    lev = leverage()
    times = {r["group"]: r for r in spotlight_fix_times(today, targets or {})}
    top_fixes = [{
        "name": plain_fix_name(r), "findings": r["findings"], "hosts": r["hosts"],
        "kev": r["kev"], "internet_hosts": r["internet_hosts"],
        "risks": [k["ref"] for k in r["risks"]],
    } for r in lev["top"][:BRIEFING_FIXES]]
    return {
        "top_fixes": top_fixes,
        "top_fix": lev["top"][0] if lev["top"] else None,
        "unregistered": sum(1 for r in lev["top"] if not r["risks"]),
        "top_n": len(lev["top"]),
        "fix_times": [times[s] for s in ("CRITICAL", "HIGH") if s in times],
        "window": FIX_WINDOW_DAYS,
    }
