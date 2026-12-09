"""Promote staged Splashtop CVEs into a Risk.

Same contract as the Spotlight elevation: a person submits the form, the
risk is created, and each CVE is copied into an ordinary
`VulnerabilityFinding` row so the register's exports and counts see it.
A CVE already on a risk is skipped.

The copy carries what Splashtop knows and no more. `vulnerable_product`
says how many computers, because the API does not say which ones or which
software. `date_found` is the day Skerry first saw the CVE in a sync.
"""

import logging
from datetime import date, datetime, timezone

from ..models import Risk, VulnerabilityFinding, db
from ..models_splashtop import (
    INGEST_DISMISSED,
    INGEST_ELEVATED,
    INGEST_NEW,
    INGEST_TRIAGED,
    SplashtopElevation,
    SplashtopVulnerability,
)
from ..spotlight.elevate import DEFAULT_CSF, _apply_form
from .scoring import suggest_scores, suggest_velocity

log = logging.getLogger(__name__)

SOURCE = "Splashtop AEM"
MAX_IN_SUMMARY = 25


def selected(ids):
    if not ids:
        return []
    return (SplashtopVulnerability.query
            .filter(SplashtopVulnerability.id.in_(ids))
            .order_by(SplashtopVulnerability.cvss.desc(), SplashtopVulnerability.cve_id)
            .all())


def _label(rows):
    if len(rows) == 1:
        r = rows[0]
        return f"{r.cve_id} ({r.computers_count or 0} computers)"
    return f"{len(rows)} CVEs from Splashtop"


def build_proposal(rows):
    rows = [r for r in rows if r is not None]
    if not rows:
        return {}
    likelihood, impact, rationale = suggest_scores(rows)
    cves = [r.cve_id for r in rows]
    most = max((r.computers_count or 0 for r in rows), default=0)
    found = [r.date_found for r in rows if r.date_found]
    return {
        "scope_label": _label(rows),
        "cves": cves,
        "host_names": [],
        "suggested_likelihood": likelihood,
        "suggested_impact": impact,
        "suggestion_rationale": rationale,
        "risk_category": "Infrastructure",
        "asset_system": (f"Splashtop-managed endpoints ({most} affected)"
                         if most else "Splashtop-managed endpoints")[:255],
        "threat_description": _threat(rows),
        "vulnerability_detail": _detail(rows),
        "threat_intel_source": SOURCE,
        "assurance_source": "Vulnerability Scan",
        "control_type": "Preventive",
        "risk_velocity": suggest_velocity(rows),
        "treatment": "Mitigate",
        "status": "Open",
        "remediation_action": ("Patch or update the affected software on the computers "
                               "Splashtop lists for each CVE below. Splashtop's OS and "
                               "software patch policies can push the fix."),
        "date_identified": min(found) if found else date.today(),
        "evidence_links": ("Splashtop web console > Endpoint Management > Vulnerabilities\n"
                           + "\n".join(f"https://nvd.nist.gov/vuln/detail/{c}"
                                       for c in cves[:10])),
        "nist_csf_function": DEFAULT_CSF[0],
        "nist_csf_category": DEFAULT_CSF[1],
        "nist_csf_subcategory": DEFAULT_CSF[2],
    }


def _threat(rows):
    kev = [r for r in rows if r.in_cisa_kev]
    most = max((r.computers_count or 0 for r in rows), default=0)
    if len(rows) == 1:
        r = rows[0]
        text = (f"{r.cve_id} is present on {r.computers_count or 0} computer(s) "
                f"managed in Splashtop")
        text += f", CVSS {r.cvss:.1f}." if r.cvss is not None else "."
    else:
        text = (f"{len(rows)} CVEs are open across Splashtop-managed computers; the "
                f"widest reaches {most} computer(s).")
    if kev:
        text += (f" {len(kev)} of them {'is' if len(kev) == 1 else 'are'} on the CISA "
                 f"Known Exploited Vulnerabilities catalog, so exploitation is not "
                 f"theoretical.")
    text += (" Splashtop reports how many computers carry each CVE, not which ones. "
             "Identify the affected systems in the Splashtop console before scoring "
             "business impact.")
    return text


def _detail(rows):
    lines = []
    for r in rows[:MAX_IN_SUMMARY]:
        bits = [r.cve_id,
                f"CVSS {r.cvss:.1f}" if r.cvss is not None else "CVSS n/a",
                r.severity_title or "level n/a",
                f"{r.computers_count or 0} computer(s)"]
        if r.in_cisa_kev:
            bits.append("CISA KEV")
        if r.remediation_status:
            bits.append(f"Splashtop status: {r.remediation_status_label}")
        if r.remediation_deadline:
            bits.append(f"deadline {r.remediation_deadline.isoformat()}")
        lines.append("- " + " | ".join(bits))
        if r.ai_summary and len(rows) == 1:
            lines.append(f"  Splashtop summary (AI-generated): {r.ai_summary[:1500]}")
    if len(rows) > MAX_IN_SUMMARY:
        lines.append(f"- ... and {len(rows) - MAX_IN_SUMMARY} more.")
    return "\n".join(lines)


def elevate(rows, form, user, next_risk_id):
    """Create the Risk and copy the CVEs onto it. Returns (risk, elevation, skipped)."""
    eligible = [r for r in rows if not r.elevation_id]
    skipped = [r for r in rows if r.elevation_id]
    if not eligible:
        return None, None, skipped

    proposal = build_proposal(eligible)
    risk = Risk(risk_id=next_risk_id, created_by_id=user.id)
    _apply_form(risk, form, proposal, source=SOURCE)
    db.session.add(risk)
    db.session.flush()

    elevation = SplashtopElevation(
        risk_id=risk.id, risk_ref=risk.risk_id,
        scope_label=(form.get("scope_label") or proposal["scope_label"])[:500],
        cve_list=", ".join(proposal["cves"])[:4000],
        cve_count=len(eligible),
        computers_max=max((r.computers_count or 0 for r in eligible), default=0),
        suggested_likelihood=proposal["suggested_likelihood"],
        suggested_impact=proposal["suggested_impact"],
        suggestion_rationale=proposal["suggestion_rationale"],
        created_by_id=user.id,
    )
    db.session.add(elevation)
    db.session.flush()

    for r in eligible:
        copied = VulnerabilityFinding(
            risk_id=risk.id,
            cve_id=r.cve_id,
            severity=r.severity_title,
            expert_rating=None,  # Splashtop's risk_level is undocumented; not presented as one
            vulnerable_product=f"Splashtop: {r.computers_count or 0} computer(s)"[:255],
            remediation=(f"Splashtop status: {r.remediation_status_label}"
                         + (f", deadline {r.remediation_deadline.isoformat()}"
                            if r.remediation_deadline else "")
                         if r.remediation_status else None),
            date_found=r.date_found,
            status="Open" if r.is_open else "Remediated",
        )
        db.session.add(copied)
        db.session.flush()
        r.elevation_id = elevation.id
        r.risk_id = risk.id
        r.vuln_finding_id = copied.id
        r.ingest_state = INGEST_ELEVATED

    db.session.flush()
    log.info("Elevated %s Splashtop CVE(s) to %s", len(eligible), risk.risk_id)
    return risk, elevation, skipped


def release(query, risk_ref=None):
    """Return staged CVEs to the queue when their risk link goes away."""
    note = (f"Returned to the queue on {date.today().isoformat()}: its link to risk "
            f"{risk_ref or '(unknown)'} was removed.")
    return query.update({
        "ingest_state": INGEST_NEW, "elevation_id": None, "risk_id": None,
        "vuln_finding_id": None, "triage_note": note,
    }, synchronize_session=False)


def set_state(rows, state, user, reason=None):

    if state not in (INGEST_TRIAGED, INGEST_DISMISSED, INGEST_NEW):
        raise ValueError(f"Cannot set ingest state to {state!r} here.")
    changed = 0
    for r in rows:
        if r.elevation_id:
            continue
        r.ingest_state = state
        if state == INGEST_DISMISSED:
            r.dismissed_reason = reason
            r.dismissed_at = datetime.now(timezone.utc).replace(tzinfo=None)
            r.dismissed_by_id = user.id
        else:
            r.dismissed_reason = r.dismissed_at = r.dismissed_by_id = None
            if reason and state == INGEST_TRIAGED:
                r.triage_note = reason
        changed += 1
    return changed
