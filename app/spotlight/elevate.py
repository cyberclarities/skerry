"""Promote staged Spotlight findings into a Risk in the register.

The copy decision, stated up front: elevation writes ordinary
`VulnerabilityFinding` rows against the new Risk. It does not point the
existing exports at a new table. Every Risk Action Request, every open/High
count, every "oldest open" line on the one-page request keeps working
exactly as it does today, because from the register's point of view nothing
changed -- findings arrived the same way they always have.

What the staging row keeps is provenance: which elevation it belongs to,
which risk it became, and which VulnerabilityFinding row carries its data.
That is what makes "where did this number come from?" answerable six months
from now.

Two things this module refuses to do:

  * It will not create a risk without a person. The scores are suggestions
    (see scoring.py); the form is pre-filled, not pre-submitted.
  * It will not elevate the same finding twice. A finding already carrying
    an elevation_id is skipped, and the caller is told.
"""

import logging
from collections import Counter
from datetime import date, datetime, timezone

from ..models import AuditLog, Risk, VulnerabilityFinding, db
from ..models_spotlight import (
    INGEST_DISMISSED,
    INGEST_ELEVATED,
    INGEST_NEW,
    INGEST_TRIAGED,
    EXPLOIT_STATUS_LABELS,
    SpotlightElevation,
    SpotlightFinding,
    SpotlightHost,
)
from .scoring import suggest_scores, suggest_velocity

log = logging.getLogger(__name__)

# NIST CSF 2.0 subcategory for identified asset vulnerabilities. Pre-selected
# on the form so CSF Coverage reporting is populated by default rather than
# by whoever remembers to pick it.
DEFAULT_CSF = ("ID", "ID.RA", "ID.RA-01")

MAX_CVES_IN_SUMMARY = 25

# The last sentence of every generated threat description.
CLOSING_LINE = (
    "Unpatched software on a reachable host is the entry point an attacker "
    "uses first, because it needs no one to make a mistake. The flaw is "
    "already there."
)


def _utcnow():
    return datetime.now(timezone.utc)


def selected_findings(finding_ids):
    """Load staged findings by primary key, ordered by hostname, then CVE."""
    if not finding_ids:
        return []
    return (
        SpotlightFinding.query
        .filter(SpotlightFinding.id.in_(finding_ids))
        .order_by(SpotlightFinding.hostname, SpotlightFinding.cve_id)
        .all()
    )


def hosts_for(findings):
    aids = {f.aid for f in findings if f.aid}
    if not aids:
        return []
    return SpotlightHost.query.filter(SpotlightHost.aid.in_(aids)).all()


def build_proposal(findings):
    """Everything the elevation form needs, with no side effects.

    Returns a dict of suggested Risk field values plus the scoring rationale.
    Nothing is written; call `elevate` with the operator's edited form to
    actually create the risk.
    """
    findings = [f for f in findings if f is not None]
    if not findings:
        return {}

    hosts = hosts_for(findings)
    host_names = sorted({f.hostname or f.aid for f in findings if (f.hostname or f.aid)})
    cves = sorted({f.cve_id for f in findings if f.cve_id})
    likelihood, impact, rationale = suggest_scores(findings, hosts)

    multi = len(host_names) > 1
    if multi and len(cves) == 1:
        label = f"{cves[0]} ({len(host_names)} hosts)"
    elif multi:
        label = f"{len(cves)} CVEs across {len(host_names)} hosts"
    else:
        label = host_names[0] if host_names else "Unknown host"

    return {
        "scope_type": "hosts" if multi else "host",
        "scope_label": label,
        "host_names": host_names,
        "cves": cves,
        "findings": findings,
        "hosts": hosts,
        "suggested_likelihood": likelihood,
        "suggested_impact": impact,
        "suggestion_rationale": rationale,
        "risk_category": "Infrastructure",
        "asset_system": _asset_system(host_names),
        "threat_description": (
            _cve_threat_description(findings, host_names, hosts) if len(cves) == 1
            else _threat_description(findings, host_names, cves)),
        "vulnerability_detail": (
            _cve_vulnerability_detail(findings, hosts) if len(cves) == 1
            else _vulnerability_detail(findings)),
        "threat_intel_source": "CrowdStrike Falcon Spotlight",
        "assurance_source": "Vulnerability Scan",
        "control_type": "Preventive",
        "risk_velocity": suggest_velocity(findings),
        "treatment": "Mitigate",
        "status": "Open",
        "remediation_action": _remediation_action(findings),
        "date_identified": _earliest_found(findings),
        "evidence_links": _evidence_links(findings),
        "nist_csf_function": DEFAULT_CSF[0],
        "nist_csf_category": DEFAULT_CSF[1],
        "nist_csf_subcategory": DEFAULT_CSF[2],
    }


def _asset_system(host_names):
    if not host_names:
        return None
    if len(host_names) == 1:
        return host_names[0][:255]
    if len(host_names) <= 4:
        return ", ".join(host_names)[:255]
    return f"{', '.join(host_names[:3])} and {len(host_names) - 3} more hosts"[:255]


def _earliest_found(findings):
    dates = [f.date_found for f in findings if f.date_found]
    return min(dates) if dates else date.today()


def _threat_description(findings, host_names, cves):
    """Plain-language summary. Written to be read by someone non-technical."""
    open_count = len([f for f in findings if f.is_open])
    kev = [f.cve_id for f in findings if f.is_cisa_kev and f.cve_id]
    exposed = [f for f in findings if (f.exploit_status or 0) >= 90]
    oldest = max((f.days_open for f in findings if f.days_open is not None), default=None)

    if len(host_names) == 1:
        lead = (
            f"CrowdStrike Falcon Spotlight reports {open_count} open "
            f"vulnerability finding(s) on {host_names[0]}."
        )
    else:
        lead = (
            f"CrowdStrike Falcon Spotlight reports {open_count} open "
            f"vulnerability finding(s) covering {len(cves)} CVE(s) across "
            f"{len(host_names)} hosts."
        )

    parts = [lead]
    if kev:
        parts.append(
            f"{len(set(kev))} of these are listed in the CISA Known Exploited "
            f"Vulnerabilities catalog ({', '.join(sorted(set(kev))[:5])}"
            + (", and others" if len(set(kev)) > 5 else "")
            + "), meaning exploitation has been observed in the wild rather "
              "than theorized."
        )
    elif exposed:
        parts.append(
            f"{len(exposed)} finding(s) carry a CrowdStrike exploit status of "
            f"'Actively used'."
        )
    if oldest is not None:
        parts.append(f"The oldest finding in this group has been open {oldest} days.")

    parts.append(CLOSING_LINE)
    return " ".join(parts)


# -- one CVE: build the risk out of the CVE's own data -------------------------
def _long_date(value):
    if not value:
        return None
    d = value.date() if hasattr(value, "date") else value
    return f"{d:%B} {d.day}, {d.year}"


def _plural(count, word):
    return f"{count} {word}" + ("" if count == 1 else "s")


def _lead_finding(findings):
    """The record that speaks for the CVE: KEV first, then the highest score.

    Severity, ExPRT, and the description are CVE-level in Spotlight, so any
    row would do. Picking deliberately means a row with missing facets never
    ends up as the voice of the risk.
    """
    # A row with no CVE ID never speaks for the CVE. A host can carry one real
    # CVE plus a CVE-less Spotlight record; letting the latter lead put None
    # at the top of the write-up and 500'd the host page.
    return max(findings, key=lambda f: (bool(f.cve_id), bool(f.is_cisa_kev),
                                        f.cve_base_score or 0,
                                        bool(f.cve_description)))


def _products(findings, limit=None):
    seen = []
    for f in findings:
        for p in (f.product_name_version or "").split(", "):
            if p and p not in seen:
                seen.append(p)
    return seen[:limit] if limit else seen


def _host_types(findings, hosts):
    by_aid = {h.aid: h for h in hosts}
    counts = Counter()
    for aid in {f.aid for f in findings if f.aid}:
        host = by_aid.get(aid)
        if host and host.product_type_desc:
            counts[host.product_type_desc] += 1
    return counts


def _cve_threat_description(findings, host_names, hosts):
    """Plain-language summary for a single-CVE risk, built from the CVE itself.

    Written for someone non-technical: what is affected, how bad, whether
    anyone is actually using it, and how long we have carried it.
    """
    lead = _lead_finding(findings)
    cve = lead.cve_id
    open_count = len([f for f in findings if f.is_open])
    where = host_names[0] if len(host_names) == 1 else f"{len(host_names)} hosts"

    products = _products(findings, limit=3)
    if not products:
        what = "affected software"
    elif len(products) == 1:
        what = products[0]
    else:
        what = ", ".join(products[:-1]) + " and " + products[-1]
    sentence = f"{cve} affects {what} on {where}"
    types = _host_types(findings, hosts)
    if len(host_names) > 1 and types:
        sentence += " (" + ", ".join(
            _plural(n, t) for t, n in types.most_common()) + ")"
    parts = [sentence + f", with {_plural(open_count, 'open finding')} in "
                        f"CrowdStrike Falcon Spotlight."]

    rating = []
    if lead.severity_title:
        rating.append(f"rated {lead.severity_title}")
    if lead.cve_base_score:
        rating.append(f"CVSS {lead.cve_base_score}")
    if lead.exprt_title:
        rating.append(f"ExPRT.AI {lead.exprt_title}")
    if rating:
        parts.append("The CVE is " + ", ".join(rating) + ".")

    published = _long_date(lead.cve_published_date)
    if published:
        parts.append(f"It was published on {published}.")

    if lead.cve_description:
        parts.append(f"Published description: {lead.cve_description.strip()}")

    if any(f.is_cisa_kev for f in findings):
        kev = ("It is listed in the CISA Known Exploited Vulnerabilities catalog, "
               "meaning exploitation has been observed in the wild rather than theorized.")
        due = min((f.cisa_due_date for f in findings if f.cisa_due_date), default=None)
        if due:
            kev += f" CISA set {_long_date(due)} as the remediation deadline for federal agencies."
        parts.append(kev)
    else:
        status = max((f.exploit_status or 0 for f in findings), default=0)
        if status >= 30:
            label = EXPLOIT_STATUS_LABELS.get(status, lead.exploit_status_label)
            parts.append(f"CrowdStrike's exploit status for this CVE is '{label}'.")

    oldest = max((f.days_open for f in findings if f.days_open is not None), default=None)
    if oldest is not None:
        parts.append(f"The longest-affected host has carried it for {oldest} days.")

    parts.append(CLOSING_LINE)
    return " ".join(parts)


def _cve_vulnerability_detail(findings, hosts, host_limit=MAX_CVES_IN_SUMMARY):
    """The technical evidence block for a single-CVE risk."""
    lead = _lead_finding(findings)
    lines = [lead.cve_id]

    score = []
    if lead.cve_base_score:
        score.append(f"CVSS {lead.cve_base_score}")
    if lead.severity_title:
        score.append(lead.severity_title)
    if score:
        lines.append(" | ".join(score))
    if lead.cve_vector:
        lines.append(f"Vector: {lead.cve_vector}")
    if lead.exprt_title:
        lines.append(f"ExPRT.AI rating: {lead.exprt_title}")
    status = max((f.exploit_status for f in findings if f.exploit_status is not None),
                 default=None)
    if status is not None:
        lines.append("Exploit status: " + EXPLOIT_STATUS_LABELS.get(status, "Unknown"))
    if any(f.is_cisa_kev for f in findings):
        due = min((f.cisa_due_date for f in findings if f.cisa_due_date), default=None)
        lines.append("CISA KEV: Yes" + (f", federal due date {due.isoformat()}" if due else ""))
    else:
        lines.append("CISA KEV: No")
    if lead.cve_published_date:
        lines.append(f"Published: {lead.cve_published_date.date().isoformat()}")

    products = _products(findings)
    if products:
        lines.append("")
        lines.append("Affected software:")
        lines.extend(f"- {p}" for p in products[:15])
        if len(products) > 15:
            lines.append(f"- ... and {len(products) - 15} more")

    by_aid = {h.aid: h for h in hosts}
    ordered = sorted(findings, key=lambda f: f.days_open or 0, reverse=True)
    lines.append("")
    lines.append(f"Affected hosts ({len({f.aid or f.hostname for f in findings})}):")
    seen = set()
    shown = 0
    for f in ordered:
        key = f.aid or f.hostname
        if key in seen:
            continue
        seen.add(key)
        if shown >= host_limit:
            continue
        host = by_aid.get(f.aid)
        bits = [f.hostname or f.aid or "Unknown host"]
        if host and host.product_type_desc:
            bits.append(host.product_type_desc)
        if f.days_open is not None:
            bits.append(f"open {f.days_open} days")
        lines.append("- " + " | ".join(bits))
        shown += 1
    if len(seen) > shown:
        lines.append(f"- ... and {len(seen) - shown} further host(s); "
                     f"the full list is on the linked findings.")

    lines.append("")
    lines.append("Source: CrowdStrike Falcon Spotlight, "
                 "/spotlight/combined/vulnerabilities/v1.")
    return "\n".join(lines)


def _vulnerability_detail(findings):
    """One line per CVE, worst-first. This is the technical evidence block."""
    by_cve = {}
    for f in findings:
        if not f.cve_id:
            continue
        current = by_cve.get(f.cve_id)
        if current is None or (f.cve_base_score or 0) > (current.cve_base_score or 0):
            by_cve[f.cve_id] = f

    ordered = sorted(
        by_cve.values(),
        key=lambda f: (f.cve_base_score or 0, f.is_cisa_kev),
        reverse=True,
    )
    lines = []
    for f in ordered[:MAX_CVES_IN_SUMMARY]:
        bits = [f.cve_id]
        if f.cve_base_score:
            bits.append(f"CVSS {f.cve_base_score}")
        if f.cve_severity:
            bits.append(f.severity_title)
        if f.exprt_rating:
            bits.append(f"ExPRT {f.exprt_title}")
        if f.is_cisa_kev:
            bits.append("CISA KEV")
        if f.product_name_version:
            bits.append(f.product_name_version)
        lines.append(" | ".join(str(b) for b in bits))

    if len(ordered) > MAX_CVES_IN_SUMMARY:
        lines.append(f"... and {len(ordered) - MAX_CVES_IN_SUMMARY} further CVE(s); "
                     f"the full list is on the linked findings.")
    lines.append("")
    lines.append("Source: CrowdStrike Falcon Spotlight, "
                 "/spotlight/combined/vulnerabilities/v1.")
    return "\n".join(lines)


def _remediation_action(findings):
    titles = []
    for f in findings:
        if f.remediation_title and f.remediation_title not in titles:
            titles.append(f.remediation_title)
    if not titles:
        return "Apply vendor patches for the CVEs listed in the vulnerability detail."
    body = "\n".join(f"- {t}" for t in titles[:15])
    if len(titles) > 15:
        body += f"\n- ... and {len(titles) - 15} further remediation item(s)."
    return "Apply the remediations Spotlight identifies:\n" + body


def _evidence_links(findings):
    links = []
    for f in findings:
        if f.remediation_link and f.remediation_link not in links:
            links.append(f.remediation_link)
    links.append("CrowdStrike Falcon console > Exposure Management > Vulnerabilities")
    return "\n".join(links[:10])


# -- the write path -----------------------------------------------------------
def elevate(findings, form, user, next_risk_id):
    """Create a Risk from staged findings and copy the findings onto it.

    `form` is the submitted elevation form -- the operator's numbers win over
    the suggestions every time. `next_risk_id` is passed in rather than
    computed here so the existing `_next_risk_id()` in risk_routes stays the
    single place risk IDs are minted.

    Returns (risk, elevation, skipped) where `skipped` lists findings that
    were already elevated and were left alone.
    """
    eligible = [f for f in findings if not f.elevation_id]
    skipped = [f for f in findings if f.elevation_id]
    if not eligible:
        return None, None, skipped

    proposal = build_proposal(eligible)

    risk = Risk(risk_id=next_risk_id, created_by_id=user.id)
    _apply_form(risk, form, proposal)
    db.session.add(risk)
    db.session.flush()  # need risk.id

    host_names = proposal["host_names"]
    cves = proposal["cves"]
    elevation = SpotlightElevation(
        risk_id=risk.id,
        risk_ref=risk.risk_id,
        scope_type=proposal["scope_type"],
        scope_label=(form.get("scope_label") or proposal["scope_label"])[:500],
        scope_hosts=", ".join(host_names)[:4000],
        scope_aids=", ".join(sorted({f.aid for f in eligible if f.aid}))[:4000],
        host_count=len(host_names),
        finding_count=len(eligible),
        cve_list=", ".join(cves)[:4000],
        suggested_likelihood=proposal["suggested_likelihood"],
        suggested_impact=proposal["suggested_impact"],
        suggestion_rationale=proposal["suggestion_rationale"],
        created_by_id=user.id,
    )
    db.session.add(elevation)
    db.session.flush()

    # Copy into the register's own findings table -- one row per staged
    # finding, so the existing counts and exports see real data.
    for staged in eligible:
        copied = VulnerabilityFinding(
            risk_id=risk.id,
            cve_id=staged.cve_id,
            severity=staged.severity_title,
            expert_rating=staged.exprt_title,
            vulnerable_product=_product_label(staged),
            remediation=staged.remediation_title or staged.remediation_action,
            date_found=staged.date_found,
            status="Open" if staged.is_open else "Remediated",
        )
        db.session.add(copied)
        db.session.flush()

        staged.elevation_id = elevation.id
        staged.risk_id = risk.id
        staged.vuln_finding_id = copied.id
        staged.ingest_state = INGEST_ELEVATED

    db.session.flush()
    log.info("Elevated %s finding(s) on %s host(s) to %s",
             len(eligible), len(host_names), risk.risk_id)
    return risk, elevation, skipped


def _product_label(staged):
    """Hostname-qualified product, because a risk can span several hosts.

    On a multi-host risk, "OpenSSL 1.1.1k" repeated eleven times tells the
    reader nothing. "web03 | OpenSSL 1.1.1k" tells them where to go.
    """
    product = staged.product_name_version or "Unspecified product"
    host = staged.hostname or staged.aid
    if host:
        return f"{host} | {product}"[:255]
    return product[:255]


def _apply_form(risk, form, proposal, source="CrowdStrike Spotlight"):
    """Map the elevation form onto a Risk. Operator input wins; proposal fills gaps.

    `source` names the ingest in the provenance note. The Splashtop ingest
    shares this mapping, so both write risks the same way.
    """

    def text(key, fallback=None):
        value = (form.get(key) or "").strip()
        return value or fallback

    def score(key, fallback=None):
        raw = (form.get(key) or "").strip()
        if raw.isdigit() and int(raw) in range(1, 6):
            return int(raw)
        return fallback if fallback in range(1, 6) else None

    risk.risk_category = text("risk_category", proposal["risk_category"])
    risk.asset_system = text("asset_system", proposal["asset_system"])
    risk.business_process = text("business_process")
    risk.threat_description = text("threat_description", proposal["threat_description"])
    risk.vulnerability_detail = text("vulnerability_detail", proposal["vulnerability_detail"])
    risk.threat_actor_type = text("threat_actor_type")
    risk.attack_vector = text("attack_vector")
    risk.threat_intel_source = text("threat_intel_source", proposal["threat_intel_source"])

    risk.likelihood = score("likelihood", proposal["suggested_likelihood"])
    risk.impact = score("impact", proposal["suggested_impact"])

    risk.existing_controls = text("existing_controls")
    risk.control_type = text("control_type", proposal["control_type"])
    risk.control_effectiveness = score("control_effectiveness")
    risk.assurance_source = text("assurance_source", proposal["assurance_source"])
    risk.risk_velocity = text("risk_velocity", proposal["risk_velocity"])
    risk.detection_capability = text("detection_capability")

    risk.risk_owner = text("risk_owner")
    risk.escalation_path = text("escalation_path")

    risk.treatment = text("treatment", proposal["treatment"])
    risk.remediation_action = text("remediation_action", proposal["remediation_action"])
    risk.action_owner = text("action_owner")

    due = (form.get("due_date") or "").strip()
    if due:
        try:
            risk.due_date = date.fromisoformat(due)
        except ValueError:
            risk.due_date = None

    from app.routes.risk_routes import STATUSES
    status = text("status", proposal["status"])
    risk.status = status if status in STATUSES else proposal["status"]
    risk.date_identified = proposal["date_identified"]
    risk.review_frequency = text("review_frequency", "Monthly")
    risk.board_reporting_flag = form.get("board_reporting_flag") in ("on", "true", "1", "yes")
    risk.evidence_links = text("evidence_links", proposal["evidence_links"])

    note = text("notes_history")
    provenance = (
        f"Elevated from {source} ingest on "
        f"{date.today().isoformat()}. Suggested likelihood "
        f"{proposal['suggested_likelihood']} / impact "
        f"{proposal['suggested_impact']}; rationale:\n"
        f"{proposal['suggestion_rationale']}"
    )
    risk.notes_history = f"{note}\n\n{provenance}" if note else provenance

    risk.nist_csf_function = text("nist_csf_function", proposal["nist_csf_function"])
    risk.nist_csf_category = text("nist_csf_category", proposal["nist_csf_category"])
    risk.nist_csf_subcategory = text("nist_csf_subcategory", proposal["nist_csf_subcategory"])
    risk.updated_at = _utcnow()


# -- undoing an elevation -----------------------------------------------------
def release_findings(query, risk_ref=None):
    """Return staged findings to the queue when their risk link goes away.

    Called when a risk is deleted, or when one vulnerability row is removed
    from a risk. Without it, the staged rows stay Elevated with no risk
    behind them: out of the queue, and refused by reopen, delete, and
    elevate alike. That is a CVE nobody is tracking, presented as handled.

    `query` is a SpotlightFinding query. The rows go back to New, with a
    note saying where they came from. SpotlightElevation is left as it is;
    it is the record that the elevation happened.

    Returns the number of rows released.
    """
    note = (f"Returned to the queue on {date.today().isoformat()}: "
            f"its link to risk {risk_ref or '(unknown)'} was removed.")
    return query.update({
        "ingest_state": INGEST_NEW,
        "elevation_id": None,
        "risk_id": None,
        "vuln_finding_id": None,
        "triage_note": note,
    }, synchronize_session=False)


# -- triage without elevation -------------------------------------------------
def set_state(findings, state, user, reason=None):
    """Mark findings Triaged or Dismissed without creating a risk.

    Dismissal is a decision, so it records who and why. A queue where things
    disappear with no reason attached is a queue nobody trusts.
    """
    if state not in (INGEST_TRIAGED, INGEST_DISMISSED):
        raise ValueError(f"Cannot set ingest state to {state!r} here.")
    changed = 0
    for finding in findings:
        if finding.elevation_id:
            continue  # already a risk; leave it alone
        finding.ingest_state = state
        if state == INGEST_DISMISSED:
            finding.dismissed_reason = reason
            finding.dismissed_at = _utcnow()
            finding.dismissed_by_id = user.id
        else:
            finding.dismissed_reason = None
            finding.dismissed_at = None
            finding.dismissed_by_id = None
        if reason and state == INGEST_TRIAGED:
            finding.triage_note = reason
        changed += 1
    return changed


def sync_elevated_statuses():
    """Push Spotlight remediation status onto the copied register findings.

    Only ever flips a copied VulnerabilityFinding to Remediated when
    Spotlight says the finding closed. It does not touch severity, rating,
    or dates -- an operator may have corrected those by hand, and a sync job
    overwriting a human correction is exactly the kind of quiet damage that
    erodes trust in the register. Reopens are reopen_elevated()'s job.

    Expired is deliberately not here. Spotlight marks a finding expired when
    the host is deleted or has been offline 45 days; nobody verified a fix,
    so the register does not claim one. See note_expired_elevated().

    Each flip is written to the risk's audit log, so "when did this become
    Remediated, and who said so?" has an answer.

    Returns the number of rows updated.
    """
    staged = (
        SpotlightFinding.query
        .filter(SpotlightFinding.vuln_finding_id.isnot(None))
        .filter(SpotlightFinding.spotlight_status == "closed")
        .all()
    )
    updated = 0
    for finding in staged:
        copied = db.session.get(VulnerabilityFinding, finding.vuln_finding_id)
        if copied is None:
            continue  # the risk was deleted; nothing to update
        if copied.status != "Remediated":
            _audit(copied, copied.status, "Remediated",
                   "Spotlight no longer reports it open on "
                   f"{finding.hostname or finding.aid}")
            copied.status = "Remediated"
            updated += 1
    if updated:
        db.session.commit()
        log.info("Marked %s elevated finding(s) Remediated from Spotlight status", updated)
    return updated


def _audit(copied, old, new, why):
    """One audit row on the copy's risk. user_id is empty: the sync did it."""
    db.session.add(AuditLog(
        risk_id=copied.risk_id, user_id=None, action="updated",
        field_name=f"Vulnerability {copied.cve_id} status",
        old_value=old, new_value=f"{new} ({why})"[:2000],
    ))


def reopen_elevated(finding_ids):
    """Set risk copies back to Open for findings Spotlight reports open again.

    finding_ids are staged findings that this sync saw go from closed (or
    expired) to open. A copy left Remediated would tell the risk owner the
    CVE is fixed while it sits on the host again, and the queue would not
    show it either, because the finding is marked elevated. Only a copy
    that says Remediated is changed. Returns the number set back to Open.
    """
    updated = 0
    for fid in finding_ids:
        finding = db.session.get(SpotlightFinding, fid)
        if finding is None or finding.vuln_finding_id is None:
            continue
        copied = db.session.get(VulnerabilityFinding, finding.vuln_finding_id)
        if copied is None or copied.status != "Remediated":
            continue
        _audit(copied, "Remediated", "Open",
               f"Spotlight reports it open again on {finding.hostname or finding.aid}")
        copied.status = "Open"
        updated += 1
    if updated:
        db.session.commit()
    return updated


def note_expired_elevated(finding_ids):
    """Record on each risk that a copied finding's host went away.

    The copy stays Open. Spotlight stopped reporting it because the host
    was deleted or has been offline 45 days, not because anyone confirmed
    a fix. The risk owner decides: mark it Remediated if the host is
    retired, or chase the machine down if it is not. Returns rows noted.
    """
    noted = 0
    for fid in finding_ids:
        finding = db.session.get(SpotlightFinding, fid)
        if finding is None or finding.vuln_finding_id is None:
            continue
        copied = db.session.get(VulnerabilityFinding, finding.vuln_finding_id)
        if copied is None or copied.status == "Remediated":
            continue
        _audit(copied, copied.status, copied.status,
               f"left as is: Spotlight marked it expired on "
               f"{finding.hostname or finding.aid}, meaning the host was "
               "deleted or offline 45 days, not that it was patched")
        noted += 1
    if noted:
        db.session.commit()
    return noted
