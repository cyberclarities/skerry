"""Raise a risk from Jamf posture findings.

Same contract as the Spotlight and Splashtop elevations: a person submits
the pre-filled form and the risk is created. A finding already on a risk
is skipped. Unlike those two, nothing is copied into VulnerabilityFinding.
These are not CVEs, and Falcon already reports the CVEs on these Macs.
The Macs and what each failed go into the risk's text, and each finding
remembers the risk it went to.

The suggested scores are a starting point for a person to change, not a
measurement. The rationale says how they were reached.
"""

import logging
from datetime import date, datetime, timezone

from ..models import Risk, db
from ..models_jamf import (
    CHECK_FILEVAULT,
    CHECK_OS,
    CHECK_STALE,
    CHECKS,
    INGEST_DISMISSED,
    INGEST_ELEVATED,
    INGEST_NEW,
    INGEST_TRIAGED,
    JamfComputer,
    JamfElevation,
    JamfFinding,
)
from ..spotlight.elevate import _apply_form

log = logging.getLogger(__name__)

SOURCE = "Jamf Pro"
MAX_IN_DETAIL = 50

REMEDIATION = {
    CHECK_OS: ("Update the listed Macs to the approved macOS release, using a Jamf "
               "software update plan or managed update. A Mac that cannot run an "
               "approved release needs replacing or an accepted exception."),
    CHECK_STALE: ("Find each listed Mac and its user. Get it back on the network and "
                  "checking in, or confirm it is retired or lost and remove it from "
                  "Jamf. A lost Mac with company data is its own incident."),
    CHECK_FILEVAULT: ("Turn on FileVault for the listed Macs with a Jamf configuration "
                      "profile that escrows the recovery key, and confirm each "
                      "reports encrypted on the next inventory."),
}

THREAT = {
    CHECK_OS: ("Macs running macOS outside the approved N / N-1 releases miss Apple "
               "security fixes, and an unsupported major release gets none at all."),
    CHECK_STALE: ("Macs that have not checked in with Jamf are not receiving updates, "
                  "configuration, or policy. Their state is unknown, and they may be "
                  "lost, stolen, or retired without being recorded."),
    CHECK_FILEVAULT: ("Macs without FileVault leave data at rest readable to anyone who "
                      "has the device. A lost or stolen laptop becomes a data breach."),
}

# Starting likelihood / impact per check. Impact assumes company data on the
# Mac; the person on the form knows whether that holds.
BASE_SCORES = {
    CHECK_OS: (3, 3, "Outdated OS: a known-fix gap, exploited only if reachable."),
    CHECK_STALE: (3, 3, "Unmanaged Mac: state unknown, no updates or policy reach it."),
    CHECK_FILEVAULT: (2, 4, "No disk encryption: low odds of loss on any one day, "
                            "high cost when a laptop goes missing."),
}


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def selected(ids):
    if not ids:
        return []
    return (JamfFinding.query.join(JamfComputer)
            .filter(JamfFinding.id.in_(ids))
            .order_by(JamfFinding.check_key, JamfComputer.name)
            .all())


def _checks(rows):
    return sorted({r.check_key for r in rows}, key=list(CHECKS).index)


def _label(rows):
    computers = {r.computer_id for r in rows}
    names = " and ".join(CHECKS[c][0] for c in _checks(rows))
    if len(computers) == 1:
        return f"{rows[0].computer.name or 'One Mac'}: {names}"[:500]
    return f"{len(computers)} Macs: {names}"[:500]


def suggest_scores(rows, fleet_size):
    """(likelihood, impact, rationale). The worst check sets the floor; a
    problem reaching a large share of the fleet raises likelihood by one."""
    checks = _checks(rows)
    likelihood = max(BASE_SCORES[c][0] for c in checks)
    impact = max(BASE_SCORES[c][1] for c in checks)
    lines = [f"- {CHECKS[c][0]}: starts at L{BASE_SCORES[c][0]} x I{BASE_SCORES[c][1]}. "
             f"{BASE_SCORES[c][2]}" for c in checks]
    affected = len({r.computer_id for r in rows})
    if fleet_size and affected / fleet_size >= 0.10 and likelihood < 5:
        likelihood += 1
        lines.append(f"- {affected} of {fleet_size} Macs affected (10% or more): "
                     f"likelihood raised by one.")
    else:
        lines.append(f"- {affected} of {fleet_size or 'an unknown number of'} Macs affected.")
    lines.append("These are starting points. Change them to fit what the Macs hold "
                 "and who uses them.")
    return likelihood, impact, "\n".join(lines)


def build_proposal(rows):
    rows = [r for r in rows if r is not None]
    if not rows:
        return {}
    checks = _checks(rows)
    fleet = JamfComputer.query.filter_by(present=True).count()
    likelihood, impact, rationale = suggest_scores(rows, fleet)
    found = [r.first_seen_at.date() for r in rows if r.first_seen_at]
    csf = CHECKS[checks[0]][1]
    affected = len({r.computer_id for r in rows})
    return {
        "scope_label": _label(rows),
        "cves": [],
        "host_names": sorted({r.computer.name or r.computer.serial_number or "?"
                              for r in rows}),
        "suggested_likelihood": likelihood,
        "suggested_impact": impact,
        "suggestion_rationale": rationale,
        "risk_category": "Infrastructure",
        "asset_system": f"Jamf-managed Macs ({affected} affected)"[:255],
        "threat_description": " ".join(THREAT[c] for c in checks),
        "vulnerability_detail": _detail(rows),
        "threat_intel_source": SOURCE,
        "assurance_source": "Self-Assessment",  # one of ASSURANCE_SOURCES; Jamf is our own tooling
        "control_type": "Preventive",
        "risk_velocity": "Moderate",
        "treatment": "Mitigate",
        "status": "Open",
        "remediation_action": "\n\n".join(REMEDIATION[c] for c in checks),
        "date_identified": min(found) if found else date.today(),
        "evidence_links": "Jamf Pro > Computers > Inventory (and Skerry > Jamf Posture)",
        "nist_csf_function": csf[0],
        "nist_csf_category": csf[1],
        "nist_csf_subcategory": csf[2],
    }


def _detail(rows):
    lines = []
    for r in rows[:MAX_IN_DETAIL]:
        c = r.computer
        bits = [c.name or "(no name)", c.serial_number or "no serial", r.detail or r.check_label]
        if c.username:
            bits.append(f"user {c.username}")
        lines.append("- " + " | ".join(bits))
    if len(rows) > MAX_IN_DETAIL:
        lines.append(f"- ... and {len(rows) - MAX_IN_DETAIL} more. See Jamf Posture.")
    return "\n".join(lines)


def elevate(rows, form, user, next_risk_id):
    """Create the Risk and link the findings to it. Returns (risk, elevation, skipped)."""
    eligible = [r for r in rows if not r.elevation_id]
    skipped = [r for r in rows if r.elevation_id]
    if not eligible:
        return None, None, skipped

    proposal = build_proposal(eligible)
    risk = Risk(risk_id=next_risk_id, created_by_id=user.id)
    _apply_form(risk, form, proposal, source=SOURCE)
    db.session.add(risk)
    db.session.flush()

    names = proposal["host_names"]
    elevation = JamfElevation(
        risk_id=risk.id, risk_ref=risk.risk_id,
        scope_label=(form.get("scope_label") or proposal["scope_label"])[:500],
        checks=",".join(_checks(eligible))[:200],
        computer_count=len(names),
        computer_list=", ".join(names)[:4000],
        created_by_id=user.id,
    )
    db.session.add(elevation)
    db.session.flush()
    for r in eligible:
        r.elevation_id = elevation.id
        r.risk_id = risk.id
        r.ingest_state = INGEST_ELEVATED
    db.session.flush()
    log.info("Raised %s from %s Jamf finding(s)", risk.risk_id, len(eligible))
    return risk, elevation, skipped


def release(query, risk_ref=None):
    """Return findings to the queue when their risk goes away."""
    note = (f"Returned to the queue on {date.today().isoformat()}: its link to risk "
            f"{risk_ref or '(unknown)'} was removed.")
    return query.update({
        "ingest_state": INGEST_NEW, "elevation_id": None, "risk_id": None,
        "triage_note": note,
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
            r.dismissed_at = _now()
            r.dismissed_by_id = user.id
        else:
            r.dismissed_reason = r.dismissed_at = r.dismissed_by_id = None
            if reason and state == INGEST_TRIAGED:
                r.triage_note = reason
        changed += 1
    return changed
