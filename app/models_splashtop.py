"""Splashtop AEM vulnerability ingest models.

Additive, same as the Spotlight tables: `db.create_all()` creates these on
the next boot and touches nothing that already exists. Same two constraints
apply, for the same reasons (see models_spotlight.py):

1. `risk_id` and `vuln_finding_id` are plain indexed integers, not foreign
   keys to `risks` or `vulnerability_findings`.
2. Elevation *copies* into an ordinary `VulnerabilityFinding` row. The
   staging row remembers what it became.

One difference matters, and it shapes everything below. Splashtop's Open API
reports vulnerabilities **per team, per CVE** -- one row for CVE-2025-1234
with a count of affected computers. It does not say which computers. So a
Splashtop row is a CVE across the estate, not a CVE on a host, and nothing
here pretends otherwise. There is no host table because the API gives us no
hosts to put in it.
"""

from datetime import datetime, timezone

from .models import db
from .models_spotlight import (  # noqa: F401
    INGEST_DISMISSED,
    INGEST_ELEVATED,
    INGEST_NEW,
    INGEST_STATES,
    INGEST_TRIAGED,
)


def _utcnow():
    return datetime.now(timezone.utc)


# Our reading of Splashtop's state, not a field Splashtop sends. A CVE is
# open while Splashtop lists it with at least one affected computer. It is
# closed when the count drops to zero, or when a complete pull stops
# returning it.
STATE_OPEN = "open"
STATE_CLOSED = "closed"


class SplashtopVulnerability(db.Model):
    """One CVE as Splashtop reports it for the team. Keyed on the CVE id."""

    __tablename__ = "splashtop_vulnerabilities"

    id = db.Column(db.Integer, primary_key=True)
    cve_id = db.Column(db.String(50), unique=True, nullable=False, index=True)
    splashtop_id = db.Column(db.Integer, index=True)   # Splashtop's team-CVE id

    # -- As Splashtop reports it ----------------------------------------------
    cvss = db.Column(db.Float)
    cvss_level = db.Column(db.String(20))              # critical | high | medium | low
    risk_level = db.Column(db.String(20))              # Splashtop's own rating
    in_cisa_kev = db.Column(db.Boolean, default=False)
    published_on = db.Column(db.Date)
    computers_count = db.Column(db.Integer, default=0)
    ai_summary = db.Column(db.Text)
    remediation_status = db.Column(db.String(50))
    remediation_deadline = db.Column(db.Date)
    remediation_days_remaining = db.Column(db.Integer)

    # -- Our lifecycle ---------------------------------------------------------
    state = db.Column(db.String(20), default=STATE_OPEN, index=True)
    first_seen_at = db.Column(db.DateTime, default=_utcnow)  # first sync that saw it
    last_seen_at = db.Column(db.DateTime, default=_utcnow, index=True)
    closed_at = db.Column(db.DateTime)
    peak_computers = db.Column(db.Integer, default=0)

    ingest_state = db.Column(db.String(20), default=INGEST_NEW, index=True)
    triage_note = db.Column(db.Text)
    dismissed_reason = db.Column(db.Text)
    dismissed_at = db.Column(db.DateTime)
    dismissed_by_id = db.Column(db.Integer, db.ForeignKey("users.id"))

    # -- Provenance after elevation (plain ints, see module docstring) --------
    elevation_id = db.Column(db.Integer, db.ForeignKey("splashtop_elevations.id"), index=True)
    risk_id = db.Column(db.Integer, index=True)
    vuln_finding_id = db.Column(db.Integer, index=True)

    ingest_count = db.Column(db.Integer, default=0)
    raw_payload = db.deferred(db.Column(db.Text))

    dismissed_by = db.relationship("User", foreign_keys=[dismissed_by_id])

    @property
    def is_open(self):
        return self.state == STATE_OPEN

    @property
    def severity_title(self):
        return (self.cvss_level or "").capitalize() or None

    @property
    def risk_level_title(self):
        return (self.risk_level or "").replace("_", " ").capitalize() or None

    @property
    def remediation_status_label(self):
        return (self.remediation_status or "").replace("_", " ").capitalize() or None

    @property
    def date_found(self):
        """When Skerry first saw it -- not when Splashtop did. The API does
        not say when a CVE first appeared on the team, so this understates
        age for anything already present on the first sync."""
        return self.first_seen_at.date() if self.first_seen_at else None

    def __repr__(self):
        return f"<SplashtopVulnerability {self.cve_id} ({self.computers_count} computers)>"


class SplashtopElevation(db.Model):
    """An operator promoting one or more Splashtop CVEs into a Risk."""

    __tablename__ = "splashtop_elevations"

    id = db.Column(db.Integer, primary_key=True)
    risk_id = db.Column(db.Integer, index=True)
    risk_ref = db.Column(db.String(20))
    scope_label = db.Column(db.String(500))
    cve_list = db.Column(db.Text)
    cve_count = db.Column(db.Integer, default=0)
    computers_max = db.Column(db.Integer, default=0)

    suggested_likelihood = db.Column(db.Integer)
    suggested_impact = db.Column(db.Integer)
    suggestion_rationale = db.Column(db.Text)

    created_at = db.Column(db.DateTime, default=_utcnow)
    created_by_id = db.Column(db.Integer, db.ForeignKey("users.id"))

    vulnerabilities = db.relationship("SplashtopVulnerability", backref="elevation",
                                      lazy="dynamic")
    created_by = db.relationship("User", foreign_keys=[created_by_id])

    @property
    def risk(self):
        if not self.risk_id:
            return None
        from .models import Risk
        return db.session.get(Risk, self.risk_id)


class SplashtopSyncRun(db.Model):
    """One pull from the Splashtop Open API."""

    __tablename__ = "splashtop_sync_runs"

    id = db.Column(db.Integer, primary_key=True)
    trigger = db.Column(db.String(20), default="scheduled")
    status = db.Column(db.String(20), default="running", index=True)
    team_id = db.Column(db.String(50))

    started_at = db.Column(db.DateTime, default=_utcnow, index=True)
    finished_at = db.Column(db.DateTime)

    pages_fetched = db.Column(db.Integer, default=0)
    records_fetched = db.Column(db.Integer, default=0)
    created = db.Column(db.Integer, default=0)
    updated = db.Column(db.Integer, default=0)
    closed = db.Column(db.Integer, default=0)
    reopened = db.Column(db.Integer, default=0)
    below_severity = db.Column(db.Integer, default=0)
    parse_errors = db.Column(db.Integer, default=0)

    error_message = db.Column(db.Text)
    run_by_id = db.Column(db.Integer, db.ForeignKey("users.id"))
    run_by = db.relationship("User", foreign_keys=[run_by_id])

    @property
    def duration_seconds(self):
        if not self.finished_at:
            return None
        return round((self.finished_at - self.started_at).total_seconds(), 1)
