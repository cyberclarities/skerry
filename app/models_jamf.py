"""Jamf Pro device posture models.

Additive, like the Spotlight and Splashtop tables: `db.create_all()` makes
these on the next boot and changes nothing that already exists. `risk_id`
is a plain indexed integer for the same reason it is there (see
models_spotlight.py): a risk can be deleted without the queue failing.

Jamf is not a vulnerability source here. Falcon reports the CVEs on these
Macs. Jamf answers a different question: is each Mac encrypted, on a macOS
release we accept, and still checking in? So there are three tables that
matter:

  * `JamfComputer`: the latest inventory for each Mac, as Jamf reports it.
  * `JamfFinding`: one row per Mac per failed check. This is the queue.
    It is worked out from the computer rows and the baseline, so changing
    the baseline re-runs the checks without a new pull.
  * `JamfPostureDay`: one row per day of counts, for the trend.

Nothing here writes to a risk's control test result. A person records that;
Jamf supplies the evidence.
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


# The three checks. Key -> (label, NIST CSF 2.0 subcategory it evidences).
CHECK_OS = "os_baseline"
CHECK_STALE = "check_in"
CHECK_FILEVAULT = "filevault"
CHECKS = {
    CHECK_OS: ("macOS outside the N / N-1 baseline", ("PR", "PR.PS", "PR.PS-02")),
    CHECK_STALE: ("No check-in", ("ID", "ID.AM", "ID.AM-01")),
    CHECK_FILEVAULT: ("FileVault off", ("PR", "PR.DS", "PR.DS-01")),
}

STATE_OPEN = "open"
STATE_CLOSED = "closed"


class JamfComputer(db.Model):
    """One Mac as Jamf last reported it. Keyed on Jamf's computer id."""

    __tablename__ = "jamf_computers"

    id = db.Column(db.Integer, primary_key=True)
    jamf_id = db.Column(db.String(50), unique=True, nullable=False, index=True)
    udid = db.Column(db.String(100))
    name = db.Column(db.String(255), index=True)
    serial_number = db.Column(db.String(100), index=True)
    model = db.Column(db.String(255))
    username = db.Column(db.String(255))
    managed = db.Column(db.Boolean)

    os_version = db.Column(db.String(50))
    os_build = db.Column(db.String(50))
    os_rsr = db.Column(db.String(50))          # Rapid Security Response, e.g. "(a)"
    filevault_enabled = db.Column(db.Boolean)  # None: Jamf did not say

    last_contact_at = db.Column(db.DateTime)   # Jamf's lastContactTime, naive UTC
    last_enrolled_at = db.Column(db.DateTime)

    # Ours. `present` is False once a complete pull stops returning the Mac.
    present = db.Column(db.Boolean, default=True, index=True)
    first_seen_at = db.Column(db.DateTime, default=_utcnow)
    last_seen_at = db.Column(db.DateTime, default=_utcnow)
    raw_payload = db.deferred(db.Column(db.Text))

    findings = db.relationship("JamfFinding", backref="computer", lazy="dynamic",
                               cascade="all, delete-orphan")

    @property
    def os_label(self):
        if not self.os_version:
            return None
        return f"{self.os_version} {self.os_rsr}".strip() if self.os_rsr else self.os_version

    def __repr__(self):
        return f"<JamfComputer {self.name} ({self.os_version})>"


class JamfFinding(db.Model):
    """One Mac failing one check. Reopens on the same row if it fails again."""

    __tablename__ = "jamf_findings"
    __table_args__ = (db.UniqueConstraint("computer_id", "check_key", name="uq_jamf_finding"),)

    id = db.Column(db.Integer, primary_key=True)
    computer_id = db.Column(db.Integer, db.ForeignKey("jamf_computers.id"),
                            nullable=False, index=True)
    check_key = db.Column(db.String(30), nullable=False, index=True)
    detail = db.Column(db.String(500))

    state = db.Column(db.String(20), default=STATE_OPEN, index=True)
    first_seen_at = db.Column(db.DateTime, default=_utcnow)
    last_seen_at = db.Column(db.DateTime, default=_utcnow)
    closed_at = db.Column(db.DateTime)

    ingest_state = db.Column(db.String(20), default=INGEST_NEW, index=True)
    triage_note = db.Column(db.Text)
    dismissed_reason = db.Column(db.Text)
    dismissed_at = db.Column(db.DateTime)
    dismissed_by_id = db.Column(db.Integer, db.ForeignKey("users.id"))

    elevation_id = db.Column(db.Integer, db.ForeignKey("jamf_elevations.id"), index=True)
    risk_id = db.Column(db.Integer, index=True)

    dismissed_by = db.relationship("User", foreign_keys=[dismissed_by_id])

    @property
    def is_open(self):
        return self.state == STATE_OPEN

    @property
    def check_label(self):
        return CHECKS.get(self.check_key, (self.check_key,))[0]


class JamfElevation(db.Model):
    """An operator raising a risk from one or more Jamf findings."""

    __tablename__ = "jamf_elevations"

    id = db.Column(db.Integer, primary_key=True)
    risk_id = db.Column(db.Integer, index=True)
    risk_ref = db.Column(db.String(20))
    scope_label = db.Column(db.String(500))
    checks = db.Column(db.String(200))
    computer_count = db.Column(db.Integer, default=0)
    computer_list = db.Column(db.Text)

    created_at = db.Column(db.DateTime, default=_utcnow)
    created_by_id = db.Column(db.Integer, db.ForeignKey("users.id"))

    findings = db.relationship("JamfFinding", backref="elevation", lazy="dynamic")
    created_by = db.relationship("User", foreign_keys=[created_by_id])

    @property
    def risk(self):
        if not self.risk_id:
            return None
        from .models import Risk
        return db.session.get(Risk, self.risk_id)

    def open_count(self):
        return self.findings.filter(JamfFinding.state == STATE_OPEN).count()


class JamfSyncRun(db.Model):
    """One pull from the Jamf Pro API."""

    __tablename__ = "jamf_sync_runs"

    id = db.Column(db.Integer, primary_key=True)
    trigger = db.Column(db.String(20), default="scheduled")
    status = db.Column(db.String(20), default="running", index=True)
    endpoint = db.Column(db.String(100))

    started_at = db.Column(db.DateTime, default=_utcnow, index=True)
    finished_at = db.Column(db.DateTime)

    pages_fetched = db.Column(db.Integer, default=0)
    records_fetched = db.Column(db.Integer, default=0)
    created = db.Column(db.Integer, default=0)
    updated = db.Column(db.Integer, default=0)
    removed = db.Column(db.Integer, default=0)
    parse_errors = db.Column(db.Integer, default=0)
    findings_opened = db.Column(db.Integer, default=0)
    findings_closed = db.Column(db.Integer, default=0)

    error_message = db.Column(db.Text)
    run_by_id = db.Column(db.Integer, db.ForeignKey("users.id"))
    run_by = db.relationship("User", foreign_keys=[run_by_id])

    @property
    def duration_seconds(self):
        if not self.finished_at:
            return None
        return round((self.finished_at - self.started_at).total_seconds(), 1)


class JamfPostureDay(db.Model):
    """The day's counts. Rewritten by each evaluation that day; last one wins."""

    __tablename__ = "jamf_posture_days"

    day = db.Column(db.Date, primary_key=True)
    computers = db.Column(db.Integer, default=0)
    os_failing = db.Column(db.Integer)          # None: no baseline was set
    stale = db.Column(db.Integer, default=0)
    filevault_off = db.Column(db.Integer, default=0)
    filevault_unknown = db.Column(db.Integer, default=0)
    baseline = db.Column(db.String(100))        # what the OS check measured against
    stale_days = db.Column(db.Integer)
