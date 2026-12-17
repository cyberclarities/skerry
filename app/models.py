import hashlib
from datetime import date, datetime, timezone
from flask_sqlalchemy import SQLAlchemy
from flask_login import UserMixin
from werkzeug.security import generate_password_hash, check_password_hash

from . import scoring

db = SQLAlchemy()


class User(UserMixin, db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(100), unique=True, nullable=True, index=True)
    email = db.Column(db.String(255), unique=True, nullable=False, index=True)
    name = db.Column(db.String(255), nullable=False)
    password_hash = db.Column(db.String(255))
    role = db.Column(db.String(20), nullable=False, default="viewer")  # viewer|operator|admin
    is_active = db.Column(db.Boolean, default=True, nullable=False)
    oidc_sub = db.Column(db.String(255), unique=True)
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
    last_login = db.Column(db.DateTime)

    risks_created = db.relationship("Risk", backref="created_by", lazy="dynamic",
                                    foreign_keys="Risk.created_by_id")
    audit_entries = db.relationship("AuditLog", backref="user", lazy="dynamic")

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def session_stamp(self):
        """A short fingerprint of the current password hash.

        Folded into get_id(), which Flask-Login stores in the session and
        remember cookies. Changing the password changes the stamp, so every
        session and remember cookie issued before the change stops loading.
        The cookie carries a hash of the hash, never the hash itself.
        """
        return hashlib.sha256((self.password_hash or "").encode()).hexdigest()[:16]

    def get_id(self):
        # id : password stamp : session version. The stamp ends every session
        # when the password changes; the version ends them on sign-out and on
        # an MFA reset. A cookie from before the version existed carries two
        # parts and is read as version 0, so the upgrade signs nobody out.
        return f"{self.id}:{self.session_stamp()}:{self.session_version()}"

    def session_version(self):
        row = db.session.get(UserSessionVersion, self.id) if self.id else None
        return row.version if row else 0

    def end_sessions(self):
        """Invalidate every session and remember cookie this user holds, on
        every device. Commit is the caller's."""
        row = db.session.get(UserSessionVersion, self.id)
        if row is None:
            row = UserSessionVersion(user_id=self.id, version=0)
            db.session.add(row)
        row.version += 1

    @property
    def mfa(self):
        return db.session.get(UserMFA, self.id) if self.id else None

    @property
    def mfa_enabled(self):
        m = self.mfa
        return bool(m and m.enabled_at)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)

    @property
    def is_admin(self):
        return self.role == "admin"

    @property
    def is_operator(self):
        return self.role in ("operator", "admin")

    def __repr__(self):
        return f"<User {self.email} [{self.role}]>"

    # Display names are matched against a risk's free-text owner field to
    # grant an operator owner rights and to address owner email. Two users
    # sharing a name would share those rights, so names are kept unique
    # (case and surrounding spaces ignored), and the owner match only counts
    # when it lands on exactly one user. REVIEW-2026-12-17.md 1.2.
    @staticmethod
    def _name_key(column):
        return db.func.lower(db.func.trim(column))

    @classmethod
    def name_taken(cls, name, exclude_id=None):
        """True when another user, active or not, already has this display
        name. Inactive users count: reactivating one must not create a pair."""
        needle = (name or "").strip().lower()
        if not needle:
            return False
        q = cls.query.filter(cls._name_key(cls.name) == needle)
        if exclude_id is not None:
            q = q.filter(cls.id != exclude_id)
        return db.session.query(q.exists()).scalar()

    @classmethod
    def sole_active_by_name(cls, name):
        """The one active user with this display name, or None when there is
        none or more than one. More than one is a pair left from before names
        were unique; matching either would hand one person the other's risks."""
        needle = (name or "").strip().lower()
        if not needle:
            return None
        hits = (cls.query.filter(cls.is_active.is_(True),
                                 cls._name_key(cls.name) == needle)
                .limit(2).all())
        return hits[0] if len(hits) == 1 else None

    @classmethod
    def duplicate_names(cls):
        """Display names held by more than one user, for the startup log."""
        key = cls._name_key(cls.name)
        return [n for (n,) in db.session.query(key).group_by(key)
                .having(db.func.count(cls.id) > 1).all()]


class UserSessionVersion(db.Model):
    """One row per user who has signed out at least once. Its own table, not a
    users column, because Skerry has no migration step: create_all adds a new
    table to a live database, but never a column to an existing one."""
    __tablename__ = "user_session_versions"

    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), primary_key=True)
    version = db.Column(db.Integer, nullable=False, default=0)


class UserMFA(db.Model):
    """A local account's authenticator (TOTP). See app/mfa.py.

    secret_enc is the shared secret encrypted with a key derived from
    SECRET_KEY, so a database download or backup alone does not hand over
    anyone's second factor. Changing SECRET_KEY therefore makes every stored
    secret unreadable; users then need an admin reset.
    """
    __tablename__ = "user_mfa"

    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), primary_key=True)
    secret_enc = db.Column(db.Text, nullable=False)
    enabled_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
    # The last 30-second step a code was accepted for. A code is accepted
    # only for a later step, so one seen over a shoulder cannot be replayed.
    last_step = db.Column(db.Integer, nullable=False, default=0)
    # JSON list of SHA-256 hex digests of unused recovery codes.
    recovery_hashes = db.Column(db.Text, nullable=False, default="[]")


class Risk(db.Model):
    __tablename__ = "risks"

    id = db.Column(db.Integer, primary_key=True)
    risk_id = db.Column(db.String(20), unique=True, nullable=False, index=True)

    # ── Core Identification ──────────────────────────────────────────────────
    risk_category = db.Column(db.String(100))
    asset_system = db.Column(db.String(255))
    business_process = db.Column(db.Text)
    threat_description = db.Column(db.Text)
    vulnerability_detail = db.Column(db.Text)

    # ── Threat Intelligence ──────────────────────────────────────────────────
    threat_actor_type = db.Column(db.String(100))
    attack_vector = db.Column(db.String(100))
    threat_intel_source = db.Column(db.String(255))

    # ── Risk Scoring (inputs) ────────────────────────────────────────────────
    likelihood = db.Column(db.Integer)   # 1-5
    impact = db.Column(db.Integer)       # 1-5

    # ── Controls & Assurance ─────────────────────────────────────────────────
    existing_controls = db.Column(db.Text)
    control_type = db.Column(db.String(100))      # Preventive|Detective|Corrective|Compensating
    control_effectiveness = db.Column(db.Integer)  # 1-5
    last_control_test_date = db.Column(db.Date)
    control_test_result = db.Column(db.String(50))  # Pass|Fail|Not Tested
    assurance_source = db.Column(db.String(100))

    # ── Velocity & Detection ─────────────────────────────────────────────────
    risk_velocity = db.Column(db.String(50))        # Rapid|Moderate|Slow
    detection_capability = db.Column(db.String(50)) # Full|Partial|Minimal|None

    # ── Governance & Appetite ────────────────────────────────────────────────
    risk_owner = db.Column(db.String(255))
    escalation_path = db.Column(db.String(255))
    acceptance_sign_off_by = db.Column(db.String(255))
    acceptance_sign_off_date = db.Column(db.Date)

    # ── Financial & Business Impact ──────────────────────────────────────────
    min_financial_exposure = db.Column(db.Float)
    max_financial_exposure = db.Column(db.Float)
    regulatory_obligation = db.Column(db.Text)
    related_incident_ref = db.Column(db.String(255))

    # ── Treatment & Actions ──────────────────────────────────────────────────
    treatment = db.Column(db.String(50))        # Mitigate|Accept|Transfer|Avoid
    remediation_action = db.Column(db.Text)
    action_owner = db.Column(db.String(255))
    due_date = db.Column(db.Date)
    status = db.Column(db.String(50), default="Open")  # Open|In Progress|Closed|Accepted

    # ── Operational Metadata ─────────────────────────────────────────────────
    date_identified = db.Column(db.Date, default=date.today)
    last_reviewed = db.Column(db.Date)
    review_frequency = db.Column(db.String(50))  # Monthly|Quarterly|Annually
    board_reporting_flag = db.Column(db.Boolean, default=False)
    evidence_links = db.Column(db.Text)
    notes_history = db.Column(db.Text)

    # ── NIST CSF 2.0 Mapping ─────────────────────────────────────────────────
    nist_csf_function = db.Column(db.String(10))
    nist_csf_category = db.Column(db.String(20))
    nist_csf_subcategory = db.Column(db.String(20))

    # ── Record metadata ──────────────────────────────────────────────────────
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
    updated_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc), onupdate=lambda: datetime.now(timezone.utc))
    created_by_id = db.Column(db.Integer, db.ForeignKey("users.id"))

    # History is not deleted with the risk. passive_deletes="all" tells
    # SQLAlchemy to leave these rows alone when a risk is deleted, rather than
    # deleting them (the old cascade) or nulling their risk_id (the default,
    # which would fail on the NOT NULL column). delete_risk moves them to a
    # tombstone key first; see risk_routes._retire_history for why.
    trend_entries = db.relationship("TrendLog", backref="risk", lazy="dynamic",
                                    passive_deletes="all",
                                    order_by="TrendLog.review_date")
    audit_log = db.relationship("AuditLog", backref="risk", lazy="dynamic",
                                passive_deletes="all",
                                order_by="AuditLog.timestamp.desc()")
    vulnerability_findings = db.relationship("VulnerabilityFinding", backref="risk", lazy="dynamic",
                                cascade="all, delete-orphan",
                                order_by="VulnerabilityFinding.date_found")
    ticket_sends = db.relationship("TicketSend", backref="risk", lazy="dynamic",
                                   passive_deletes="all",
                                   order_by="TicketSend.sent_at.desc()")

    # ── Computed properties ──────────────────────────────────────────────────
    # The math lives in app/scoring.py; these only supply the inputs.
    @property
    def inherent_risk_score(self):
        return scoring.inherent_score(self.likelihood, self.impact)

    @property
    def residual_risk_score(self):
        return scoring.residual_score(self.likelihood, self.impact,
                                      self.control_effectiveness)

    @property
    def rag_status(self):
        from flask import current_app
        return scoring.rag_status(
            self.residual_risk_score,
            current_app.config.get("RAG_RED_THRESHOLD", 15),
            current_app.config.get("RAG_AMBER_THRESHOLD", 9),
        )

    @property
    def exceeds_risk_appetite(self):
        from flask import current_app
        return scoring.exceeds_appetite(
            self.residual_risk_score,
            current_app.config.get("RISK_APPETITE_THRESHOLD", 8),
        )

    @property
    def age_days(self):
        if self.date_identified:
            return (date.today() - self.date_identified).days
        return None

    @property
    def is_overdue(self):
        if self.due_date and self.status not in ("Closed", "Accepted"):
            return date.today() > self.due_date
        return False

    @property
    def days_overdue(self):
        if self.is_overdue:
            return (date.today() - self.due_date).days
        return None

    # ── Vulnerability findings (aggregate) ───────────────────────────────────
    # Backs the "Vulnerabilities: N open (M High)" / "Oldest Open: D days"
    # lines on the Risk Action Request exports. Open = anything not Remediated;
    # days-open is computed from date_found, never stored, so it's never stale.
    @property
    def open_vulnerabilities(self):
        return [v for v in self.vulnerability_findings if v.status != "Remediated"]

    @property
    def open_vuln_count(self):
        return len(self.open_vulnerabilities)

    @property
    def high_vuln_count(self):
        return len([v for v in self.open_vulnerabilities if v.severity == "High"])

    @property
    def oldest_vuln_days(self):
        open_findings = self.open_vulnerabilities
        if not open_findings:
            return None
        days = [v.days_open for v in open_findings if v.days_open is not None]
        return max(days) if days else None

    def __repr__(self):
        return f"<Risk {self.risk_id}>"


class AuditLog(db.Model):
    __tablename__ = "audit_log"

    id = db.Column(db.Integer, primary_key=True)
    risk_id = db.Column(db.Integer, db.ForeignKey("risks.id"), nullable=False)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"))
    action = db.Column(db.String(50), nullable=False)   # created|updated|deleted
    field_name = db.Column(db.String(100))
    old_value = db.Column(db.Text)
    new_value = db.Column(db.Text)
    timestamp = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc), index=True)


class TrendLog(db.Model):
    __tablename__ = "trend_log"

    id = db.Column(db.Integer, primary_key=True)
    risk_id = db.Column(db.Integer, db.ForeignKey("risks.id"), nullable=False)
    review_date = db.Column(db.Date, nullable=False, default=date.today)
    residual_score = db.Column(db.Float)
    rag_status = db.Column(db.String(10))
    change_vs_prior = db.Column(db.Float)
    reviewer = db.Column(db.String(255))
    control_test_result = db.Column(db.String(50))
    notes = db.Column(db.Text)
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))


class VulnerabilityFinding(db.Model):
    """One scanner finding (typically one CVE) tied to a Risk.

    This is deliberately narrow — it exists to back the vulnerability
    evidence table on the Risk Action Request exports (open/High counts, oldest
    finding, the per-CVE remediation table) with real data instead of typed
    or memorized numbers. It is not a general vulnerability management
    system; it doesn't track rescans or close-out workflow beyond the
    status field below.
    """
    __tablename__ = "vulnerability_findings"

    id = db.Column(db.Integer, primary_key=True)
    risk_id = db.Column(db.Integer, db.ForeignKey("risks.id"), nullable=False)

    cve_id = db.Column(db.String(50))
    severity = db.Column(db.String(20))          # Critical|High|Medium|Low
    expert_rating = db.Column(db.String(20))      # e.g. Tenable ExPRT: Critical|High|Medium|Low
    vulnerable_product = db.Column(db.String(255))
    remediation = db.Column(db.Text)
    date_found = db.Column(db.Date)                # days-open is computed from this, never stored
    status = db.Column(db.String(50), default="Open")  # Open|Remediated

    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))

    @property
    def days_open(self):
        """Days since found, as of today. Not tracked past remediation —
        there's no closed_at field, so this reflects current age only."""
        if not self.date_found:
            return None
        return (date.today() - self.date_found).days

    def __repr__(self):
        return f"<VulnerabilityFinding {self.cve_id} on risk {self.risk_id}>"


class LookupItem(db.Model):
    """Configurable dropdown values managed from the Settings page."""
    __tablename__ = "lookup_items"

    id = db.Column(db.Integer, primary_key=True)
    category = db.Column(db.String(50), nullable=False, index=True)
    value = db.Column(db.String(255), nullable=False)
    display_order = db.Column(db.Integer, default=0)
    is_active = db.Column(db.Boolean, default=True, nullable=False)
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))

    __table_args__ = (
        db.UniqueConstraint("category", "value", name="uq_lookup_category_value"),
    )

    def __repr__(self):
        return f"<LookupItem {self.category}: {self.value}>"


class NISTCSFReference(db.Model):
    __tablename__ = "nist_csf_reference"

    id = db.Column(db.Integer, primary_key=True)
    function_code = db.Column(db.String(10), index=True)
    function_name = db.Column(db.String(100))
    category_code = db.Column(db.String(20), index=True)
    category_name = db.Column(db.String(255))
    subcategory_code = db.Column(db.String(20), unique=True)
    description = db.Column(db.Text)

    def __repr__(self):
        return f"<NIST {self.subcategory_code}>"


class RegisterSnapshot(db.Model):
    """One row of register counts per day, for trends over time.

    Nothing else in the register remembers how it looked last month: the
    trend log records reviews, not counts. A snapshot is taken once a day
    (see app/snapshots.py), so history starts the day this table does.
    Rows are only ever added; a day's counts are never rewritten.
    """
    __tablename__ = "register_snapshots"

    id = db.Column(db.Integer, primary_key=True)
    snapshot_date = db.Column(db.Date, unique=True, nullable=False, index=True)
    taken_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))

    # The register (active = not Closed)
    active = db.Column(db.Integer, default=0)
    closed = db.Column(db.Integer, default=0)
    red = db.Column(db.Integer, default=0)
    amber = db.Column(db.Integer, default=0)
    green = db.Column(db.Integer, default=0)
    unscored = db.Column(db.Integer, default=0)
    exceeds_appetite = db.Column(db.Integer, default=0)
    board_flags = db.Column(db.Integer, default=0)

    # Needs attention (app/assurance.py)
    overdue_actions = db.Column(db.Integer, default=0)
    reviews_past_due = db.Column(db.Integer, default=0)
    acceptances_due = db.Column(db.Integer, default=0)
    unproven_controls = db.Column(db.Integer, default=0)
    unproven_on_red = db.Column(db.Integer, default=0)

    # Spotlight
    kev_past_due = db.Column(db.Integer, default=0)
    spotlight_open = db.Column(db.Integer, default=0)

    def __repr__(self):
        return f"<RegisterSnapshot {self.snapshot_date}>"


class AppSetting(db.Model):
    """One admin-editable setting, stored as text. Read through
    app/app_settings.py, which owns the defaults; a missing row means the
    default applies. Secrets never go here: the Settings page can download
    this database, so SMTP credentials stay in .env.
    """
    __tablename__ = "app_settings"

    key = db.Column(db.String(64), primary_key=True)
    value = db.Column(db.Text)
    updated_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
    updated_by_id = db.Column(db.Integer, db.ForeignKey("users.id"))

    updated_by = db.relationship("User", foreign_keys=[updated_by_id])

    def __repr__(self):
        return f"<AppSetting {self.key}>"


class TicketSend(db.Model):
    """One attempt to send a risk to the service desk, sent or failed.

    SolarWinds Service Desk opens a new incident for every email, so this
    record is what tells a person a risk has already gone. The incident
    number SWSD assigns is typed in afterwards, on the send that created it.
    Rows survive the risk: delete_risk moves them to its tombstone key along
    with the audit and trend rows (see risk_routes._retire_history).
    """
    __tablename__ = "ticket_sends"

    id = db.Column(db.Integer, primary_key=True)
    risk_id = db.Column(db.Integer, db.ForeignKey("risks.id"), nullable=False, index=True)
    risk_ref = db.Column(db.String(20))          # readable ID, kept after a delete
    sent_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc), index=True)
    sent_by_id = db.Column(db.Integer, db.ForeignKey("users.id"))
    trigger = db.Column(db.String(20), nullable=False)   # manual|auto|bulk
    recipient = db.Column(db.String(255))
    ok = db.Column(db.Boolean, nullable=False, default=False)
    error = db.Column(db.Text)

    ticket_number = db.Column(db.String(50))
    ticket_number_set_at = db.Column(db.DateTime)
    ticket_number_set_by_id = db.Column(db.Integer, db.ForeignKey("users.id"))

    sent_by = db.relationship("User", foreign_keys=[sent_by_id])
    ticket_number_set_by = db.relationship("User", foreign_keys=[ticket_number_set_by_id])

    def __repr__(self):
        return f"<TicketSend {self.risk_ref} {'ok' if self.ok else 'failed'}>"
