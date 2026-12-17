import os
from datetime import timedelta


def _flag(name: str, default: str = "true") -> bool:
    return os.environ.get(name, default).strip().lower() in ("1", "true", "yes", "on")


def _fix_targets(raw: str) -> dict:
    """VULN_FIX_TARGETS, e.g. "CRITICAL:15,HIGH:30,MEDIUM:90,LOW:180", to a
    dict of severity -> days. A malformed pair is skipped, not guessed at,
    and that severity simply shows no target."""
    out = {}
    for pair in raw.split(","):
        sev, _, days = pair.partition(":")
        try:
            value = int(days)
        except ValueError:
            continue
        if sev.strip() and value > 0:
            out[sev.strip().upper()] = value
    return out


class Config:
    # SECRET_KEY intentionally has no fallback. A silent dev default that
    # survives into production is a forged session waiting to happen, so
    # create_app() refuses to start when this is empty or left at a placeholder.
    SECRET_KEY = os.environ.get("SECRET_KEY", "")

    SQLALCHEMY_DATABASE_URI = os.environ.get(
        "DATABASE_URL", "sqlite:////app/data/risk_register.db"
    )
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    WTF_CSRF_ENABLED = True

    # ── Session and cookie hardening ─────────────────────────────────────────
    # Secure-by-default. For plain-HTTP local development set
    # SESSION_COOKIE_SECURE=false in your .env, and set it back for anything
    # anyone else can reach.
    SESSION_COOKIE_SECURE = _flag("SESSION_COOKIE_SECURE", "true")
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    REMEMBER_COOKIE_SECURE = SESSION_COOKIE_SECURE
    REMEMBER_COOKIE_HTTPONLY = True
    # Cookie names unique to Skerry. Browsers scope cookies by hostname, not by
    # port, so two Flask apps on one host (localhost:7443 and localhost:8443
    # behind Stile) would otherwise share Flask's default "session" cookie, and
    # signing in to one would sign you out of the other.
    SESSION_COOKIE_NAME = "skerry_session"
    REMEMBER_COOKIE_NAME = "skerry_remember"
    REMEMBER_COOKIE_SAMESITE = "Lax"
    REMEMBER_COOKIE_DURATION = timedelta(
        days=int(os.environ.get("REMEMBER_COOKIE_DAYS", 7))
    )
    PERMANENT_SESSION_LIFETIME = timedelta(
        hours=int(os.environ.get("SESSION_LIFETIME_HOURS", 12))
    )

    # ── Request size ─────────────────────────────────────────────────────────
    # The largest request body the app will read, in bytes. Werkzeug reads a
    # whole form, uploads included, before any view runs, and the CSRF check
    # does that on every POST before sign-in is known. Without a cap, anyone
    # who can reach the login page can fill the container's temp disk. Every
    # form in Skerry is a few KB; 2 MB leaves room to spare.
    MAX_CONTENT_LENGTH = int(os.environ.get("MAX_CONTENT_LENGTH", 2 * 1024 * 1024))
    # The one route that takes a real upload: Settings > Database > Import.
    # A large Spotlight tenant adds hundreds of MB to the database, so size
    # this from your largest backup, not from a guess.
    DB_IMPORT_MAX_BYTES = int(os.environ.get("DB_IMPORT_MAX_BYTES", 1024 * 1024 * 1024))

    # ── Content Security Policy ──────────────────────────────────────────────
    # Every page sends a CSP that runs only scripts carrying the per-request
    # nonce. Set CSP_REPORT_ONLY=true to send it as Content-Security-Policy-
    # Report-Only instead: the browser console then lists what would have been
    # blocked, and nothing is. A fallback while checking a page, not a setting
    # to leave on.
    CSP_REPORT_ONLY = _flag("CSP_REPORT_ONLY", "false")

    # ── Login throttling ─────────────────────────────────────────────────────
    LOGIN_RATE_LIMIT = os.environ.get("LOGIN_RATE_LIMIT", "10 per 15 minutes")
    # Failed sign-in steps allowed per account, from any number of addresses:
    # wrong passwords and wrong codes together. Successes do not count.
    LOGIN_USER_RATE_LIMIT = os.environ.get("LOGIN_USER_RATE_LIMIT", "20 per hour")

    # Local password accounts must use an authenticator app (TOTP) as a
    # second step. Anyone without one sets it up at their next sign-in. SSO
    # accounts are not affected; their identity provider handles MFA. Set
    # false to make it optional (each user can still turn it on).
    LOCAL_MFA_REQUIRED = _flag("LOCAL_MFA_REQUIRED", "true")
    RATELIMIT_STORAGE_URI = os.environ.get("RATELIMIT_STORAGE_URI", "memory://")

    # Risk scoring thresholds
    RAG_RED_THRESHOLD = int(os.environ.get("RAG_RED_THRESHOLD", 15))
    RAG_AMBER_THRESHOLD = int(os.environ.get("RAG_AMBER_THRESHOLD", 9))
    RISK_APPETITE_THRESHOLD = int(os.environ.get("RISK_APPETITE_THRESHOLD", 8))
    RISK_ID_PREFIX = os.environ.get("RISK_ID_PREFIX", "SKR")

    # Vulnerability reports: days to fix a finding, by severity, measured
    # from first seen on the host to closed. Used by Vulnerability Aging for
    # the "on time" column. Placeholders until the organization sets its own.
    VULN_FIX_TARGETS = _fix_targets(
        os.environ.get("VULN_FIX_TARGETS", "CRITICAL:15,HIGH:30,MEDIUM:90,LOW:180"))

    # -- CrowdStrike Falcon Spotlight ingest ---------------------------------
    # The API client should carry ONE scope: Spotlight vulnerabilities: READ.
    # Nothing in this integration writes back to CrowdStrike, so a key with
    # more than read on one service is more key than the job needs.
    FALCON_CLIENT_ID = os.environ.get("FALCON_CLIENT_ID", "")
    FALCON_CLIENT_SECRET = os.environ.get("FALCON_CLIENT_SECRET", "")
    # us-1 | us-2 | eu-1 | us-gov-1 | us-gov-2. The wrong region returns 401
    # with a perfectly valid key, so this is explicit rather than guessed.
    FALCON_CLOUD_REGION = os.environ.get("FALCON_CLOUD_REGION", "us-1")
    FALCON_BASE_URL = os.environ.get("FALCON_BASE_URL", "")  # overrides region
    FALCON_HTTP_TIMEOUT = int(os.environ.get("FALCON_HTTP_TIMEOUT", 60))

    # The Spotlight API requires an FQL filter -- there is no "everything"
    # query. Default pulls open and reopened findings, plus expired ones.
    # Expired is Spotlight's word for "the host was deleted or has not
    # checked in for 45 days". Leave it out and those findings just stop
    # coming back, which Skerry cannot tell apart from a patch: the host
    # reads as remediated when nobody fixed anything.
    #
    # Do NOT add cve.severity here to cut the pull. Skerry has to see
    # Medium and Low open records so a CVE rescored below High is not
    # mistaken for patched. SPOTLIGHT_SEVERITIES does the narrowing.
    SPOTLIGHT_FQL_FILTER = os.environ.get(
        "SPOTLIGHT_FQL_FILTER",
        "status:'open',status:'reopen',status:'expired'",
    )
    # Records per request (API maximum 5000) and the most requests one sync
    # will make. Their product is the ceiling on a single pull. A run that
    # hits it is recorded as "partial" and closes nothing.
    SPOTLIGHT_PAGE_SIZE = int(os.environ.get("SPOTLIGHT_PAGE_SIZE", 1000))
    SPOTLIGHT_MAX_PAGES = int(os.environ.get("SPOTLIGHT_MAX_PAGES", 1000))
    SPOTLIGHT_SYNC_ENABLED = _flag("SPOTLIGHT_SYNC_ENABLED", "false")

    # Severities the ingest keeps (CVE severity as Spotlight reports it).
    # Enforced in Skerry on every record, whatever SPOTLIGHT_FQL_FILTER says,
    # so the queue holds only what someone should act on.
    SPOTLIGHT_SEVERITIES = tuple(
        s.strip().upper()
        for s in os.environ.get("SPOTLIGHT_SEVERITIES", "CRITICAL,HIGH").split(",")
        if s.strip()
    )
    SPOTLIGHT_SYNC_HOUR = int(os.environ.get("SPOTLIGHT_SYNC_HOUR", 5))
    SPOTLIGHT_SYNC_MINUTE = int(os.environ.get("SPOTLIGHT_SYNC_MINUTE", 30))

    # -- Splashtop AEM vulnerability ingest ----------------------------------
    # A read-only Web API token, created by a Team Owner or Team Super Admin
    # (Splashtop console: Account Settings > Web API Tokens). Nothing in this
    # integration writes back to Splashtop. See SPLASHTOP_INGEST.md.
    SPLASHTOP_API_TOKEN = os.environ.get("SPLASHTOP_API_TOKEN", "")
    # us | eu | oc -- the console the token came from. The wrong one is a 401.
    SPLASHTOP_REGION = os.environ.get("SPLASHTOP_REGION", "us")
    SPLASHTOP_BASE_URL = os.environ.get("SPLASHTOP_BASE_URL", "")  # overrides region
    # Blank reads the team from the token. Pin it once Test connection shows it.
    SPLASHTOP_TEAM_ID = os.environ.get("SPLASHTOP_TEAM_ID", "")
    SPLASHTOP_HTTP_TIMEOUT = int(os.environ.get("SPLASHTOP_HTTP_TIMEOUT", 60))
    # CVEs per request (API range 20-500) and the most requests per sync.
    SPLASHTOP_PAGE_SIZE = int(os.environ.get("SPLASHTOP_PAGE_SIZE", 500))
    SPLASHTOP_MAX_PAGES = int(os.environ.get("SPLASHTOP_MAX_PAGES", 200))
    # CVSS levels that create a queue row. Everything is still pulled, so a
    # CVE rescored below the line is not mistaken for patched.
    SPLASHTOP_SEVERITIES = tuple(
        s.strip().upper()
        for s in os.environ.get("SPLASHTOP_SEVERITIES", "CRITICAL,HIGH").split(",")
        if s.strip()
    )
    # Queue a CISA KEV CVE whatever its CVSS level.
    SPLASHTOP_INCLUDE_KEV = _flag("SPLASHTOP_INCLUDE_KEV", "true")
    SPLASHTOP_SYNC_ENABLED = _flag("SPLASHTOP_SYNC_ENABLED", "false")
    SPLASHTOP_SYNC_HOUR = int(os.environ.get("SPLASHTOP_SYNC_HOUR", 5))
    SPLASHTOP_SYNC_MINUTE = int(os.environ.get("SPLASHTOP_SYNC_MINUTE", 45))

    # -- Jamf Pro device posture ----------------------------------------------
    # An API client (Jamf Pro: Settings > API roles and clients) whose role
    # carries ONE privilege: Read Computers. Nothing in this integration
    # writes back to Jamf. The macOS baseline and the check-in window are set
    # in the app, on the Jamf Sync page, not here. See JAMF_INGEST.md.
    JAMF_URL = os.environ.get("JAMF_URL", "")  # https://yourorg.jamfcloud.com
    JAMF_CLIENT_ID = os.environ.get("JAMF_CLIENT_ID", "")
    JAMF_CLIENT_SECRET = os.environ.get("JAMF_CLIENT_SECRET", "")
    JAMF_HTTP_TIMEOUT = int(os.environ.get("JAMF_HTTP_TIMEOUT", 60))
    # Computers per request and the most requests per sync.
    JAMF_PAGE_SIZE = int(os.environ.get("JAMF_PAGE_SIZE", 500))
    JAMF_MAX_PAGES = int(os.environ.get("JAMF_MAX_PAGES", 200))
    JAMF_SYNC_ENABLED = _flag("JAMF_SYNC_ENABLED", "false")
    JAMF_SYNC_HOUR = int(os.environ.get("JAMF_SYNC_HOUR", 5))
    JAMF_SYNC_MINUTE = int(os.environ.get("JAMF_SYNC_MINUTE", 15))

    # SMTP
    SMTP_HOST = os.environ.get("SMTP_HOST", "")
    SMTP_PORT = int(os.environ.get("SMTP_PORT", 587))
    SMTP_USER = os.environ.get("SMTP_USER", "")
    SMTP_PASSWORD = os.environ.get("SMTP_PASSWORD", "")
    SMTP_FROM = os.environ.get("SMTP_FROM", "skerry@localhost")
    SMTP_USE_TLS = _flag("SMTP_USE_TLS", "true")

    # Mail transport: smtp (the default) or graph. Graph sends as MAIL_FROM
    # through Microsoft Graph with app-only auth; see ADMIN_GUIDE.md 7.3.
    MAIL_TRANSPORT = os.environ.get("MAIL_TRANSPORT", "smtp").strip().lower()
    # The From address for either transport. Blank falls back to SMTP_FROM,
    # so a 1.9 .env keeps working.
    MAIL_FROM = os.environ.get("MAIL_FROM", "")
    # The name the mail goes out under: subject tags, ticket text, and the
    # SMTP From display name. On Graph the display name is the mailbox's own,
    # set in Exchange.
    MAIL_NAME = os.environ.get("MAIL_NAME", "Risk Register")
    GRAPH_TENANT_ID = os.environ.get("GRAPH_TENANT_ID", "")
    GRAPH_CLIENT_ID = os.environ.get("GRAPH_CLIENT_ID", "")
    # One of the two. The certificate wins when both are set.
    GRAPH_CERT_PATH = os.environ.get("GRAPH_CERT_PATH", "")
    GRAPH_CLIENT_SECRET = os.environ.get("GRAPH_CLIENT_SECRET", "")

    # OIDC (optional)
    OIDC_CLIENT_ID = os.environ.get("OIDC_CLIENT_ID", "")
    OIDC_CLIENT_SECRET = os.environ.get("OIDC_CLIENT_SECRET", "")
    OIDC_DISCOVERY_URL = os.environ.get("OIDC_DISCOVERY_URL", "")

    # Azure AD group Object IDs → role mapping (optional).
    OIDC_ADMIN_GROUP = os.environ.get("OIDC_ADMIN_GROUP", "")
    OIDC_OPERATOR_GROUP = os.environ.get("OIDC_OPERATOR_GROUP", "")
    OIDC_VIEWER_GROUP = os.environ.get("OIDC_VIEWER_GROUP", "")

    # Base URL — used in email notification links (set to your public hostname)
    BASE_URL = os.environ.get("BASE_URL", "https://localhost")

    # Bootstrap admin
    ADMIN_USERNAME = os.environ.get("ADMIN_USERNAME", "admin")
    ADMIN_EMAIL = os.environ.get("ADMIN_EMAIL", "admin@example.com")
    ADMIN_NAME = os.environ.get("ADMIN_NAME", "Administrator")
    ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "")


# Values we refuse to boot with — placeholders that mean "nobody set this yet."
PLACEHOLDER_SECRETS = {
    "",
    "change-me-to-a-long-random-string",
    "dev-secret-change-me",
    "changeme",
    "secret",
}
