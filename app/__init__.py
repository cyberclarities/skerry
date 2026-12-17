import logging
from flask import Flask, render_template, request
from flask_login import LoginManager
from flask_wtf.csrf import CSRFProtect

from .config import Config, PLACEHOLDER_SECRETS
from .extensions import limiter
from .models import db, User
# Imported for its side effect: registering the Spotlight ingest tables on
# the same metadata, so db.create_all() below creates them. Additive only --
# no existing table is altered. See app/models_spotlight.py.
from . import models_spotlight  # noqa: F401
from . import models_splashtop  # noqa: F401
from . import models_jamf  # noqa: F401

login_manager = LoginManager()
csrf = CSRFProtect()


def create_app(config_class=Config):
    app = Flask(__name__)
    app.config.from_object(config_class)

    # Refuse to start on an unset or placeholder signing key. A predictable
    # SECRET_KEY means anyone can forge a session cookie and walk in as admin,
    # so this is a hard stop rather than a warning in the log.
    if str(app.config.get("SECRET_KEY", "")).strip() in PLACEHOLDER_SECRETS:
        raise RuntimeError(
            "SECRET_KEY is unset or still a placeholder. Generate one with:\n"
            "    python -c \"import secrets; print(secrets.token_urlsafe(48))\"\n"
            "then set it in your .env before starting the app."
        )

    # Trust one layer of reverse-proxy headers: the client address for the
    # login throttle and the scheme for request.is_secure. Not X-Forwarded-Host.
    # Caddy and Stile both pass the browser's Host through and answer only for
    # the configured server name, so the app has no need for the forwarded
    # copy, and not reading it means a proxy that forwards a client's own
    # X-Forwarded-Host cannot steer the URLs the app builds.
    from werkzeug.middleware.proxy_fix import ProxyFix
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)

    # Request size. Registered before CSRFProtect on purpose: its check reads
    # the form, so the cap for this request has to be set before it runs.
    # Everything else gets MAX_CONTENT_LENGTH; the database import gets its
    # own, larger cap, and only for a signed-in admin: this hook runs before
    # the route's own admin check, so without that test an anonymous upload to
    # the import URL would get the large cap too. Reading the session cookie
    # does not read the body. A body over the cap is refused with 413 unread.
    @app.before_request
    def request_size_cap():
        if request.endpoint != "settings.db_import":
            return
        from flask_login import current_user
        if current_user.is_authenticated and current_user.is_admin:
            request.max_content_length = app.config["DB_IMPORT_MAX_BYTES"]

    # Extensions
    db.init_app(app)
    login_manager.init_app(app)
    csrf.init_app(app)
    limiter.init_app(app)

    login_manager.login_view = "auth.login"
    login_manager.login_message = "Please log in to access this page."
    login_manager.login_message_category = "warning"

    @login_manager.user_loader
    def load_user(user_id):
        # user_id is "<id>:<stamp>:<version>" (see User.get_id). A cookie from
        # before a password change carries the old stamp, and one from before
        # a sign-out the old version; both are refused. "<id>:<stamp>" cookies
        # from before the version existed read as version 0. Bare ids are
        # refused. Inactive users are refused here, not left to Flask-Login.
        import hmac
        parts = str(user_id).split(":")
        if len(parts) == 2:
            parts.append("0")
        if len(parts) != 3 or not parts[0].isdigit() or not parts[1] or not parts[2].isdigit():
            return None
        uid, stamp, version = parts
        user = db.session.get(User, int(uid))
        if user is None or not user.is_active:
            return None
        if not hmac.compare_digest(stamp, user.session_stamp()):
            return None
        if int(version) != user.session_version():
            return None
        return user

    # Blueprints
    from .routes.auth_routes import auth_bp
    from .routes.risk_routes import risks_bp
    from .routes.dashboard_routes import dashboard_bp
    from .routes.user_routes import users_bp
    from .routes.report_routes import reports_bp
    from .routes.export_routes import exports_bp
    from .routes.settings_routes import settings_bp
    from .routes.ingest_routes import ingest_bp
    from .routes.splashtop_routes import splashtop_bp
    from .routes.jamf_routes import jamf_bp
    from .routes.account_routes import account_bp

    app.register_blueprint(auth_bp)
    app.register_blueprint(risks_bp)
    app.register_blueprint(dashboard_bp)
    app.register_blueprint(users_bp)
    app.register_blueprint(reports_bp)
    app.register_blueprint(exports_bp)
    app.register_blueprint(settings_bp)
    app.register_blueprint(ingest_bp)
    app.register_blueprint(splashtop_bp)
    app.register_blueprint(jamf_bp)
    app.register_blueprint(account_bp)

    # Lost phone, or SECRET_KEY changed, and nobody left who can use the Users
    # page: docker compose exec web flask --app run reset-mfa <username>
    import click

    @app.cli.command("reset-mfa")
    @click.argument("username")
    def reset_mfa(username):
        """Remove a user's authenticator and end their sessions."""
        from .models import UserMFA
        user = User.query.filter(db.func.lower(User.username) == username.strip().lower()).first()
        if user is None:
            raise click.ClickException(f"No user named {username!r}.")
        record = db.session.get(UserMFA, user.id)
        if record is not None:
            db.session.delete(record)
        user.end_sessions()
        db.session.commit()
        app.logger.warning("AUDIT MFA reset for %s (user id %s) from the command line",
                           user.username, user.id)
        click.echo(f"Authenticator removed for {user.username}. They set up a new one "
                   "at their next password sign-in.")

    # Security headers on every response
    @app.after_request
    def set_security_headers(response):
        # Scripts run only with this request's nonce: every <script> tag in
        # the templates carries it, CDN ones included, and nothing else runs,
        # injected markup and inline on* handlers alike. Styles stay
        # 'unsafe-inline' because the templates use style attributes
        # throughout; CSS cannot run script. Bootstrap's icon font and its
        # data: SVGs (select arrows, close buttons) need font-src and img-src.
        # REVIEW-2026-12-17.md 1.3.
        if response.mimetype == "text/html":
            policy = "; ".join([
                "default-src 'self'",
                f"script-src 'self' 'nonce-{_csp_nonce()}'",
                "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net",
                "font-src 'self' https://cdn.jsdelivr.net",
                "img-src 'self' data:",
                "connect-src 'self'",
                "object-src 'none'",
                "base-uri 'self'",
                "form-action 'self'",
                "frame-ancestors 'none'",
            ])
            header = ("Content-Security-Policy-Report-Only"
                      if app.config.get("CSP_REPORT_ONLY") else "Content-Security-Policy")
            response.headers[header] = policy
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        # Only send HSTS when the connection actually arrived over HTTPS.
        # ProxyFix above makes request.is_secure correct behind Caddy.
        if request.is_secure:
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        # Anything served to a signed-in user stays out of the browser cache,
        # so the register and vulnerability pages cannot be brought back from
        # history on a shared machine after sign-out. Static assets are left
        # cacheable; they hold nothing about the organization.
        if request.endpoint != "static":
            from flask_login import current_user
            if current_user.is_authenticated:
                response.headers["Cache-Control"] = "no-store"
        return response

    # The daily register snapshot: the first request of each day takes it,
    # Docker's health check included. See app/snapshots.py.
    @app.before_request
    def daily_snapshot():
        if request.endpoint == "static":
            return
        from .snapshots import ensure_today
        ensure_today()

    # Health endpoint (no auth)
    @app.route("/health")
    def health():
        return {"status": "ok"}, 200

    @app.errorhandler(403)
    def forbidden(e):
        return render_template("403.html"), 403

    @app.errorhandler(404)
    def not_found(e):
        return render_template("404.html"), 404

    @app.errorhandler(413)
    def too_large(e):
        return render_template("413.html"), 413

    @app.errorhandler(429)
    def too_many_requests(e):
        return render_template("429.html"), 429

    # OIDC (optional)
    if app.config.get("OIDC_CLIENT_ID"):
        _setup_oidc(app)

    # DB init + seed
    with app.app_context():
        db.create_all()
        from .seed import seed_nist_csf, seed_admin, seed_lookup_defaults
        from .models import NISTCSFReference, LookupItem
        seed_nist_csf(db, NISTCSFReference)
        seed_admin(db, User, app)
        seed_lookup_defaults(db, LookupItem)

        # Display names grant owner rights, so they are unique now. A pair
        # from before still works for sign-in, but neither user gets owner
        # rights or owner email from that name until one is renamed.
        dupes = User.duplicate_names()
        if dupes:
            app.logger.warning(
                "%d display name(s) are shared by more than one user: %s. Owner "
                "rights and owner email are off for those names until each user "
                "has a distinct one (Admin > Users).", len(dupes), ", ".join(dupes))

        # Spotlight queue upkeep: merge duplicate host+CVE rows and drop
        # findings below the configured severities. No-op once clean.
        from .spotlight.maintenance import dedupe_and_prune
        dedupe_and_prune(app.config.get("SPOTLIGHT_SEVERITIES") or ("CRITICAL", "HIGH"))

        # A sync runs on a background thread, which dies with the process.
        # Close out any run a restart left marked "running".
        from .spotlight.ingest import mark_interrupted_runs
        mark_interrupted_runs()
        from .splashtop.ingest import mark_interrupted_runs as mark_splashtop_interrupted
        mark_splashtop_interrupted()
        from .jamf.ingest import mark_interrupted_runs as mark_jamf_interrupted
        mark_jamf_interrupted()

    # Say at startup when mail is half set up, so it shows in the log before
    # anyone presses Send. A blank SMTP setup is the shipped default, not a fault.
    from .email_utils import mail_configured, mail_problem, transport
    mail_ok = mail_configured(app.config)
    if not mail_ok and transport(app.config) != "smtp":
        logging.getLogger(__name__).warning(
            "Email is not sending: %s See ADMIN_GUIDE.md section 7.", mail_problem(app.config))

    # Background scheduler for email notifications and the Spotlight pull
    if (mail_ok or app.config.get("SPOTLIGHT_SYNC_ENABLED")
            or app.config.get("SPLASHTOP_SYNC_ENABLED")
            or app.config.get("JAMF_SYNC_ENABLED")):
        _start_scheduler(app)

    # Template globals
    @app.context_processor
    def inject_globals():
        from .version import __version__
        return {
            # Goes on every <script> tag. See set_security_headers.
            "csp_nonce": _csp_nonce(),
            "oidc_enabled": bool(app.config.get("OIDC_CLIENT_ID")),
            "app_version": __version__,
            # The Splashtop queue shows in the menu once a token is set, or
            # once it holds anything, so turning the token off does not hide
            # CVEs already on risks.
            "splashtop_enabled": _splashtop_visible(app),
            # Admin sync links show only when the integration has credentials.
            # A sync page with no key behind it is a button that can only fail.
            "spotlight_configured": bool(app.config.get("FALCON_CLIENT_ID")
                                         and app.config.get("FALCON_CLIENT_SECRET")),
            "splashtop_configured": bool(app.config.get("SPLASHTOP_API_TOKEN")),
            "jamf_configured": _jamf_configured(app),
            # Like Splashtop: the posture page stays once it holds data, so
            # removing the credentials does not hide findings already on risks.
            "jamf_enabled": _jamf_visible(app),
        }

    logging.basicConfig(level=logging.INFO)
    return app


def _csp_nonce():
    """This request's script nonce, made on first use. Lazy, not a
    before_request hook, so a response that fails before the hooks run (a 413
    raised while the form is read) still gets a matching header and page."""
    from flask import g
    if "csp_nonce" not in g:
        import secrets
        g.csp_nonce = secrets.token_urlsafe(16)
    return g.csp_nonce


def oidc_tenant_is_shared(discovery_url):
    """True for an Entra discovery URL on a multi-tenant endpoint, which signs
    in accounts from any Microsoft tenant, or any personal account."""
    from urllib.parse import urlsplit
    parts = [p for p in urlsplit(discovery_url or "").path.split("/") if p]
    return bool(parts) and parts[0].lower() in ("common", "organizations", "consumers")


def oidc_groups_configured(cfg):
    return any(cfg.get(k) for k in ("OIDC_ADMIN_GROUP", "OIDC_OPERATOR_GROUP",
                                    "OIDC_VIEWER_GROUP"))


def _setup_oidc(app):
    from authlib.integrations.flask_client import OAuth
    oauth = OAuth(app)
    oauth.register(
        name="oidc",
        client_id=app.config["OIDC_CLIENT_ID"],
        client_secret=app.config["OIDC_CLIENT_SECRET"],
        server_metadata_url=app.config["OIDC_DISCOVERY_URL"],
        client_kwargs={"scope": "openid email profile"},
    )
    app.extensions["oauth"] = oauth

    # With no group mapped, every account the identity provider signs in gets
    # in as a viewer, and viewers see the whole register. Say so at startup,
    # where an admin will see it. On a multi-tenant endpoint that would be
    # anyone with a Microsoft account, so sign-in is refused instead (see
    # auth_routes.oidc_callback). REVIEW-2026-12-17.md 2.2.
    if not oidc_groups_configured(app.config):
        if oidc_tenant_is_shared(app.config.get("OIDC_DISCOVERY_URL")):
            app.logger.error(
                "SSO sign-in is refused: OIDC_DISCOVERY_URL is a multi-tenant "
                "endpoint and no OIDC_*_GROUP is set, which would admit any "
                "Microsoft account. Use your tenant ID in the URL, or map a group. "
                "See ADMIN_GUIDE.md section 8.")
        else:
            app.logger.warning(
                "SSO: no OIDC_ADMIN_GROUP, OIDC_OPERATOR_GROUP, or OIDC_VIEWER_GROUP "
                "is set, so every user your identity provider signs in gets in as "
                "a viewer and can read the whole register. Set OIDC_VIEWER_GROUP "
                "to limit who can sign in.")


def _splashtop_visible(app):
    if app.config.get("SPLASHTOP_API_TOKEN"):
        return True
    try:
        from .models_splashtop import SplashtopVulnerability
        return db.session.query(SplashtopVulnerability.id).first() is not None
    except Exception:  # noqa: BLE001 -- a menu link is not worth a 500
        return False


def _jamf_configured(app):
    cfg = app.config
    return bool(cfg.get("JAMF_URL") and cfg.get("JAMF_CLIENT_ID")
                and cfg.get("JAMF_CLIENT_SECRET"))


def _jamf_visible(app):
    if _jamf_configured(app):
        return True
    try:
        from .models_jamf import JamfComputer
        return db.session.query(JamfComputer.id).first() is not None
    except Exception:  # noqa: BLE001 -- a menu link is not worth a 500
        return False


def _start_scheduler(app):
    """Background jobs: daily notification email, nightly Spotlight pull.

    Each job is added only when its own config says so, so enabling the
    Spotlight sync does not switch on notification email as a side effect,
    and a deployment with neither configured starts no scheduler at all.
    """
    try:
        from apscheduler.schedulers.background import BackgroundScheduler

        scheduler = BackgroundScheduler()

        from .email_utils import mail_configured
        if mail_configured(app.config):
            from .email_utils import run_daily_notifications
            scheduler.add_job(
                func=run_daily_notifications,
                args=[app],
                trigger="cron",
                hour=7,
                minute=0,
                id="daily_notifications",
                replace_existing=True,
            )

        if app.config.get("SPOTLIGHT_SYNC_ENABLED"):
            from .spotlight.ingest import run_sync_job
            scheduler.add_job(
                func=run_sync_job,
                args=[app],
                trigger="cron",
                hour=int(app.config.get("SPOTLIGHT_SYNC_HOUR", 5)),
                minute=int(app.config.get("SPOTLIGHT_SYNC_MINUTE", 30)),
                id="spotlight_sync",
                replace_existing=True,
                # A pull against a large tenant can outlast its own window.
                # Skip the next fire rather than stacking two syncs writing
                # the same rows.
                max_instances=1,
                coalesce=True,
                misfire_grace_time=3600,
            )
            app.logger.info(
                "Spotlight sync scheduled daily at %02d:%02d",
                app.config.get("SPOTLIGHT_SYNC_HOUR", 5),
                app.config.get("SPOTLIGHT_SYNC_MINUTE", 30),
            )

        if app.config.get("SPLASHTOP_SYNC_ENABLED"):
            from .splashtop.ingest import run_sync_job as run_splashtop_job
            scheduler.add_job(
                func=run_splashtop_job,
                args=[app],
                trigger="cron",
                hour=int(app.config.get("SPLASHTOP_SYNC_HOUR", 5)),
                minute=int(app.config.get("SPLASHTOP_SYNC_MINUTE", 45)),
                id="splashtop_sync",
                replace_existing=True,
                max_instances=1,
                coalesce=True,
                misfire_grace_time=3600,
            )
            app.logger.info(
                "Splashtop sync scheduled daily at %02d:%02d",
                app.config.get("SPLASHTOP_SYNC_HOUR", 5),
                app.config.get("SPLASHTOP_SYNC_MINUTE", 45),
            )

        if app.config.get("JAMF_SYNC_ENABLED"):
            from .jamf.ingest import run_sync_job as run_jamf_job
            scheduler.add_job(
                func=run_jamf_job,
                args=[app],
                trigger="cron",
                hour=int(app.config.get("JAMF_SYNC_HOUR", 5)),
                minute=int(app.config.get("JAMF_SYNC_MINUTE", 15)),
                id="jamf_sync",
                replace_existing=True,
                max_instances=1,
                coalesce=True,
                misfire_grace_time=3600,
            )
            app.logger.info(
                "Jamf sync scheduled daily at %02d:%02d",
                app.config.get("JAMF_SYNC_HOUR", 5),
                app.config.get("JAMF_SYNC_MINUTE", 15),
            )

        if not scheduler.get_jobs():
            return

        scheduler.start()
        import atexit
        atexit.register(lambda: scheduler.shutdown())
    except Exception as exc:
        app.logger.warning("Scheduler failed to start: %s", exc)
