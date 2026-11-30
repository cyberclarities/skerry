import io
import os
import shutil
import sqlite3
import tempfile
from datetime import datetime, timezone

from flask import (Blueprint, render_template, redirect, url_for,
                   request, flash, send_file, current_app, abort)
from flask_login import current_user
from app.models import db, LookupItem
from app.decorators import admin_required


def _back(category=None):
    """Redirect to the settings page, landing on the correct tab if known."""
    base = url_for("settings.manage")
    if category:
        return redirect(f"{base}#tab-{category}")
    return redirect(base)

settings_bp = Blueprint("settings", __name__, url_prefix="/settings")

# Human-readable labels for each managed category
LOOKUP_CATEGORIES = {
    "threat_actor_type": "Threat Actor Types",
    "attack_vector":     "Attack Vectors",
    "threat_intel_source": "Threat Intel Sources",
    "risk_owner":        "Risk Owners",
}


@settings_bp.route("/")
@admin_required
def manage():
    items = (
        LookupItem.query
        .filter(LookupItem.category.in_(LOOKUP_CATEGORIES.keys()))
        .order_by(LookupItem.category, LookupItem.display_order, LookupItem.value)
        .all()
    )
    grouped = {cat: [] for cat in LOOKUP_CATEGORIES}
    for item in items:
        grouped[item.category].append(item)

    return render_template(
        "settings/manage.html",
        grouped=grouped,
        labels=LOOKUP_CATEGORIES,
    )


@settings_bp.route("/lookup/add", methods=["POST"])
@admin_required
def add_item():
    category = request.form.get("category", "").strip()
    value = request.form.get("value", "").strip()

    if category not in LOOKUP_CATEGORIES:
        flash("Invalid category.", "danger")
        return _back()

    if not value:
        flash("Value cannot be blank.", "danger")
        return _back(category)

    existing = LookupItem.query.filter_by(category=category, value=value).first()
    if existing:
        if not existing.is_active:
            existing.is_active = True
            db.session.commit()
            flash(f"'{value}' re-enabled.", "success")
        else:
            flash(f"'{value}' already exists in {LOOKUP_CATEGORIES[category]}.", "warning")
        return _back(category)

    max_order = db.session.query(db.func.max(LookupItem.display_order)).filter_by(
        category=category
    ).scalar() or 0

    item = LookupItem(category=category, value=value, display_order=max_order + 1)
    db.session.add(item)
    db.session.commit()
    flash(f"'{value}' added to {LOOKUP_CATEGORIES[category]}.", "success")
    return _back(category)


@settings_bp.route("/lookup/<int:item_id>/edit", methods=["POST"])
@admin_required
def edit_item(item_id):
    item = db.get_or_404(LookupItem, item_id)
    new_value = request.form.get("value", "").strip()

    if not new_value:
        flash("Value cannot be blank.", "danger")
        return _back(item.category)

    conflict = LookupItem.query.filter(
        LookupItem.category == item.category,
        LookupItem.value == new_value,
        LookupItem.id != item.id,
    ).first()
    if conflict:
        flash(f"'{new_value}' already exists in that list.", "warning")
        return _back(item.category)

    item.value = new_value
    db.session.commit()
    flash(f"Updated to '{new_value}'.", "success")
    return _back(item.category)


@settings_bp.route("/lookup/<int:item_id>/delete", methods=["POST"])
@admin_required
def delete_item(item_id):
    item = db.get_or_404(LookupItem, item_id)
    category = item.category
    item.is_active = False  # soft-delete so existing risk records aren't orphaned
    db.session.commit()
    flash(f"'{item.value}' removed from {LOOKUP_CATEGORIES.get(category, category)}.", "warning")
    return _back(category)


@settings_bp.route("/db/download")
@admin_required
def db_download():
    """Stream the live SQLite database as a timestamped file download."""
    from sqlalchemy.engine import make_url
    url = make_url(current_app.config["SQLALCHEMY_DATABASE_URI"])
    db_path = url.database

    if not os.path.isfile(db_path):
        flash("Database file not found on disk.", "danger")
        return _back("database")

    # The file holds password hashes and raw Falcon payloads. Leave a trace.
    current_app.logger.warning(
        "AUDIT database downloaded by %s (user id %s) from %s",
        current_user.username or current_user.email, current_user.id,
        request.remote_addr,
    )
    filename = f"risk_register_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}.db"

    # Do not stream the live file. A write landing mid-download (the
    # Spotlight sync, the daily snapshot, a user saving a risk) can change
    # the file under the transfer, so the browser sees a body that does not
    # match Content-Length and reports a network error, or worse, finishes
    # with a torn copy that will not restore. Sending a path also hands the
    # transfer to gunicorn's sendfile(), which misbehaves on Docker bind
    # mounts. SQLite's backup API takes a consistent copy instead; it is
    # sent from memory, the same way the Excel export is.
    fd, snap_path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    try:
        src = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=30)
        dst = sqlite3.connect(snap_path)
        try:
            src.backup(dst)
        finally:
            dst.close()
            src.close()
        with open(snap_path, "rb") as fh:
            payload = fh.read()
    except (sqlite3.Error, OSError):
        current_app.logger.exception("Database backup failed")
        flash("The database backup could not be created. Check the server log.", "danger")
        return _back("database")
    finally:
        try:
            os.remove(snap_path)
        except OSError:
            pass

    response = send_file(
        io.BytesIO(payload),
        as_attachment=True,
        download_name=filename,
        mimetype="application/octet-stream",
        max_age=0,
    )
    response.headers["Cache-Control"] = "no-store"
    # Behind Nginx (Stile), a response bigger than the proxy's memory buffers
    # spills to a temp file. If the proxy cannot write that file, the
    # download is cut off and the browser leaves a .crdownload behind. Ask
    # Nginx to pass this one straight through instead. Caddy ignores it.
    response.headers["X-Accel-Buffering"] = "no"
    return response


@settings_bp.route("/db/import", methods=["POST"])
@admin_required
def db_import():
    """Replace the live database with an uploaded SQLite file."""
    from sqlalchemy.engine import make_url

    current_app.logger.warning(
        "AUDIT database import attempted by %s (user id %s) from %s",
        current_user.username or current_user.email, current_user.id,
        request.remote_addr,
    )
    uploaded = request.files.get("db_file")
    if not uploaded or not uploaded.filename:
        flash("No file selected.", "danger")
        return _back("database")

    if not uploaded.filename.lower().endswith(".db"):
        flash("File must have a .db extension.", "danger")
        return _back("database")

    # Write to a temp file so we can validate before touching anything live.
    tmp_fd, tmp_path = tempfile.mkstemp(suffix=".db")
    try:
        os.close(tmp_fd)
        uploaded.save(tmp_path)

        # Validate SQLite magic bytes.
        with open(tmp_path, "rb") as f:
            magic = f.read(16)
        if not magic.startswith(b"SQLite format 3"):
            flash("Uploaded file is not a valid SQLite database.", "danger")
            return _back("database")

        # Validate that all expected tables are present.
        conn = sqlite3.connect(tmp_path)
        try:
            tables = {
                row[0]
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                ).fetchall()
            }
        finally:
            conn.close()

        required = {
            "users", "risks", "audit_log", "trend_log",
            "vulnerability_findings", "nist_csf_reference", "lookup_items",
        }
        missing = required - tables
        if missing:
            flash(
                f"Database is missing required tables: {', '.join(sorted(missing))}. "
                "This may be from an incompatible version.",
                "danger",
            )
            return _back("database")

        # Back up the current database before replacing it.
        url = make_url(current_app.config["SQLALCHEMY_DATABASE_URI"])
        db_path = url.database
        if os.path.isfile(db_path):
            backup_path = (
                db_path + f".backup_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}"
            )
            shutil.copy2(db_path, backup_path)
            current_app.logger.info("DB backup created: %s", backup_path)

        # Close all pooled connections, then swap the file.
        db.engine.dispose()
        shutil.move(tmp_path, db_path)
        tmp_path = None  # prevent cleanup in finally block

        # An older export predates the Spotlight tables. Create anything
        # missing now, rather than erroring on the ingest pages until the
        # next restart. create_all only adds; it never alters a table.
        # Then apply the same queue cleanup a restart would: merge duplicate
        # host+CVE rows and drop findings below the configured severities.
        db.create_all()
        # The imported database has its own snapshot history; let the next
        # request take today's row if it has none.
        current_app.extensions.pop("snapshot_day", None)
        from app.spotlight.maintenance import dedupe_and_prune
        dedupe_and_prune(current_app.config.get("SPOTLIGHT_SEVERITIES") or ("CRITICAL", "HIGH"))
        current_app.logger.warning(
            "AUDIT database replaced by %s (user id %s)",
            current_user.username or current_user.email, current_user.id,
        )

        flash(
            "Database imported successfully. A backup of the previous database "
            "was saved alongside the data file.",
            "success",
        )

    except Exception as exc:
        current_app.logger.error("DB import failed: %s", exc)
        flash("Import failed. The previous database is unchanged; see the "
              "application log for details.", "danger")
    finally:
        if tmp_path and os.path.exists(tmp_path):
            os.unlink(tmp_path)

    return _back("database")


@settings_bp.route("/lookup/<int:item_id>/reorder", methods=["POST"])
@admin_required
def reorder_item(item_id):
    item = db.get_or_404(LookupItem, item_id)
    direction = request.form.get("direction")
    peers = (
        LookupItem.query
        .filter_by(category=item.category, is_active=True)
        .order_by(LookupItem.display_order, LookupItem.value)
        .all()
    )
    idx = next((i for i, p in enumerate(peers) if p.id == item.id), None)
    if idx is None:
        return _back(item.category)

    swap_idx = idx - 1 if direction == "up" else idx + 1
    if 0 <= swap_idx < len(peers):
        peers[idx].display_order, peers[swap_idx].display_order = (
            peers[swap_idx].display_order,
            peers[idx].display_order,
        )
        db.session.commit()
    return _back(item.category)


# ── Email Settings ───────────────────────────────────────────────────────
@settings_bp.route("/email", methods=["GET", "POST"])
@admin_required
def email_settings():
    """What Skerry sends by email: the Service Desk ticket and the daily
    notices. The mail server itself stays in .env; see app/app_settings.py
    for why."""
    from app import app_settings as s
    from app import ticketing
    from app.email_utils import TRANSPORTS, mail_configured, mail_from, mail_problem, transport

    if request.method == "POST":
        form = request.form
        enabled = form.get("ticket_enabled") == "1"
        address = (form.get("ticket_address") or "").strip()
        rule = form.get("ticket_auto_send") or "off"
        fields = [f for f in form.getlist("ticket_fields") if f in s.TICKET_OPTIONAL_FIELDS]

        if rule not in s.AUTO_SEND_RULES:
            abort(400)
        if address:
            from email_validator import EmailNotValidError, validate_email
            try:
                address = validate_email(address, check_deliverability=False).normalized
            except EmailNotValidError as exc:
                flash(f"The Service Desk address is not valid: {exc}", "danger")
                return redirect(url_for("settings.email_settings"))
        if enabled and not address:
            flash("Add the Service Desk address before switching ticketing on.", "danger")
            return redirect(url_for("settings.email_settings"))

        values = {
            s.TICKET_ENABLED: "1" if enabled else "0",
            s.TICKET_ADDRESS: address,
            s.TICKET_AUTO_SEND: rule,
            s.TICKET_FIELDS: ",".join(f for f in s.TICKET_OPTIONAL_FIELDS if f in fields),
        }
        for key in s.NOTICES:
            values[key] = "1" if form.get(key) == "1" else "0"

        changed = s.set_many(values, current_user)
        db.session.commit()
        flash("Email settings saved." if changed else "No changes to save.",
              "success" if changed else "info")
        return redirect(url_for("settings.email_settings"))

    when, who = s.last_changed()
    return render_template(
        "settings/email.html",
        ticket=ticketing.status(),
        auto_send=s.get(s.TICKET_AUTO_SEND),
        auto_rules=s.AUTO_SEND_RULES,
        fields_on=s.ticket_fields(),
        optional_fields=s.TICKET_OPTIONAL_FIELDS,
        notices={k: (label, s.get_bool(k)) for k, label in s.NOTICES.items()},
        smtp=mail_configured(),
        smtp_from=mail_from(),
        mail_transport=TRANSPORTS.get(transport(), transport()),
        mail_problem=mail_problem(),
        last_when=when,
        last_who=who,
    )


@settings_bp.route("/email/test", methods=["POST"])
@admin_required
def email_test():
    """Send a sample risk, marked TEST, with the saved choices."""
    from app import ticketing
    error = ticketing.send_test(current_user)
    if error:
        flash(f"The test did not go: {error}", "danger")
    else:
        flash("Test sent. Check that the incident arrived in the Service Desk "
              "and that the fields read correctly, then close it.", "success")
    return redirect(url_for("settings.email_settings"))
