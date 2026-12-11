"""Pull Jamf computer inventory and re-run the posture checks.

The rules, stated once:

  * One row per Mac, keyed on Jamf's computer id. A re-run updates it.

  * A Mac missing from a pull is marked gone only when the pull reached the
    end of Jamf's list and returned at least one computer. A pull that
    stops short is recorded as "partial" and removes nothing that night,
    so a timeout cannot make a fleet of failing Macs look fixed.

  * After the pull, the checks re-run over every Mac still present (see
    posture.py). A Mac that leaves Jamf has its findings closed.

  * Triage state and risk links belong to people. A sync never writes them,
    and it never writes to a risk.
"""

import json
import logging
import threading
from datetime import datetime, timezone

from ..models import db
from ..models_jamf import JamfComputer, JamfSyncRun
from . import posture
from .client import JamfClient, JamfError, parse_time

log = logging.getLogger(__name__)

COMMIT_EVERY = 500


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def client_from_config(config):
    return JamfClient(
        url=config.get("JAMF_URL"),
        client_id=config.get("JAMF_CLIENT_ID"),
        client_secret=config.get("JAMF_CLIENT_SECRET"),
        timeout=int(config.get("JAMF_HTTP_TIMEOUT", 60)),
    )


def _section(record, name):
    value = record.get(name)
    return value if isinstance(value, dict) else {}


def _filevault(disk):
    """True, False, or None when Jamf does not say.

    Newer servers send diskEncryption.fileVault2Enabled. Older ones only
    give the boot partition's state, ENCRYPTED or something else.
    """
    flag = disk.get("fileVault2Enabled")
    if isinstance(flag, bool):
        return flag
    boot = disk.get("bootPartitionEncryptionDetails")
    state = str((boot or {}).get("partitionFileVault2State") or "").upper()
    if state == "ENCRYPTED":
        return True
    if state in ("UNENCRYPTED", "NOT_ENCRYPTED", "DECRYPTED"):
        return False
    return None


def upsert(record, existing=None):
    """Create or refresh one Mac. Returns (row, 'created' | 'updated')."""
    jamf_id = str(record.get("id") or "").strip()
    if not jamf_id:
        raise ValueError("record has no id")
    general = _section(record, "general")
    hardware = _section(record, "hardware")
    os_info = _section(record, "operatingSystem")
    disk = _section(record, "diskEncryption")
    who = _section(record, "userAndLocation")

    row = existing or JamfComputer.query.filter_by(jamf_id=jamf_id).first()
    action = "updated"
    if row is None:
        row = JamfComputer(jamf_id=jamf_id, first_seen_at=_now())
        db.session.add(row)
        action = "created"

    row.udid = record.get("udid") or row.udid
    row.name = (general.get("name") or row.name or "")[:255] or None
    row.serial_number = hardware.get("serialNumber") or row.serial_number
    row.model = (hardware.get("model") or row.model or "")[:255] or None
    row.username = (who.get("username") or row.username or "")[:255] or None
    managed = (general.get("remoteManagement") or {}).get("managed")
    row.managed = managed if isinstance(managed, bool) else row.managed

    row.os_version = os_info.get("version") or None
    row.os_build = os_info.get("build") or None
    row.os_rsr = os_info.get("rapidSecurityResponse") or None
    row.filevault_enabled = _filevault(disk)
    row.last_contact_at = parse_time(general.get("lastContactTime"))
    row.last_enrolled_at = parse_time(general.get("lastEnrolledDate"))

    row.present = True
    row.last_seen_at = _now()
    try:
        row.raw_payload = json.dumps(record)[:50000]
    except (TypeError, ValueError):
        row.raw_payload = None
    return row, action


def run_sync(app, trigger="scheduled", user_id=None, max_pages=None):
    """Pull Jamf into the computer table, then re-run the checks."""
    config = app.config
    run = JamfSyncRun(trigger=trigger, status="running", run_by_id=user_id,
                      started_at=_now())
    db.session.add(run)
    db.session.commit()

    page_size = int(config.get("JAMF_PAGE_SIZE", 500))
    if max_pages is None:
        max_pages = int(config.get("JAMF_MAX_PAGES", 200))

    seen = set()
    try:
        client = client_from_config(config)
        existing = {c.jamf_id: c for c in JamfComputer.query.all()}
        pending = 0
        for page, rows in client.iter_computers(page_size=page_size, max_pages=max_pages):
            run.pages_fetched = page
            run.endpoint = client.inventory_path
            for record in rows:
                run.records_fetched += 1
                jamf_id = str(record.get("id") or "").strip()
                try:
                    with db.session.begin_nested():
                        row, action = upsert(record, existing.get(jamf_id))
                    existing[row.jamf_id] = row
                    seen.add(row.jamf_id)
                    if action == "created":
                        run.created += 1
                    else:
                        run.updated += 1
                except Exception as exc:  # noqa: BLE001 -- one bad record, not the run
                    run.parse_errors += 1
                    if jamf_id:
                        seen.add(jamf_id)   # a bad record is not a removed Mac
                    log.warning("Skipped Jamf record %s: %s", jamf_id or "<no id>", exc)
                pending += 1
                if pending >= COMMIT_EVERY:
                    db.session.commit()
                    pending = 0
            db.session.commit()
            pending = 0

        trustworthy = client.complete is True and run.records_fetched > 0
        if trustworthy:
            for row in existing.values():
                if row.present and row.jamf_id not in seen:
                    row.present = False
                    run.removed += 1
        else:
            of_total = f" of {client.total:,}" if client.total is not None else ""
            if client.stop_reason == "max_pages":
                why = (f"the run hit the page cap ({max_pages:,} pages of {page_size}); "
                       f"raise JAMF_MAX_PAGES")
            elif client.stop_reason == "short_page":
                why = "Jamf returned a short page before its stated total"
            else:
                why = "Jamf returned no computers"
            run.error_message = (
                f"Partial: {run.records_fetched:,}{of_total} computers seen, and {why}. "
                f"No Mac was marked removed this run.")[:2000]

        run.findings_opened, run.findings_closed = posture.evaluate()
        run.status = "success" if trustworthy else "partial"
        run.finished_at = _now()
        db.session.commit()
        log.info("Jamf sync %s: %s fetched, %s new, %s updated, %s removed, %s skipped; "
                 "%s findings opened, %s closed.", run.status, run.records_fetched,
                 run.created, run.updated, run.removed, run.parse_errors,
                 run.findings_opened, run.findings_closed)

    except JamfError as exc:
        db.session.rollback()
        run = db.session.get(JamfSyncRun, run.id)
        run.status, run.error_message, run.finished_at = "failed", str(exc)[:2000], _now()
        db.session.commit()
        log.error("Jamf sync failed: %s", exc)
    except Exception as exc:
        db.session.rollback()
        run = db.session.get(JamfSyncRun, run.id)
        run.status = "failed"
        run.error_message = f"Unexpected error: {exc}"[:2000]
        run.finished_at = _now()
        db.session.commit()
        log.exception("Jamf sync failed unexpectedly")
    return run


# -- threading, same shape as the other syncs ---------------------------------
_sync_lock = threading.Lock()
INTERRUPTED = "Interrupted: the app stopped or restarted before this sync finished."


def run_sync_job(app):
    if not _sync_lock.acquire(blocking=False):
        log.warning("Scheduled Jamf sync skipped: another is running.")
        return
    try:
        with app.app_context():
            run_sync(app, trigger="scheduled")
    finally:
        _sync_lock.release()


def start_background_sync(app, user_id=None):
    if not _sync_lock.acquire(blocking=False):
        return None, "A Jamf sync is already running. Wait for it to finish."
    try:
        if JamfSyncRun.query.filter_by(status="running").first() is not None:
            _sync_lock.release()
            return None, ("A Jamf sync is already running. Wait for it, or restart "
                          "the app if it has stopped responding.")
    except Exception:
        _sync_lock.release()
        raise

    def work():
        try:
            with app.app_context():
                run_sync(app, trigger="manual", user_id=user_id)
        except Exception:
            log.exception("Background Jamf sync crashed")
        finally:
            _sync_lock.release()

    thread = threading.Thread(target=work, name="jamf-sync", daemon=True)
    thread.start()
    return thread, "Jamf sync started. This page refreshes until it finishes."


def mark_interrupted_runs():
    stale = JamfSyncRun.query.filter_by(status="running").all()
    for run in stale:
        run.status, run.error_message, run.finished_at = "failed", INTERRUPTED, _now()
    if stale:
        db.session.commit()
    return len(stale)
