"""Write Splashtop team CVEs into the staging table.

The rules, stated once:

  * One row per CVE, keyed on the CVE id. A re-run updates the row.

  * A CVE is **created** only if its CVSS level is in SPLASHTOP_SEVERITIES
    (default critical, high), or it is on the CISA KEV list and
    SPLASHTOP_INCLUDE_KEV is on. A row that already exists is always
    updated, whatever its level, so a CVE rescored below High is still
    known to be open. A rescore is not a patch.

  * Open means Splashtop lists the CVE with at least one affected computer.
    Splashtop listing it with zero computers is a close. So is a complete
    pull that stops returning it.

  * Absence closes nothing unless the pull reached Splashtop's last page and
    returned at least one row. A pull that stops short is recorded as
    "partial", and nothing is closed by absence that night.

  * A closed CVE that comes back is a reopen. If it was elevated and its
    copy on the risk says Remediated, the copy goes back to Open, with an
    audit entry.

  * Triage state belongs to people. A sync never writes `ingest_state`.
"""

import json
import logging
import threading
from datetime import datetime, timezone

from ..models import AuditLog, VulnerabilityFinding, db
from ..models_splashtop import (
    STATE_CLOSED,
    STATE_OPEN,
    SplashtopSyncRun,
    SplashtopVulnerability,
)
from .client import SplashtopClient, SplashtopError, parse_date

log = logging.getLogger(__name__)

DEFAULT_SEVERITIES = ("CRITICAL", "HIGH")
COMMIT_EVERY = 500


def _now():
    """Naive UTC, matching the rest of the app."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def client_from_config(config):
    return SplashtopClient(
        token=config.get("SPLASHTOP_API_TOKEN"),
        region=config.get("SPLASHTOP_REGION", "us"),
        base_url=config.get("SPLASHTOP_BASE_URL") or None,
        team_id=config.get("SPLASHTOP_TEAM_ID") or None,
        timeout=int(config.get("SPLASHTOP_HTTP_TIMEOUT", 60)),
    )


def _float(value):
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _int(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def keep(record, severities, include_kev):
    level = str(record.get("cvss_level") or "").strip().upper()
    return level in severities or (include_kev and bool(record.get("in_cisa_kev")))


def upsert(record, existing=None):
    """Create or refresh one row. Returns (row, action).

    action: created | updated | closed | reopened
    """
    cve = str(record.get("cve_name") or "").strip().upper()
    if not cve:
        raise ValueError("record has no cve_name")
    row = existing or SplashtopVulnerability.query.filter_by(cve_id=cve).first()
    action = "updated"
    if row is None:
        row = SplashtopVulnerability(cve_id=cve, first_seen_at=_now(), ingest_count=0,
                                     state=STATE_OPEN)
        db.session.add(row)
        action = "created"
    was_open = row.is_open if action == "updated" else None

    row.splashtop_id = _int(record.get("id")) or row.splashtop_id
    score = _float(record.get("cvss"))
    row.cvss = score if score is not None else row.cvss
    row.cvss_level = (record.get("cvss_level") or row.cvss_level or "").lower() or None
    row.risk_level = (record.get("risk_level") or row.risk_level or "").lower() or None
    if "in_cisa_kev" in record:
        row.in_cisa_kev = bool(record.get("in_cisa_kev"))
    row.published_on = parse_date(record.get("published_on")) or row.published_on
    row.ai_summary = record.get("ai_summary") or row.ai_summary
    row.remediation_status = record.get("remediation_status") or row.remediation_status
    row.remediation_deadline = parse_date(record.get("remediation_deadline"))
    row.remediation_days_remaining = _int(record.get("remediation_days_remaining"))

    count = _int(record.get("computers_count"))
    row.computers_count = count if count is not None else (row.computers_count or 0)
    row.peak_computers = max(row.peak_computers or 0, row.computers_count or 0)
    row.last_seen_at = _now()
    row.ingest_count = (row.ingest_count or 0) + 1
    try:
        row.raw_payload = json.dumps(record)[:50000]
    except (TypeError, ValueError):
        row.raw_payload = None

    # Zero computers is Splashtop saying nobody has it any more.
    if (row.computers_count or 0) > 0:
        row.state, row.closed_at = STATE_OPEN, None
    else:
        row.state = STATE_CLOSED
        row.closed_at = row.closed_at or _now()

    if action == "updated":
        if was_open and not row.is_open:
            action = "closed"
        elif was_open is False and row.is_open:
            action = "reopened"
    return row, action


def run_sync(app, trigger="scheduled", user_id=None, max_pages=None):
    """Pull Splashtop into staging. Always leaves a finished run row."""
    config = app.config
    run = SplashtopSyncRun(trigger=trigger, status="running", run_by_id=user_id,
                           started_at=_now())
    db.session.add(run)
    db.session.commit()

    severities = tuple(s.upper() for s in (config.get("SPLASHTOP_SEVERITIES")
                                            or DEFAULT_SEVERITIES))
    include_kev = bool(config.get("SPLASHTOP_INCLUDE_KEV", True))
    page_size = int(config.get("SPLASHTOP_PAGE_SIZE", 500))
    if max_pages is None:
        max_pages = int(config.get("SPLASHTOP_MAX_PAGES", 200))

    seen = set()
    reopened_ids = []
    try:
        client = client_from_config(config)
        existing = {r.cve_id: r for r in SplashtopVulnerability.query.all()}
        pending = 0
        for page, rows in client.iter_vulnerabilities(page_size=page_size,
                                                      max_pages=max_pages):
            run.pages_fetched = page
            run.team_id = client.team_id
            for record in rows:
                run.records_fetched += 1
                cve = str(record.get("cve_name") or "").strip().upper()
                if cve:
                    seen.add(cve)
                row = existing.get(cve)
                if row is None and not keep(record, severities, include_kev):
                    run.below_severity += 1
                    continue
                try:
                    with db.session.begin_nested():
                        row, action = upsert(record, row)
                    existing[row.cve_id] = row
                    if action == "created":
                        run.created += 1
                    elif action == "closed":
                        run.closed += 1
                    elif action == "reopened":
                        run.reopened += 1
                        if row.vuln_finding_id is not None:
                            reopened_ids.append(row.id)
                    else:
                        run.updated += 1
                except Exception as exc:  # noqa: BLE001 -- one bad row, not the run
                    run.parse_errors += 1
                    log.warning("Skipped Splashtop record %s: %s", cve or "<no cve>", exc)
                pending += 1
                if pending >= COMMIT_EVERY:
                    db.session.commit()
                    pending = 0
            db.session.commit()
            pending = 0

        trustworthy = client.complete is True and run.records_fetched > 0
        if trustworthy:
            now = _now()
            for row in existing.values():
                if row.is_open and row.cve_id not in seen:
                    row.state, row.closed_at = STATE_CLOSED, now
                    run.closed += 1
        else:
            of_total = f" of {client.total:,}" if client.total is not None else ""
            if client.stop_reason == "max_pages":
                why = (f"the run hit the page cap ({max_pages:,} pages of {page_size}); "
                       f"raise SPLASHTOP_MAX_PAGES")
            elif client.stop_reason == "empty_page":
                why = "Splashtop returned an empty page before its stated last page"
            else:
                why = "Splashtop returned no CVEs"
            run.error_message = (
                f"Partial: {run.records_fetched:,}{of_total} CVEs seen, and {why}. "
                f"Nothing was closed by absence this run.")[:2000]
        run.status = "success" if trustworthy else "partial"
        run.finished_at = _now()
        db.session.commit()

        remediated = sync_elevated_statuses()
        restored = reopen_elevated(reopened_ids)
        log.info("Splashtop sync %s: %s fetched, %s new, %s updated, %s closed, "
                 "%s reopened, %s below severity, %s skipped; %s copies Remediated, "
                 "%s set back to Open.", run.status, run.records_fetched, run.created,
                 run.updated, run.closed, run.reopened, run.below_severity,
                 run.parse_errors, remediated, restored)

    except SplashtopError as exc:
        db.session.rollback()
        run = db.session.get(SplashtopSyncRun, run.id)
        run.status, run.error_message, run.finished_at = "failed", str(exc)[:2000], _now()
        db.session.commit()
        log.error("Splashtop sync failed: %s", exc)
    except Exception as exc:
        db.session.rollback()
        run = db.session.get(SplashtopSyncRun, run.id)
        run.status = "failed"
        run.error_message = f"Unexpected error: {exc}"[:2000]
        run.finished_at = _now()
        db.session.commit()
        log.exception("Splashtop sync failed unexpectedly")
    return run


# -- keeping risk copies honest ----------------------------------------------
def _audit(copied, old, new, why):
    db.session.add(AuditLog(
        risk_id=copied.risk_id, user_id=None, action="updated",
        field_name=f"Vulnerability {copied.cve_id} status",
        old_value=old, new_value=f"{new} ({why})"[:2000]))


def sync_elevated_statuses():
    """Flip a risk's copy to Remediated when Splashtop says the CVE closed.

    Only ever Open -> Remediated. Never touches severity or dates an
    operator may have corrected by hand.
    """
    updated = 0
    for row in SplashtopVulnerability.query.filter(
            SplashtopVulnerability.vuln_finding_id.isnot(None),
            SplashtopVulnerability.state == STATE_CLOSED).all():
        copied = db.session.get(VulnerabilityFinding, row.vuln_finding_id)
        if copied is None or copied.status == "Remediated":
            continue
        _audit(copied, copied.status, "Remediated",
               "Splashtop no longer reports it on any computer")
        copied.status = "Remediated"
        updated += 1
    if updated:
        db.session.commit()
    return updated


def reopen_elevated(row_ids):
    """Set a risk's copy back to Open when its CVE returns in Splashtop."""
    updated = 0
    for rid in row_ids:
        row = db.session.get(SplashtopVulnerability, rid)
        if row is None or row.vuln_finding_id is None:
            continue
        copied = db.session.get(VulnerabilityFinding, row.vuln_finding_id)
        if copied is None or copied.status != "Remediated":
            continue
        _audit(copied, "Remediated", "Open",
               f"Splashtop reports it again on {row.computers_count} computer(s)")
        copied.status = "Open"
        updated += 1
    if updated:
        db.session.commit()
    return updated


# -- threading, same shape as the Spotlight sync ------------------------------
_sync_lock = threading.Lock()
INTERRUPTED = "Interrupted: the app stopped or restarted before this sync finished."


def run_sync_job(app):
    if not _sync_lock.acquire(blocking=False):
        log.warning("Scheduled Splashtop sync skipped: another is running.")
        return
    try:
        with app.app_context():
            run_sync(app, trigger="scheduled")
    finally:
        _sync_lock.release()


def start_background_sync(app, user_id=None):
    if not _sync_lock.acquire(blocking=False):
        return None, "A Splashtop sync is already running. Wait for it to finish."
    try:
        if SplashtopSyncRun.query.filter_by(status="running").first() is not None:
            _sync_lock.release()
            return None, ("A Splashtop sync is already running. Wait for it, or restart "
                          "the app if it has stopped responding.")
    except Exception:
        _sync_lock.release()
        raise

    def work():
        try:
            with app.app_context():
                run_sync(app, trigger="manual", user_id=user_id)
        except Exception:
            log.exception("Background Splashtop sync crashed")
        finally:
            _sync_lock.release()

    thread = threading.Thread(target=work, name="splashtop-sync", daemon=True)
    thread.start()
    return thread, "Splashtop sync started. This page refreshes until it finishes."


def mark_interrupted_runs():
    stale = SplashtopSyncRun.query.filter_by(status="running").all()
    for run in stale:
        run.status, run.error_message, run.finished_at = "failed", INTERRUPTED, _now()
    if stale:
        db.session.commit()
    return len(stale)
