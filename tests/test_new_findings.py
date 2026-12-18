"""New Findings: a row counts as new by the first time Skerry stored it,
first sightings are told apart from spread, the first sync reads as a
baseline, and the page and CSV render empty and full."""

import csv
import io
import os
import sys
from datetime import datetime, timedelta

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from test_security_fixes import _login, _make_app  # noqa: E402

NOW = datetime(2026, 12, 18, 12, 0)


def ago(**kw):
    return NOW - timedelta(**kw)


@pytest.fixture
def app():
    return _make_app()


def _seed(app):
    from app.models import Risk, db
    from app.models_jamf import JamfComputer, JamfFinding, JamfSyncRun
    from app.models_splashtop import SplashtopSyncRun, SplashtopVulnerability
    from app.models_spotlight import (
        SpotlightDeletion,
        SpotlightFinding,
        SpotlightHost,
        SpotlightRemediation,
        SpotlightSyncRun,
    )
    with app.app_context():
        # Spotlight: a first sync a month ago, last night's sync 02:00-02:20.
        db.session.add_all([
            SpotlightSyncRun(status="success", started_at=ago(days=30), finished_at=ago(days=30)),
            SpotlightSyncRun(status="success", started_at=ago(hours=10),
                             finished_at=ago(hours=10) + timedelta(minutes=20)),
            SpotlightSyncRun(status="failed", started_at=ago(hours=2), finished_at=ago(hours=2)),
        ])
        web = SpotlightHost(aid="web", hostname="WEB01", internet_exposure="Yes",
                            product_type_desc="Server", created_at=ago(days=30))
        lap = SpotlightHost(aid="lap", hostname="LAP01", internet_exposure="No",
                            product_type_desc="Workstation", created_at=ago(days=30))
        new = SpotlightHost(aid="new", hostname="LAP99", internet_exposure="No",
                            product_type_desc="Workstation", created_at=ago(hours=10, minutes=-5))
        risk = Risk(risk_id="SKR-001", likelihood=3, impact=3, status="Open")
        db.session.add_all([web, lap, new, risk])
        db.session.flush()
        last_night = ago(hours=10, minutes=-5)

        def f(sid, host, cve, entered, **kw):
            kw.setdefault("spotlight_status", "open")
            kw.setdefault("cve_severity", "HIGH")
            kw.setdefault("is_suppressed", False)
            return SpotlightFinding(spotlight_id=sid, aid=host.aid, host=host,
                                    hostname=host.hostname, cve_id=cve,
                                    first_ingested_at=entered, **kw)

        db.session.add_all([
            # Old news: CVE-OLD on LAP01 a month ago.
            f("s1", lap, "CVE-OLD", ago(days=30)),
            # Spread: CVE-OLD reaches WEB01 last night.
            f("s2", web, "CVE-OLD", last_night, remediation_ids="r1"),
            # First sighting, KEV, critical, actively used, on two hosts.
            f("s3", web, "CVE-KEV", last_night, cve_severity="CRITICAL", is_cisa_kev=True,
              exploit_status=90, product_name_version="nginx 1.24.0", risk_id=risk.id,
              ingest_state="Elevated"),
            f("s4", new, "CVE-KEV", last_night, cve_severity="CRITICAL", is_cisa_kev=True,
              exploit_status=90, ingest_state="New"),
            # First sighting, already closed by the end of the window.
            f("s5", lap, "CVE-GONE", last_night, spotlight_status="closed"),
            # Stored before, then deleted: not a first sighting when it returns.
            f("s6", lap, "CVE-DEL", last_night),
            # Stored by the failed run after: outside "last", inside 24 hours.
            f("s7", lap, "CVE-LATE", ago(hours=2)),
        ])
        db.session.add(SpotlightDeletion(aid="web", cve_id="CVE-DEL", deleted_at=ago(days=5)))
        db.session.add(SpotlightRemediation(rem_id="r1", title="=Update OpenSSL"))

        # Splashtop: only ever one sync, last night. A baseline.
        db.session.add(SplashtopSyncRun(status="success", started_at=ago(hours=9),
                                        finished_at=ago(hours=9) + timedelta(minutes=1)))
        db.session.add_all([
            SplashtopVulnerability(cve_id="CVE-S1", cvss_level="high", computers_count=3,
                                   first_seen_at=ago(hours=9, minutes=-0.5)),
            SplashtopVulnerability(cve_id="CVE-S2", cvss_level="critical", in_cisa_kev=True,
                                   computers_count=1, first_seen_at=ago(hours=9, minutes=-0.5)),
        ])

        # Jamf: synced before, one Mac newly unencrypted last night.
        db.session.add_all([
            JamfSyncRun(status="success", started_at=ago(days=20), finished_at=ago(days=20)),
            JamfSyncRun(status="partial", started_at=ago(hours=8),
                        finished_at=ago(hours=8) + timedelta(minutes=2)),
        ])
        mac = JamfComputer(jamf_id="1", name="MAC01")
        db.session.add(mac)
        db.session.flush()
        db.session.add_all([
            JamfFinding(computer_id=mac.id, check_key="filevault", first_seen_at=ago(hours=8, minutes=-1)),
            JamfFinding(computer_id=mac.id, check_key="check_in", first_seen_at=ago(days=20)),
        ])
        db.session.commit()


def test_latest_sync_window_and_first_sightings(app):
    from app import new_findings as nf
    _seed(app)
    with app.app_context():
        d = nf.report("last", now=NOW)
    s = d["spotlight"]
    rows = {r["cve_id"]: r for r in s["rows"]}
    # s7 came from a failed run after the window closed.
    assert set(rows) == {"CVE-OLD", "CVE-KEV", "CVE-GONE", "CVE-DEL"}
    assert s["findings"] == 5
    assert rows["CVE-KEV"]["new_to_estate"] and rows["CVE-GONE"]["new_to_estate"]
    assert not rows["CVE-OLD"]["new_to_estate"]      # a spread, not a first sighting
    assert not rows["CVE-DEL"]["new_to_estate"]      # deleted before: we had seen it
    assert s["new_to_estate"] == 2
    # KEV and actively used sorts first.
    assert s["rows"][0]["cve_id"] == "CVE-KEV"
    kev = rows["CVE-KEV"]
    assert (kev["findings"], kev["open"], kev["internet"], kev["servers"], kev["in_new"]) == (2, 2, 1, 1, 1)
    assert [k["ref"] for k in kev["risks"]] == ["SKR-001"]
    assert rows["CVE-GONE"]["open"] == 0
    assert rows["CVE-OLD"]["fix"] == "=Update OpenSSL"
    assert s["new_hosts"] == 1
    assert not s["window"]["baseline"]


def test_rolling_window_and_baseline_flags(app):
    from app import new_findings as nf
    _seed(app)
    with app.app_context():
        day = nf.report("1d", now=NOW)
        month = nf.report("30d", now=NOW)
        week = nf.report("7d", now=NOW)
    assert "CVE-LATE" in {r["cve_id"] for r in day["spotlight"]["rows"]}
    assert not day["spotlight"]["window"]["baseline"]
    # 30 days reaches Spotlight's first sync.
    assert month["spotlight"]["window"]["baseline"]
    assert not week["spotlight"]["window"]["baseline"]
    # Splashtop has only one sync, so any window holding it is a baseline.
    assert day["splashtop"]["window"]["baseline"] and day["splashtop"]["total"] == 2
    assert day["splashtop"]["rows"][0].cve_id == "CVE-S2"   # KEV first
    # Jamf: the partial run counts; the old check-in failure does not.
    with app.app_context():
        j = nf.report("last", now=NOW)["jamf"]
    assert j["total"] == 1 and j["checks"][0]["key"] == "filevault"
    assert j["window"]["run"].status == "partial"


def test_no_sync_yet_means_no_section(app):
    from app import new_findings as nf
    with app.app_context():
        d = nf.report("last")
    assert d["spotlight"] is None and d["splashtop"] is None and d["jamf"] is None
    assert d["sources"] == []


def test_page_and_csv(app):
    client = app.test_client()
    _login(client)
    empty = client.get("/reports/new-findings")
    assert empty.status_code == 200 and b"No source has finished a sync yet" in empty.data

    _seed(app)
    for period in ("last", "1d", "7d", "30d", "bogus"):
        page = client.get(f"/reports/new-findings?period={period}")
        assert page.status_code == 200
    page = client.get("/reports/new-findings")
    assert b"CVE-KEV" in page.data and b"First sighting" in page.data
    assert b"This sync stopped short" in page.data           # Jamf partial
    assert b"reaches back to the first sync" in page.data    # Splashtop baseline

    resp = client.get("/reports/new-findings?period=1d&format=csv")
    assert resp.mimetype == "text/csv"
    rows = list(csv.DictReader(io.StringIO(resp.get_data(as_text=True))))
    sources = {r["Source"] for r in rows}
    assert sources == {"Spotlight", "Splashtop", "Jamf"}
    fix = next(r["Fix"] for r in rows if r["CVE / Check"] == "CVE-OLD")
    assert fix == "'=Update OpenSSL"                          # not a formula
