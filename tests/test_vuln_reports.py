"""Remediation Leverage, Vulnerability Aging, and Process Health: the figures
match the rows behind them, overlap is never double-counted, and each page
renders empty and full."""

import os
import sys
from datetime import date, datetime, timedelta

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from test_security_fixes import _login, _make_app  # noqa: E402

TODAY = date.today()
NOW = datetime.combine(TODAY, datetime.min.time()) + timedelta(hours=12)


def days_ago(n):
    return NOW - timedelta(days=n)


@pytest.fixture
def app():
    return _make_app()


def _host(aid, **fields):
    from app.models_spotlight import SpotlightHost
    fields.setdefault("hostname", aid.upper())
    fields.setdefault("last_seen", days_ago(1))
    return SpotlightHost(aid=aid, **fields)


_n = [0]


def _finding(host, cve, **fields):
    from app.models_spotlight import SpotlightFinding
    _n[0] += 1
    fields.setdefault("spotlight_status", "open")
    fields.setdefault("cve_severity", "HIGH")
    fields.setdefault("created_timestamp", days_ago(10))
    fields.setdefault("is_suppressed", False)
    return SpotlightFinding(spotlight_id=f"s{_n[0]}", aid=host.aid, host=host,
                            hostname=host.hostname, cve_id=cve, **fields)


def _seed(app):
    """Three hosts, overlapping fixes, and the rows each report must ignore."""
    from app.models import Risk, db
    from app.models_spotlight import SpotlightRemediation
    with app.app_context():
        web = _host("web", internet_exposure="Yes", product_type_desc="Server",
                    asset_criticality="Noncritical")
        lap = _host("lap", internet_exposure="No", product_type_desc="Workstation")
        old = _host("old", internet_exposure="No", product_type_desc="Server",
                    last_seen=days_ago(40))
        risk = Risk(risk_id="SKR-001", likelihood=3, impact=3, status="Open")
        db.session.add_all([web, lap, old, risk])
        db.session.flush()
        db.session.add_all([
            # Critical, KEV, internet-facing: 10 x 3 x 2 = 60, on two fixes.
            _finding(web, "CVE-1", cve_severity="CRITICAL", is_cisa_kev=True,
                     remediation_ids="r1, r2", product_name_version="nginx 1.24.0",
                     created_timestamp=days_ago(400)),
            # High, on a risk: 5.
            _finding(lap, "CVE-2", remediation_ids="r1", product_name_version="nginx 1.24.0",
                     risk_id=risk.id, elevation_id=None, created_timestamp=days_ago(200)),
            # High, no fix listed: 5, counted in totals but in no row.
            _finding(lap, "CVE-3", product_name_version="Thing 1.0",
                     created_timestamp=days_ago(5), ingest_state="New",
                     first_ingested_at=days_ago(20)),
            # Reopened, on a stale host: 5.
            _finding(old, "CVE-4", spotlight_status="reopen", remediation_ids="r3",
                     product_name_version="7-Zip 19.00", created_timestamp=days_ago(50)),
            # Never counted as open: suppressed, closed, expired.
            _finding(web, "CVE-5", is_suppressed=True, remediation_ids="r1"),
            _finding(web, "CVE-6", spotlight_status="closed", remediation_ids="r1",
                     created_timestamp=days_ago(30), closed_timestamp=days_ago(10)),
            _finding(lap, "CVE-7", spotlight_status="closed", cve_severity="CRITICAL",
                     created_timestamp=days_ago(40), closed_timestamp=days_ago(20)),
            _finding(lap, "CVE-8", spotlight_status="expired", remediation_ids="r1"),
        ])
        db.session.add(SpotlightRemediation(rem_id="r1", title="=Upgrade nginx to 1.27.3",
                                            link="https://nginx.org/"))
        db.session.commit()


# -- scoring --------------------------------------------------------------------
def test_points_follow_the_printed_weights():
    from app.vuln_reports import finding_points
    assert finding_points("HIGH", False, 0, "No", None) == 5
    assert finding_points("CRITICAL", True, 90, "Yes", "Critical") == 10 * 3 * 2 * 2 * 1.5
    assert finding_points("critical", False, 60, "yes", "noncritical") == 20
    assert finding_points(None, True, 90, "Yes", "High") == 0


def test_fix_targets_parse_and_skip_bad_pairs():
    from app.config import _fix_targets
    assert _fix_targets("CRITICAL:15,high:30") == {"CRITICAL": 15, "HIGH": 30}
    assert _fix_targets("CRITICAL:soon,HIGH:0,:5,LOW:180") == {"LOW": 180}


# -- Remediation Leverage ----------------------------------------------------------
def test_leverage_groups_by_fix_and_counts_overlap_once(app):
    from app import vuln_reports as vr
    _seed(app)
    with app.app_context():
        d = vr.leverage()
    rows = {r["rem_id"]: r for r in d["rows"]}
    assert set(rows) == {"r1", "r2", "r3"}

    r1 = rows["r1"]
    assert (r1["findings"], r1["hosts"], r1["cves"], r1["kev"], r1["internet_hosts"]) == (2, 2, 2, 1, 1)
    assert r1["score"] == 65
    assert r1["per_host"] == 32.5
    assert r1["title"] == "=Upgrade nginx to 1.27.3"
    assert [k["ref"] for k in r1["risks"]] == ["SKR-001"]
    assert rows["r2"]["score"] == 60 and rows["r2"]["title"] is None
    assert vr.fix_label(rows["r2"]) == "Fix r2 (nginx 1.24.0)"

    # Totals count each open finding once: 60 + 5 + 5 + 5.
    assert d["total_findings"] == 4
    assert d["total_score"] == 75
    assert d["kev_findings"] == 1
    assert d["no_fix"]["findings"] == 1
    assert d["unnamed"] == 2
    # Rows sum to 130; the union of what the fixes close is 70 of 75.
    assert sum(r["score"] for r in d["rows"]) == 130
    assert d["top_covered"] == 3
    assert d["top_share"] == pytest.approx(70 / 75)
    assert [r["rank"] for r in sorted(d["rows"], key=lambda r: r["rank"])] == [1, 2, 3]


def test_leverage_scope_and_internet_filters(app):
    from app import vuln_reports as vr
    _seed(app)
    with app.app_context():
        servers = vr.leverage(scope="servers")
        internet = vr.leverage(internet_only=True)
        by_hosts = vr.leverage(sort="hosts")
    assert servers["total_findings"] == 2           # web + old
    assert {r["rem_id"] for r in internet["rows"]} == {"r1", "r2"}
    assert internet["total_findings"] == 1
    assert by_hosts["rows"][0]["rem_id"] == "r1"


def test_a_deleted_risk_does_not_count_as_on_the_register(app):
    from app import vuln_reports as vr
    from app.models import Risk, db
    _seed(app)
    with app.app_context():
        db.session.delete(Risk.query.filter_by(risk_id="SKR-001").one())
        db.session.commit()
        rows = {r["rem_id"]: r for r in vr.leverage()["rows"]}
    assert rows["r1"]["risks"] == []


def test_sync_records_fix_names_once_per_run(app):
    import json
    from app.models import db
    from app.models_spotlight import SpotlightRemediation
    from app.spotlight.ingest import upsert_finding, upsert_host
    payload = json.load(open(os.path.join(os.path.dirname(__file__),
                                          "sample_spotlight_payload.json")))
    with app.app_context():
        run_seen = {}
        for record in payload["resources"]:
            host, _ = upsert_host(record)
            if host is not None and host.id is None:
                db.session.flush()
            upsert_finding(record, host, run_seen)
        db.session.commit()
        names = {r.rem_id: r for r in SpotlightRemediation.query.all()}
    assert names["rem-7"].title == "Upgrade nginx to 1.25.3"
    assert names["rem-9001"].reference == "KB5034768"


# -- Vulnerability Aging ----------------------------------------------------------
def test_spotlight_aging_buckets_and_fix_times(app):
    from app import vuln_reports as vr
    _seed(app)
    with app.app_context():
        a = vr.aging("spotlight", targets={"CRITICAL": 15, "HIGH": 30})
    g = a["grid"]
    rows = {r["group"]: r["cells"] for r in g["rows"]}
    # Buckets: 0-30, 31-90, 91-180, 181-365, over 365.
    assert rows["CRITICAL"] == [0, 0, 0, 0, 1]
    assert rows["HIGH"] == [1, 1, 0, 1, 0]
    assert g["total"] == 4 and g["oldest"] == 400 and g["over_old"] == 2
    fix = {r["group"]: r for r in a["fix_rows"]}
    assert fix["HIGH"]["median"] == 20 and fix["HIGH"]["on_time"] == 1.0
    assert fix["CRITICAL"]["median"] == 20 and fix["CRITICAL"]["on_time"] == 0.0
    assert a["critical_fix"]["target"] == 15
    assert a["longest"][0]["cve"] == "CVE-1" and a["longest"][0]["kev"]
    assert a["longest"][0]["internet"]
    assert len(a["monthly"]) == vr.MONTHS


def test_splashtop_and_jamf_aging(app):
    from app import vuln_reports as vr
    from app.models import db
    from app.models_jamf import CHECK_FILEVAULT, JamfComputer, JamfFinding
    from app.models_splashtop import SplashtopVulnerability
    with app.app_context():
        db.session.add_all([
            SplashtopVulnerability(cve_id="CVE-9", cvss_level="critical", computers_count=4,
                                   state="open", first_seen_at=days_ago(100)),
            SplashtopVulnerability(cve_id="CVE-10", cvss_level="high", state="closed",
                                   first_seen_at=days_ago(30), closed_at=days_ago(5)),
        ])
        mac = JamfComputer(jamf_id="1", name="MBP-01")
        db.session.add(mac)
        db.session.flush()
        db.session.add(JamfFinding(computer_id=mac.id, check_key=CHECK_FILEVAULT,
                                   state="open", first_seen_at=days_ago(7)))
        db.session.commit()
        s = vr.aging("splashtop", targets={"HIGH": 30})
        j = vr.aging("jamf")
    assert s["understated"] and s["grid"]["rows"][0]["cells"][2] == 1
    assert s["fix_rows"][0]["median"] == 25
    assert s["longest"][0]["computers"] == 4
    assert j["grid"]["rows"][0]["group"] == "FileVault off"
    assert j["longest"][0]["computer"] == "MBP-01"


# -- Process Health -----------------------------------------------------------------
def test_health_finds_the_process_gaps(app):
    from app import vuln_reports as vr
    _seed(app)
    with app.app_context():
        h = vr.health()
    triage = {b["label"]: b for b in h["triage"]}
    assert triage["15–30 days"]["findings"] == 1
    assert h["triage_late"] == 1 and h["oldest_wait"] == 20
    assert h["reopened_count"] == 1
    assert h["stale_count"] == 1 and h["stale"][0]["host"] == "OLD"
    # r1 is on SKR-001; r2 and r3 are not.
    assert {r["rem_id"] for r in h["unregistered"]} == {"r2", "r3"}


# -- Pages ------------------------------------------------------------------------
PAGES = ("/reports/leverage", "/reports/aging", "/reports/aging?source=splashtop",
         "/reports/aging?source=jamf", "/reports/process-health")


def test_pages_render_empty(app):
    c = app.test_client()
    _login(c)
    for path in PAGES:
        resp = c.get(path)
        assert resp.status_code == 200, path
        html = resp.get_data(as_text=True)
        assert "{{" not in html and "{%" not in html, path


def test_pages_render_with_data_and_offer_elevate(app):
    _seed(app)
    c = app.test_client()
    _login(c)
    for path in PAGES + ("/reports/leverage?scope=servers&internet=1&sort=per_host&all=1",
                         "/reports/aging?source=bogus", "/reports/leverage?scope=x&sort=y"):
        assert c.get(path).status_code == 200, path
    html = c.get("/reports/leverage").get_data(as_text=True)
    assert "Upgrade nginx to 1.27.3" in html and "SKR-001" in html
    assert "Fix r2 (nginx 1.24.0)" in html
    assert 'action="/ingest/elevate"' in html
    health = c.get("/reports/process-health").get_data(as_text=True)
    assert "OLD" in health and "7-Zip 19.00" in health


def test_csv_export_defuses_formulas(app):
    _seed(app)
    c = app.test_client()
    _login(c)
    resp = c.get("/reports/leverage?format=csv")
    assert resp.status_code == 200
    assert resp.mimetype == "text/csv"
    body = resp.get_data(as_text=True)
    assert body.splitlines()[0].startswith("Rank,Fix,Fix ID")
    assert "'=Upgrade nginx to 1.27.3" in body
    assert ",=Upgrade" not in body


def test_reports_require_login(app):
    c = app.test_client()
    for path in PAGES:
        assert c.get(path).status_code in (302, 401), path
