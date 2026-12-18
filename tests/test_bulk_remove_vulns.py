"""Bulk removal of vulnerability rows from a risk: only that risk's rows go,
their scanner findings return to the queue, the audit log keeps the hosts,
and nothing is marked Remediated along the way."""

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from test_security_fixes import OPERATOR_PW, _login, _make_app, _make_operator, _make_risk


@pytest.fixture
def app():
    return _make_app()


def _seed(app):
    """SKR-001 with three host rows (two Remediated, one Open), each backed by
    a Spotlight finding, and SKR-002 with one row of its own."""
    from app.models import VulnerabilityFinding, db
    from app.models_spotlight import INGEST_ELEVATED, SpotlightFinding
    one = _make_risk(app)
    two = _make_risk(app)
    with app.app_context():
        rows = {}
        for n, (host, status, open_) in enumerate(
                [("WEB01", "Remediated", False), ("WEB02", "Remediated", False),
                 ("WEB03", "Open", True)]):
            v = VulnerabilityFinding(risk_id=one, cve_id="CVE-2026-1", severity="High",
                                     vulnerable_product=f"{host} | nginx 1.24.0", status=status)
            db.session.add(v)
            db.session.flush()
            db.session.add(SpotlightFinding(
                spotlight_id=f"s{n}", aid=host.lower(), hostname=host, cve_id="CVE-2026-1",
                spotlight_status="open" if open_ else "closed", ingest_state=INGEST_ELEVATED,
                risk_id=one, vuln_finding_id=v.id, elevation_id=None))
            rows[host] = v.id
        other = VulnerabilityFinding(risk_id=two, cve_id="CVE-2026-9", status="Remediated",
                                     vulnerable_product="DB01 | postgres 15")
        db.session.add(other)
        db.session.commit()
        rows["other"] = other.id
    return one, two, rows


def test_bulk_remove_takes_only_this_risks_rows(app):
    from app.models import AuditLog, VulnerabilityFinding
    from app.models_spotlight import INGEST_NEW, SpotlightFinding
    one, two, rows = _seed(app)
    client = app.test_client()
    _login(client)
    resp = client.post(f"/risks/{one}/vulnerabilities/remove", data={
        "vuln_ids": [rows["WEB01"], rows["WEB02"], rows["other"], "junk"]},
        follow_redirects=True)
    assert resp.status_code == 200
    assert b"Removed 2 findings from SKR-001." in resp.data
    assert b"still Open" not in resp.data
    with app.app_context():
        left = {v.vulnerable_product for v in VulnerabilityFinding.query.filter_by(risk_id=one)}
        assert left == {"WEB03 | nginx 1.24.0"}
        # Another risk's id in the form is ignored, not trusted.
        assert VulnerabilityFinding.query.filter_by(risk_id=two).count() == 1
        released = SpotlightFinding.query.filter(SpotlightFinding.hostname.in_(["WEB01", "WEB02"])).all()
        assert all(f.ingest_state == INGEST_NEW and f.risk_id is None
                   and f.vuln_finding_id is None for f in released)
        assert all("SKR-001" in f.triage_note for f in released)
        # Spotlight's view of the host is untouched: closed stays closed.
        assert {f.spotlight_status for f in released} == {"closed"}
        notes = [a.old_value for a in AuditLog.query.filter_by(
            risk_id=one, field_name="Vulnerability finding removed")]
        assert sorted(notes) == ["CVE-2026-1 | WEB01 | nginx 1.24.0 (Remediated)",
                                 "CVE-2026-1 | WEB02 | nginx 1.24.0 (Remediated)"]


def test_removing_an_open_row_says_so_and_does_not_claim_a_fix(app):
    from app.models import VulnerabilityFinding
    one, _, rows = _seed(app)
    client = app.test_client()
    _login(client)
    resp = client.post(f"/risks/{one}/vulnerabilities/remove",
                       data={"vuln_ids": [rows["WEB03"]]}, follow_redirects=True)
    assert b"1 was still Open, not Remediated." in resp.data
    assert b"1 went back to the ingest queue as New." in resp.data
    with app.app_context():
        assert VulnerabilityFinding.query.filter_by(risk_id=one).count() == 2
        assert not VulnerabilityFinding.query.filter_by(status="Remediated",
                                                        vulnerable_product="WEB03 | nginx 1.24.0").count()


def test_nothing_selected_changes_nothing(app):
    from app.models import VulnerabilityFinding
    one, _, _ = _seed(app)
    client = app.test_client()
    _login(client)
    resp = client.post(f"/risks/{one}/vulnerabilities/remove", data={}, follow_redirects=True)
    assert b"No findings were selected." in resp.data
    with app.app_context():
        assert VulnerabilityFinding.query.filter_by(risk_id=one).count() == 3


def test_operator_without_edit_rights_is_refused(app):
    from app.models import VulnerabilityFinding
    one, _, rows = _seed(app)
    _make_operator(app)
    client = app.test_client()
    _login(client, "op", OPERATOR_PW)
    resp = client.post(f"/risks/{one}/vulnerabilities/remove",
                       data={"vuln_ids": [rows["WEB01"]]})
    assert resp.status_code == 403
    with app.app_context():
        assert VulnerabilityFinding.query.filter_by(risk_id=one).count() == 3


def test_page_offers_bulk_controls_and_single_delete_still_works(app):
    from app.models import VulnerabilityFinding
    one, _, rows = _seed(app)
    client = app.test_client()
    _login(client)
    page = client.get(f"/risks/{one}")
    assert b'id="vuln-bulk"' in page.data
    assert b"Select remediated (2)" in page.data
    assert page.data.count(b'class="form-check-input vuln-check"') == 3
    resp = client.post(f"/risks/{one}/vulnerability/{rows['WEB03']}/delete", follow_redirects=True)
    assert b"Its finding is back in the ingest queue as New." in resp.data
    with app.app_context():
        assert VulnerabilityFinding.query.filter_by(risk_id=one).count() == 2
