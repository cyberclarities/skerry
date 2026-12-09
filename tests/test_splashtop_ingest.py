"""Splashtop vulnerability ingest, run without touching Splashtop.

Response shapes follow Splashtop's Open API reference for
GET /api/open/v1/teams/{team_id}/vulnerabilities and
GET /api/open/v1/users/basic_info (docs.splashtop.com). They have not been
checked against a live tenant; Test connection on the Sync page is that check.
"""

import os
import sys
import tempfile

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


# -- fixtures -----------------------------------------------------------------
@pytest.fixture
def client():
    tmp = tempfile.mkdtemp()
    from app import create_app
    from app.config import Config

    class TestConfig(Config):
        SECRET_KEY = "test-key-" + "s" * 40
        SQLALCHEMY_DATABASE_URI = f"sqlite:///{tmp}/splashtop.db"
        SESSION_COOKIE_SECURE = False
        REMEMBER_COOKIE_SECURE = False
        WTF_CSRF_ENABLED = False
        TESTING = True
        ADMIN_EMAIL = "admin@example.org"
        ADMIN_USERNAME = "admin"
        ADMIN_PASSWORD = "Sm0ke-Test-Password!"
        SMTP_HOST = ""
        SPOTLIGHT_SYNC_ENABLED = False
        SPLASHTOP_SYNC_ENABLED = False
        SPLASHTOP_API_TOKEN = "test-token"
        SPLASHTOP_TEAM_ID = "11125"
        SPLASHTOP_SEVERITIES = ("CRITICAL", "HIGH")
        SPLASHTOP_INCLUDE_KEV = True
        RATELIMIT_ENABLED = False

    application = create_app(TestConfig)
    with application.test_client() as c:
        c.post("/login", data={"username": "admin", "password": "Sm0ke-Test-Password!"},
               follow_redirects=True)
        yield c, application


def cve(name, cvss=8.1, level="high", count=3, kev=False, **extra):
    row = {"id": abs(hash(name)) % 100000, "cve_name": name, "cvss": cvss,
           "cvss_level": level, "in_cisa_kev": kev, "published_on": "2026-03-01",
           "computers_count": count, "ai_summary": f"Summary of {name}",
           "remediation_status": "overdue", "remediation_deadline": "2026-04-01",
           "remediation_days_remaining": -10, "risk_level": "high"}
    row.update(extra)
    return row


class FakeClient:
    def __init__(self, rows, complete=True):
        self.rows, self._complete = rows, complete
        self.team_id = "11125"
        self.total = len(rows)

    def iter_vulnerabilities(self, page_size=500, max_pages=200):
        self.complete = self._complete
        self.stop_reason = "end" if self._complete else "empty_page"
        yield 1, list(self.rows)


def sync(app, monkeypatch, rows, complete=True):
    from app.splashtop import ingest
    monkeypatch.setattr(ingest, "client_from_config", lambda _c: FakeClient(rows, complete))
    with app.app_context():
        return ingest.run_sync(app, trigger="manual")


def rows_by_cve(app):
    from app.models_splashtop import SplashtopVulnerability
    with app.app_context():
        return {r.cve_id: (r.state, r.ingest_state, r.computers_count)
                for r in SplashtopVulnerability.query.all()}


# -- ingest -------------------------------------------------------------------
def test_only_critical_high_or_kev_create_rows(client, monkeypatch):
    _c, app = client
    run = sync(app, monkeypatch, [
        cve("CVE-2026-0001", 9.8, "critical"),
        cve("CVE-2026-0002", 7.5, "high"),
        cve("CVE-2026-0003", 5.0, "medium"),
        cve("CVE-2026-0004", 5.0, "medium", kev=True),
    ])
    assert run.status == "success"
    got = rows_by_cve(app)
    assert set(got) == {"CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0004"}
    with app.app_context():
        from app.models import db
        from app.models_splashtop import SplashtopSyncRun
        assert db.session.get(SplashtopSyncRun, run.id).below_severity == 1


def test_resync_updates_in_place_and_keeps_triage(client, monkeypatch):
    _c, app = client
    sync(app, monkeypatch, [cve("CVE-2026-0001", count=3)])
    from app.models import db
    from app.models_splashtop import SplashtopVulnerability
    with app.app_context():
        r = SplashtopVulnerability.query.one()
        r.ingest_state = "Dismissed"
        db.session.commit()
    sync(app, monkeypatch, [cve("CVE-2026-0001", count=7)])
    assert rows_by_cve(app) == {"CVE-2026-0001": ("open", "Dismissed", 7)}


def test_zero_computers_closes(client, monkeypatch):
    _c, app = client
    sync(app, monkeypatch, [cve("CVE-2026-0001", count=3)])
    sync(app, monkeypatch, [cve("CVE-2026-0001", count=0)])
    assert rows_by_cve(app)["CVE-2026-0001"][0] == "closed"


def test_absence_closes_only_on_a_complete_pull(client, monkeypatch):
    _c, app = client
    sync(app, monkeypatch, [cve("CVE-2026-0001"), cve("CVE-2026-0002")])
    run = sync(app, monkeypatch, [cve("CVE-2026-0002")], complete=False)
    assert run.status == "partial"
    assert rows_by_cve(app)["CVE-2026-0001"][0] == "open"
    run = sync(app, monkeypatch, [cve("CVE-2026-0002")])
    assert run.status == "success"
    assert rows_by_cve(app)["CVE-2026-0001"][0] == "closed"


def test_empty_pull_closes_nothing(client, monkeypatch):
    _c, app = client
    sync(app, monkeypatch, [cve("CVE-2026-0001")])
    run = sync(app, monkeypatch, [])
    assert run.status == "partial"
    assert rows_by_cve(app)["CVE-2026-0001"][0] == "open"


def test_rescore_below_high_is_not_a_patch(client, monkeypatch):
    _c, app = client
    sync(app, monkeypatch, [cve("CVE-2026-0001", 8.0, "high")])
    sync(app, monkeypatch, [cve("CVE-2026-0001", 6.0, "medium")])
    assert rows_by_cve(app)["CVE-2026-0001"][0] == "open"


def test_failed_client_records_a_failed_run(client, monkeypatch):
    _c, app = client
    from app.splashtop import ingest
    from app.splashtop.client import SplashtopError

    def boom(_c):
        raise SplashtopError("Splashtop rejected the token (401).")
    monkeypatch.setattr(ingest, "client_from_config", boom)
    with app.app_context():
        run = ingest.run_sync(app)
        assert run.status == "failed" and "401" in run.error_message


# -- elevation and the risk copy ----------------------------------------------
def test_elevate_copies_and_follows_closure_and_reopen(client, monkeypatch):
    c, app = client
    sync(app, monkeypatch, [cve("CVE-2026-0001", 9.8, "critical", count=12, kev=True)])
    from app.models import AuditLog, Risk, VulnerabilityFinding
    from app.models_splashtop import SplashtopVulnerability
    with app.app_context():
        vid = SplashtopVulnerability.query.one().id

    form = c.post("/splashtop/elevate", data={"vuln_ids": vid})
    assert form.status_code == 200
    assert b"Splashtop AEM" in form.data and b"CVE-2026-0001" in form.data

    resp = c.post("/splashtop/elevate", data={
        "vuln_ids": vid, "confirm_elevate": "1", "likelihood": "5", "impact": "5",
        "business_process": "Finance"})
    assert resp.status_code == 302
    with app.app_context():
        risk = Risk.query.one()
        copy = VulnerabilityFinding.query.one()
        row = SplashtopVulnerability.query.one()
        assert row.ingest_state == "Elevated" and row.risk_id == risk.id
        assert copy.status == "Open" and copy.severity == "Critical"
        assert "Splashtop AEM" in risk.notes_history
        assert risk.threat_intel_source == "Splashtop AEM"

    sync(app, monkeypatch, [])  # an empty pull must not remediate it
    with app.app_context():
        assert VulnerabilityFinding.query.one().status == "Open"
    sync(app, monkeypatch, [cve("CVE-2026-0001", count=0, level="critical")])
    with app.app_context():
        assert VulnerabilityFinding.query.one().status == "Remediated"
    sync(app, monkeypatch, [cve("CVE-2026-0001", count=2, level="critical")])
    with app.app_context():
        assert VulnerabilityFinding.query.one().status == "Open"
        trail = [a.new_value for a in AuditLog.query.filter(
            AuditLog.field_name.like("Vulnerability CVE-2026-0001%")).all()]
        assert any("Remediated" in t for t in trail) and any(t.startswith("Open") for t in trail)


def test_deleting_the_risk_returns_the_cve_to_the_queue(client, monkeypatch):
    c, app = client
    sync(app, monkeypatch, [cve("CVE-2026-0001")])
    from app.models import Risk
    from app.models_splashtop import SplashtopVulnerability
    with app.app_context():
        vid = SplashtopVulnerability.query.one().id
    c.post("/splashtop/elevate", data={"vuln_ids": vid, "confirm_elevate": "1"})
    with app.app_context():
        risk_pk = Risk.query.one().id
    rules = [r.rule for r in app.url_map.iter_rules() if "delete" in r.rule and "<int:risk_pk>" in r.rule]
    target = next(r for r in rules if r.endswith("/delete") and "vulnerability" not in r)
    c.post(target.replace("<int:risk_pk>", str(risk_pk)))
    with app.app_context():
        row = SplashtopVulnerability.query.one()
        assert row.ingest_state == "New" and row.risk_id is None


def test_dismiss_needs_a_reason(client, monkeypatch):
    c, app = client
    sync(app, monkeypatch, [cve("CVE-2026-0001")])
    from app.models_splashtop import SplashtopVulnerability
    with app.app_context():
        vid = SplashtopVulnerability.query.one().id
    c.post("/splashtop/triage", data={"vuln_ids": vid, "action": "dismiss"})
    assert rows_by_cve(app)["CVE-2026-0001"][1] == "New"
    c.post("/splashtop/triage", data={"vuln_ids": vid, "action": "dismiss", "reason": "lab only"})
    assert rows_by_cve(app)["CVE-2026-0001"][1] == "Dismissed"


def test_pages_render(client, monkeypatch):
    c, app = client
    for path in ("/splashtop/", "/splashtop/runs"):
        assert c.get(path).status_code == 200
    sync(app, monkeypatch, [cve("CVE-2026-0001", kev=True)])
    body = c.get("/splashtop/").data
    assert b"CVE-2026-0001" in body and b"KEV" in body
    assert c.get("/splashtop/cve/CVE-2026-0001").status_code == 200
    assert c.get("/splashtop/?closed=1&state=all&level=high&kev=1&q=2026").status_code == 200
    assert c.get("/splashtop/cve/CVE-1999-0000").status_code == 404
    assert b"Splashtop Ingest" in c.get("/").data


# -- client -------------------------------------------------------------------
class FakeResp:
    def __init__(self, status, body, headers=None):
        self.status_code, self._body, self.headers = status, body, headers or {}
        self.text = str(body)

    def json(self):
        return self._body


class FakeSession:
    def __init__(self, responses):
        self.responses, self.calls = list(responses), []

    def get(self, url, params=None, **_kw):
        self.calls.append((url, dict(params or {})))
        return self.responses.pop(0)


def page(rows, current, total_pages, total):
    return FakeResp(200, {"result": "success", "commands": {}, "messages": [],
                          "data": {"team_cves": rows, "pagination": {
                              "current_page": current, "total_pages": total_pages,
                              "total_count": total, "page_size": 20}}})


def make(responses, **kw):
    from app.splashtop.client import SplashtopClient
    cl = SplashtopClient("tok", **kw)
    cl._session = FakeSession(responses)
    return cl


def test_client_pages_to_the_end_and_reports_complete():
    cl = make([page([cve("A")], 1, 2, 2), page([cve("B")], 2, 2, 2)], team_id=7)
    got = [r["cve_name"] for _p, rows in cl.iter_vulnerabilities(page_size=20) for r in rows]
    assert got == ["A", "B"] and cl.complete is True
    url, params = cl._session.calls[0]
    assert url == "https://webapi.splashtop.com/api/open/v1/teams/7/vulnerabilities"
    assert params["page"] == 1 and params["order_by"] == "name"


def test_client_page_cap_is_not_complete():
    cl = make([page([cve("A")], 1, 5, 5)], team_id=7)
    list(cl.iter_vulnerabilities(page_size=20, max_pages=1))
    assert cl.complete is False and cl.stop_reason == "max_pages"


def test_client_discovers_team_from_basic_info():
    info = FakeResp(200, {"result": 20200, "data": {"scopes": {
        "inventory": {"team_id": 11125}, "team_computers": {"stb_team_id": 11125}}}})
    cl = make([info, page([], 1, 1, 0)], region="eu")
    list(cl.iter_vulnerabilities())
    assert cl.team_id == "11125"
    assert cl._session.calls[1][0].startswith("https://webapi.splashtop.eu/api/open/v1/teams/11125/")


def test_client_401_names_the_likely_cause():
    from app.splashtop.client import SplashtopError
    cl = make([FakeResp(401, {"result": 401})], team_id=7)
    with pytest.raises(SplashtopError, match="SPLASHTOP_REGION"):
        list(cl.iter_vulnerabilities())


def test_client_refuses_a_non_splashtop_base_url():
    from app.splashtop.client import SplashtopClient, SplashtopError
    for bad in ("http://webapi.splashtop.com", "https://splashtop.com.evil.example"):
        with pytest.raises(SplashtopError):
            SplashtopClient("tok", base_url=bad)
    with pytest.raises(SplashtopError, match="SPLASHTOP_API_TOKEN"):
        SplashtopClient("")


def test_scores_say_what_they_could_not_see():
    from app.models_splashtop import SplashtopVulnerability as V
    from app.splashtop.scoring import suggest_scores
    likelihood, impact, why = suggest_scores([
        V(cve_id="CVE-1", cvss=9.8, in_cisa_kev=True, computers_count=40)])
    assert (likelihood, impact) == (5, 5)
    assert "CISA KEV" in why and "Not considered" in why
