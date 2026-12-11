"""Jamf Pro posture ingest, run without touching Jamf.

Inventory shapes follow Jamf's developer reference for
GET /api/v4/computers-inventory (field names it lists for sort and filter:
general.lastContactTime, general.remoteManagement.managed,
hardware.serialNumber, operatingSystem.version, diskEncryption.fileVault2Enabled).
They have not been checked against a live server; Test connection on the
Jamf Sync page is that check.
"""

import os
import sys
import tempfile
from datetime import datetime, timedelta, timezone

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


# -- fixtures -----------------------------------------------------------------
@pytest.fixture
def client():
    tmp = tempfile.mkdtemp()
    from app import create_app
    from app.config import Config

    class TestConfig(Config):
        SECRET_KEY = "test-key-" + "j" * 40
        SQLALCHEMY_DATABASE_URI = f"sqlite:///{tmp}/jamf.db"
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
        JAMF_SYNC_ENABLED = False
        JAMF_URL = "https://example.jamfcloud.com"
        JAMF_CLIENT_ID = "client"
        JAMF_CLIENT_SECRET = "secret"
        RATELIMIT_ENABLED = False

    application = create_app(TestConfig)
    with application.test_client() as c:
        c.post("/login", data={"username": "admin", "password": "Sm0ke-Test-Password!"},
               follow_redirects=True)
        yield c, application


def mac(jamf_id, name=None, os="26.7.2", days_ago=1, filevault=True, **extra):
    contact = None if days_ago is None else (
        datetime.now(timezone.utc) - timedelta(days=days_ago)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    row = {
        "id": str(jamf_id), "udid": f"UDID-{jamf_id}",
        "general": {"name": name or f"MAC-{jamf_id}", "lastContactTime": contact,
                    "remoteManagement": {"managed": True}},
        "hardware": {"serialNumber": f"SER{jamf_id}", "model": "MacBook Pro"},
        "operatingSystem": {"version": os, "build": "25A1"},
        "diskEncryption": {"fileVault2Enabled": filevault} if filevault is not None else {},
        "userAndLocation": {"username": f"user{jamf_id}"},
    }
    row.update(extra)
    return row


class FakeClient:
    def __init__(self, rows, complete=True):
        self.rows, self._complete = rows, complete
        self.total = len(rows)
        self.inventory_path = "/api/v4/computers-inventory"

    def iter_computers(self, page_size=500, max_pages=200):
        self.complete = self._complete
        self.stop_reason = "end" if self._complete else "short_page"
        yield 1, list(self.rows)


def sync(app, monkeypatch, rows, complete=True):
    from app.jamf import ingest
    monkeypatch.setattr(ingest, "client_from_config", lambda _c: FakeClient(rows, complete))
    with app.app_context():
        return ingest.run_sync(app, trigger="manual")


def set_baseline(c, current="27.1", previous="26.7.2", stale="30"):
    return c.post("/jamf/baseline", data={"os_current": current, "os_previous": previous,
                                          "stale_days": stale}, follow_redirects=True)


def open_findings(app):
    from app.models_jamf import JamfComputer, JamfFinding
    with app.app_context():
        return sorted((f.computer.name, f.check_key) for f in
                      JamfFinding.query.join(JamfComputer).filter(JamfFinding.state == "open"))


# -- the N / N-1 rule ----------------------------------------------------------
@pytest.mark.parametrize("version,passes", [
    ("27.1", True), ("27.1.3", True), ("27.2", True),     # N at or above its floor
    ("27.0.1", False),                                    # N, below its floor
    ("26.7.2", True), ("26.7.3", True),                   # N-1 at or above its floor
    ("26.7.1", False), ("26.6", False),                   # N-1, below its floor
    ("25.9", False), ("15.7.4", False),                   # older than N-1
    ("28.0", False),                                      # newer than N: nobody approved it
    ("", False), ("garbage", False),                      # not reported, unreadable
])
def test_baseline_n_and_n_minus_one(version, passes):
    from app.jamf.posture import Baseline
    assert (Baseline("27.1", "26.7.2").failure(version) is None) is passes


def test_baseline_with_no_n_minus_one_accepts_current_only():
    from app.jamf.posture import Baseline
    b = Baseline("27.1", "")
    assert b.failure("27.1.2") is None
    assert "not N or N-1" in b.failure("26.7.2")


def test_baseline_validation():
    from app.jamf.posture import validate_baseline
    assert validate_baseline("27.1", "26.7.2") == []
    assert validate_baseline("27.1", "") == []
    assert validate_baseline("", "") == []
    assert validate_baseline("27.x", "")
    assert validate_baseline("", "26.7.2")               # N-1 without N
    assert validate_baseline("27.1", "27.0")             # N-1 not an older major


# -- checks --------------------------------------------------------------------
def test_check_in_window_is_thirty_days_or_more(client, monkeypatch):
    c, app = client
    sync(app, monkeypatch, [mac(1, "fresh", days_ago=29), mac(2, "stale", days_ago=30),
                            mac(3, "never", days_ago=None)])
    assert open_findings(app) == [("never", "check_in"), ("stale", "check_in")]


def test_filevault_off_fails_and_unknown_does_not(client, monkeypatch):
    c, app = client
    sync(app, monkeypatch, [mac(1, "on"), mac(2, "off", filevault=False),
                            mac(3, "unknown", filevault=None)])
    assert open_findings(app) == [("off", "filevault")]
    from app.jamf import posture
    with app.app_context():
        assert posture.counts()["filevault_unknown"] == 1


def test_older_servers_report_filevault_by_partition_state(client, monkeypatch):
    c, app = client
    row = mac(1, "old-server", filevault=None)
    row["diskEncryption"] = {"bootPartitionEncryptionDetails":
                             {"partitionFileVault2State": "UNENCRYPTED"}}
    sync(app, monkeypatch, [row])
    assert open_findings(app) == [("old-server", "filevault")]


def test_os_check_waits_for_a_baseline(client, monkeypatch):
    c, app = client
    sync(app, monkeypatch, [mac(1, "old", os="15.7")])
    assert open_findings(app) == []
    body = c.get("/jamf/").data
    assert b"No macOS baseline is set" in body


def test_saving_a_baseline_rechecks_without_a_pull(client, monkeypatch):
    c, app = client
    sync(app, monkeypatch, [mac(1, "current", os="27.1.1"), mac(2, "prev", os="26.7.2"),
                            mac(3, "behind", os="26.7.1"), mac(4, "ancient", os="25.4")])
    set_baseline(c)
    assert open_findings(app) == [("ancient", "os_baseline"), ("behind", "os_baseline")]
    # Raising the N-1 floor catches one more, at once.
    set_baseline(c, previous="26.7.3")
    assert ("prev", "os_baseline") in open_findings(app)


def test_bad_baseline_is_refused_and_nothing_changes(client, monkeypatch):
    c, app = client
    set_baseline(c)
    body = set_baseline(c, current="27", previous="27.0").data
    assert b"must be an older major release" in body
    from app import app_settings
    with app.app_context():
        assert app_settings.get(app_settings.JAMF_OS_PREVIOUS) == "26.7.2"


def test_fixed_mac_closes_its_finding_and_a_relapse_reopens_it(client, monkeypatch):
    c, app = client
    set_baseline(c)
    sync(app, monkeypatch, [mac(1, "a", os="26.6")])
    sync(app, monkeypatch, [mac(1, "a", os="26.7.2")])
    assert open_findings(app) == []
    sync(app, monkeypatch, [mac(1, "a", os="26.6")])
    from app.models_jamf import JamfFinding
    with app.app_context():
        assert JamfFinding.query.count() == 1          # same row, reopened
    assert open_findings(app) == [("a", "os_baseline")]


# -- sync safety ---------------------------------------------------------------
def test_partial_pull_removes_no_mac(client, monkeypatch):
    c, app = client
    sync(app, monkeypatch, [mac(1, "a", days_ago=60), mac(2, "b")])
    run = sync(app, monkeypatch, [mac(2, "b")], complete=False)
    assert run.status == "partial"
    assert open_findings(app) == [("a", "check_in")]
    run = sync(app, monkeypatch, [mac(2, "b")])
    assert run.status == "success" and run.removed == 1
    assert open_findings(app) == []


def test_empty_pull_is_partial(client, monkeypatch):
    c, app = client
    sync(app, monkeypatch, [mac(1, "a")])
    assert sync(app, monkeypatch, []).status == "partial"


def test_resync_keeps_triage(client, monkeypatch):
    c, app = client
    sync(app, monkeypatch, [mac(1, "a", filevault=False)])
    from app.models_jamf import JamfFinding
    with app.app_context():
        fid = JamfFinding.query.one().id
    c.post("/jamf/triage", data={"finding_ids": fid, "action": "dismiss"})
    with app.app_context():
        assert JamfFinding.query.one().ingest_state == "New"   # no reason, refused
    c.post("/jamf/triage", data={"finding_ids": fid, "action": "dismiss",
                                 "reason": "loaner, wiped"})
    sync(app, monkeypatch, [mac(1, "a", filevault=False)])
    with app.app_context():
        assert JamfFinding.query.one().ingest_state == "Dismissed"


# -- raising a risk ------------------------------------------------------------
def test_raise_risk_links_findings_and_delete_releases_them(client, monkeypatch):
    c, app = client
    set_baseline(c)
    sync(app, monkeypatch, [mac(1, "a", os="25.1"), mac(2, "b", os="25.2")])
    from app.models import Risk
    from app.models_jamf import JamfFinding
    with app.app_context():
        ids = [f.id for f in JamfFinding.query.all()]
    form = c.get("/jamf/elevate?" + "&".join(f"finding_ids={i}" for i in ids))
    assert form.status_code == 200 and b"Findings that will be linked to this risk (2)" in form.data
    c.post("/jamf/elevate", data={"finding_ids": ids, "confirm_elevate": "1"})
    with app.app_context():
        risk = Risk.query.one()
        assert risk.nist_csf_subcategory == "PR.PS-02"
        assert "25.1" in risk.vulnerability_detail
        assert risk.control_test_result in (None, "")   # Jamf never records a test
        assert {f.ingest_state for f in JamfFinding.query} == {"Elevated"}
        risk_pk = risk.id
    rules = [r.rule for r in app.url_map.iter_rules()
             if r.rule.endswith("/delete") and "<int:risk_pk>" in r.rule
             and "vulnerability" not in r.rule]
    c.post(rules[0].replace("<int:risk_pk>", str(risk_pk)))
    with app.app_context():
        assert {(f.ingest_state, f.risk_id) for f in JamfFinding.query} == {("New", None)}


# -- client --------------------------------------------------------------------
def test_url_must_be_https():
    from app.jamf.client import JamfClient, JamfError
    with pytest.raises(JamfError):
        JamfClient("http://example.jamfcloud.com", "id", "secret")
    assert JamfClient("https://Example.jamfcloud.com/some/path", "id", "s").base_url == \
        "https://example.jamfcloud.com"


class _Resp:
    def __init__(self, status, body=None):
        self.status_code, self._body, self.headers, self.text = status, body, {}, ""

    def json(self):
        return self._body


class _Session:
    """Token, then 404 on v4, then a page on v3."""
    def __init__(self):
        self.paths = []

    def post(self, url, **_kw):
        return _Resp(200, {"access_token": "t", "expires_in": 1200})

    def get(self, url, params=None, **_kw):
        self.paths.append(url)
        if "/v4/" in url:
            return _Resp(404)
        return _Resp(200, {"totalCount": 1, "results": [mac(1)]})


def test_client_falls_back_from_v4_and_reads_every_page():
    from app.jamf.client import JamfClient
    jc = JamfClient("https://example.jamfcloud.com", "id", "secret")
    jc._session = _Session()
    pages = list(jc.iter_computers(page_size=100))
    assert len(pages) == 1 and jc.complete and jc.inventory_path.endswith("/v3/computers-inventory")


# -- pages and menu ------------------------------------------------------------
def test_pages_render(client, monkeypatch):
    c, app = client
    for path in ("/jamf/", "/jamf/computers", "/jamf/runs"):
        assert c.get(path).status_code == 200, path
    set_baseline(c)
    sync(app, monkeypatch, [mac(1, "LAPTOP-9", os="25.1", days_ago=45, filevault=False)])
    body = c.get("/jamf/").data
    assert b"LAPTOP-9" in body and b"FileVault off" in body
    assert b"LAPTOP-9" in c.get("/jamf/computers").data
    assert b"25.1" in c.get("/jamf/runs").data
    html = c.get("/dashboard").get_data(as_text=True)
    assert "Jamf Posture" in html and "Jamf Sync" in html


def test_menu_hides_jamf_when_unconfigured_and_empty():
    from test_security_fixes import _login, _make_app
    c = _make_app(JAMF_URL="", JAMF_CLIENT_ID="", JAMF_CLIENT_SECRET="").test_client()
    _login(c)
    html = c.get("/dashboard").get_data(as_text=True)
    assert "Jamf Posture" not in html and "Jamf Sync" not in html
