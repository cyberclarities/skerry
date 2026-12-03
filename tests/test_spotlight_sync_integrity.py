"""Spotlight sync integrity (review 2026-12-03).

Production runs were stopping at exactly 200,000 records -- 400 a page times
the 500-page cap -- and reporting success with nothing closed. These tests
pin down the fixes:

  1. A pull counts as complete only when Spotlight says it is done. An empty
     page that still carries a next-page token is not the end.
  2. A pull that stops short is recorded as "partial" and closes nothing.
  3. Page size is configurable up to the API's 5000, and so is the page cap.
  4. An expired finding (host deleted or offline 45 days) is not reported
     Remediated on its risk.
  5. A finding on a risk that reopens goes back to Open on that risk.

The paging tests drive the real FalconSpotlightClient against canned pages,
so the client's end-of-results logic is exercised, not stubbed.
"""

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_security_fixes import _login, _make_app  # noqa: E402
from test_spotlight_rebuild import CVE, _other, rec, sync  # noqa: E402

OTHER = "CVE-2099-0002"


@pytest.fixture
def app():
    return _make_app()


class _Resp:
    status_code = 200

    def __init__(self, body):
        self._body = body

    def json(self):
        return self._body


def _page(resources, after, total):
    return {"resources": resources,
            "meta": {"pagination": {"after": after, "total": total}}}


def _paged_sync(app, monkeypatch, pages, **kw):
    """Run the real sync through the real client, fed these API pages."""
    import app.spotlight.ingest as ingest
    from app.spotlight.client import FalconSpotlightClient
    client = FalconSpotlightClient(client_id="x", client_secret="y")
    seen = []
    feed = iter(pages)

    def fake_request(url, params):
        seen.append(dict(params))
        return _Resp(next(feed))

    monkeypatch.setattr(client, "_request_with_retry", fake_request)
    monkeypatch.setattr(ingest, "client_from_config", lambda _cfg: client)
    with app.app_context():
        run = ingest.run_sync(app, trigger="manual", **kw)
        return run.status, run.error_message, run.findings_closed, seen


def _status(app, cve):
    from app.models_spotlight import SpotlightFinding
    with app.app_context():
        return SpotlightFinding.query.filter_by(cve_id=cve).one().spotlight_status


# -- 1 and 2: completeness ----------------------------------------------------
def test_empty_page_mid_stream_closes_nothing_and_is_partial(app, monkeypatch):
    a, b = rec(1), rec(2, cve=OTHER)
    sync(app, monkeypatch, [a, b])
    status, msg, closed, _ = _paged_sync(app, monkeypatch, [
        _page([a], "t1", 2),
        _page([], "t2", 2),        # empty, but Spotlight says there is more
        _page([b], None, 2),
    ])
    assert _status(app, OTHER) == "open", "a finding past the empty page was closed"
    assert status == "partial" and closed == 0
    assert "1 of 2" in msg and "empty page" in msg


def test_empty_last_page_is_the_end_when_the_total_is_met(app, monkeypatch):
    a, b = rec(1), rec(2, cve=OTHER)
    sync(app, monkeypatch, [a, b])
    status, _msg, closed, _ = _paged_sync(app, monkeypatch, [
        _page([a], "t1", 1),
        _page([], "t2", 1),        # nothing left by Spotlight's own count
    ])
    assert status == "success" and closed == 1
    assert _status(app, OTHER) == "closed"


def test_full_paged_pull_closes_what_it_did_not_see(app, monkeypatch):
    a, b, c = rec(1), rec(2, cve=OTHER), rec(3, cve="CVE-2099-0003")
    sync(app, monkeypatch, [a, b, c])
    status, _msg, closed, _ = _paged_sync(app, monkeypatch, [
        _page([a], "t1", 2),
        _page([c], None, 2),       # b was patched
    ])
    assert status == "success" and closed == 1
    assert _status(app, OTHER) == "closed"
    assert _status(app, CVE) == "open"


def test_page_cap_is_partial_and_names_the_total(app, monkeypatch):
    a, b = rec(1), rec(2, cve=OTHER)
    sync(app, monkeypatch, [a, b])
    status, msg, closed, _ = _paged_sync(app, monkeypatch, [
        _page([a], "t1", 250000),
        _page([b], "t2", 250000),
    ], max_pages=2)
    assert status == "partial" and closed == 0
    assert "2 of 250,000" in msg and "page cap" in msg


# -- 3: page size and cap are settings ----------------------------------------
def test_page_size_above_400_is_sent_and_capped_at_5000(app, monkeypatch):
    for size, sent in ((2500, 2500), (9000, 5000)):
        app.config["SPOTLIGHT_PAGE_SIZE"] = size
        *_rest, seen = _paged_sync(app, monkeypatch, [_page([_other()], None, 1)])
        assert seen[0]["limit"] == sent


def test_page_cap_comes_from_config(app, monkeypatch):
    app.config["SPOTLIGHT_MAX_PAGES"] = 1
    a = rec(1)
    status, _msg, _c, seen = _paged_sync(app, monkeypatch, [
        _page([a], "t1", 2), _page([rec(2, cve=OTHER)], None, 2)])
    assert status == "partial" and len(seen) == 1


def test_default_filter_asks_for_expired_findings():
    from app.config import Config
    assert "expired" in Config.SPOTLIGHT_FQL_FILTER


# -- 4 and 5: what the risk says ----------------------------------------------
def _elevate(app, monkeypatch):
    from app.models_spotlight import SpotlightFinding
    sync(app, monkeypatch, [rec(1), _other()])
    with app.app_context():
        fid = SpotlightFinding.query.filter_by(cve_id=CVE).one().id
    c = app.test_client()
    _login(c)
    c.post("/ingest/elevate", data={"finding_ids": [fid], "confirm_elevate": "1",
                                    "likelihood": "4", "impact": "4"})


def _copy_and_audit(app):
    from app.models import AuditLog, VulnerabilityFinding
    with app.app_context():
        v = VulnerabilityFinding.query.filter_by(cve_id=CVE).one()
        notes = [(a.old_value, a.new_value) for a in AuditLog.query.filter_by(
            risk_id=v.risk_id, field_name=f"Vulnerability {CVE} status")]
        return v.status, notes


def test_expired_finding_is_not_reported_remediated(app, monkeypatch):
    _elevate(app, monkeypatch)
    sync(app, monkeypatch, [rec(1, status="expired"), _other()])
    assert _status(app, CVE) == "expired"
    status, notes = _copy_and_audit(app)
    assert status == "Open", "a host going quiet is not a patch"
    assert len(notes) == 1 and "expired" in notes[0][1]
    # Later syncs, after Spotlight drops the expired record, change nothing.
    sync(app, monkeypatch, [_other()])
    assert _status(app, CVE) == "expired"
    assert _copy_and_audit(app)[0] == "Open"


def test_remediated_flip_is_written_to_the_audit_log(app, monkeypatch):
    _elevate(app, monkeypatch)
    sync(app, monkeypatch, [_other()])                 # patched
    status, notes = _copy_and_audit(app)
    assert status == "Remediated"
    assert notes and notes[-1][0] == "Open" and notes[-1][1].startswith("Remediated")


def test_reopened_finding_goes_back_to_open_on_its_risk(app, monkeypatch):
    _elevate(app, monkeypatch)
    sync(app, monkeypatch, [_other()])                 # patched
    assert _copy_and_audit(app)[0] == "Remediated"
    sync(app, monkeypatch, [rec(1), _other()])         # back on the host
    status, notes = _copy_and_audit(app)
    assert _status(app, CVE) == "open"
    assert status == "Open", "the risk still says Remediated while the CVE is back"
    assert notes[-1][0] == "Remediated" and notes[-1][1].startswith("Open")


def test_partial_run_shows_as_partial_on_the_runs_page(app, monkeypatch):
    sync(app, monkeypatch, [rec(1)], max_pages=1)
    c = app.test_client()
    _login(c)
    html = c.get("/ingest/runs").get_data(as_text=True)
    assert "partial" in html and "nothing was closed" in html
