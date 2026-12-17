"""The Cyber Risk Briefing: every sentence matches the figures, and it
prints as two pages, the brief and Go deeper."""

import os
import re
import sys
from datetime import date, timedelta

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from test_security_fixes import OPERATOR_PW, _login, _make_app  # noqa: E402

TODAY = date.today()


def ago(days):
    return TODAY - timedelta(days=days)


@pytest.fixture
def app():
    return _make_app()


def _risk(app, **fields):
    from app.models import Risk, db
    fields.setdefault("likelihood", 3)
    fields.setdefault("impact", 3)
    fields.setdefault("status", "Open")
    with app.app_context():
        n = Risk.query.count() + 1
        db.session.add(Risk(risk_id=f"SKR-{n:03d}", **fields))
        db.session.commit()


def _page(app):
    c = app.test_client()
    _login(c)
    resp = c.get("/reports/briefing")
    assert resp.status_code == 200
    return resp.get_data(as_text=True)


def _text(html, element_id):
    """An element's text as a reader sees it: tags dropped, entities decoded."""
    import html as _html
    return _html.unescape(re.sub(r"\s+", " ", re.sub(r"<[^>]+>", "", re.search(
        rf'id="{element_id}">(.*?)</(?:div|p)>', html, re.S).group(1)))).strip()


def test_empty_register_says_so_plainly(app):
    html = _page(app)
    assert _text(html, "headline") == "No active risks in the register."
    assert "every control" not in html
    assert "collecting since" in html or "appears from the second day" in html
    assert "{{" not in html and "{%" not in html


def test_headline_and_why_follow_the_figures(app):
    # RED before controls (20), claims controls, never tested; still RED after (20 -> 15)
    _risk(app, likelihood=5, impact=4, control_effectiveness=2)
    _risk(app, likelihood=2, impact=2)
    _risk(app, likelihood=3, impact=3, status="Closed")
    html = _page(app)
    assert _text(html, "headline") == "1 of 2 active risks is RED after controls."
    why = _text(html, "why")
    assert why.startswith("Why it matters: 1 risk rated RED before controls depends on controls nobody has proven.")
    assert "Test the controls behind 1 risk rated RED before controls, or rescore it" in html
    assert "1 closed, not counted" in html


def test_month_comparison_appears_only_with_a_month_of_history(app):
    from app.models import RegisterSnapshot, db
    _risk(app, likelihood=5, impact=5)
    assert "from a month ago" not in _page(app)
    with app.app_context():
        db.session.add(RegisterSnapshot(snapshot_date=ago(31), active=4, red=3, amber=1, green=0,
                                        kev_past_due=0))
        db.session.commit()
    html = _page(app)
    assert _text(html, "headline") == "1 of 1 active risk is RED after controls, down from 3 a month ago."
    assert "▼ 2 from a month ago" in html
    assert "Changes compare with the register a month ago." in html


def test_trend_draws_from_two_days_of_snapshots(app):
    from app.models import RegisterSnapshot, db
    _risk(app)
    html = _page(app)                      # today's snapshot only
    assert "<polyline" not in html and "appears from the second day" in html
    with app.app_context():
        db.session.add(RegisterSnapshot(snapshot_date=ago(1), red=2, amber=1, green=0))
        db.session.commit()
    html = _page(app)
    assert html.count("<polyline") == 3


def test_kev_why_and_at_most_three_actions(app):
    from app.models import db
    from app.models_spotlight import SpotlightFinding
    _risk(app, due_date=ago(5))                                  # overdue
    _risk(app, review_frequency="Monthly", last_reviewed=ago(60))  # review past due
    _risk(app, status="Accepted", treatment="Accept")            # acceptance, no frequency
    with app.app_context():
        db.session.add(SpotlightFinding(spotlight_id="k", aid="a", cve_id="CVE-2099-1",
                                        cve_severity="HIGH", spotlight_status="open",
                                        is_suppressed=False, is_cisa_kev=True, cisa_due_date=ago(3)))
        db.session.commit()
    html = _page(app)
    assert "1 vulnerability attackers are known to exploit is past CISA's fix-by date." in _text(html, "why")
    actions = re.findall(r"<li>(.*?)</li>", html.split("What's next")[1])
    assert actions == [
        "Patch 1 known-exploited vulnerability past the CISA date.",
        "Close or re-plan 1 overdue remediation action.",
        "Review 1 risk past its review date.",
    ], "most serious first, three at most"


def test_quiet_register_says_nothing_is_waiting(app):
    _risk(app, likelihood=2, impact=2)
    html = _page(app)
    assert _text(html, "why") == ("Why it matters: Nothing is waiting on a decision, "
                                  "and every control our scores rely on has been tested.")
    assert "Nothing is waiting on a decision. Keep reviews and control tests on schedule." in html


def test_any_signed_in_user_can_open_it_and_text_has_no_em_dash(app):
    from app.models import User, db
    with app.app_context():
        v = User(username="viewer", email="v@example.org", name="Vi", role="viewer", is_active=True)
        v.set_password(OPERATOR_PW)
        db.session.add(v)
        db.session.commit()
    _risk(app, likelihood=5, impact=4, control_effectiveness=3)
    c = app.test_client()
    assert c.get("/reports/briefing").status_code == 302          # signed out: to login
    _login(c, "viewer", OPERATOR_PW)
    html = c.get("/reports/briefing").get_data(as_text=True)
    body = html.split("<body>")[1]
    assert "—" not in body
    assert "> Briefing" in c.get("/dashboard").get_data(as_text=True)


def test_treatment_counts_and_the_note_that_matters(app):
    _risk(app, treatment="Mitigate", due_date=ago(5))          # past target
    _risk(app, treatment="Mitigate", due_date=TODAY + timedelta(days=10))
    _risk(app, treatment="Accept", acceptance_sign_off_by="CIO")
    _risk(app, treatment="Accept")                              # no sign-off
    _risk(app)                                                  # no treatment chosen
    _risk(app, treatment="Avoid", status="Closed")              # closed, not counted
    with app.test_request_context():
        from app.briefing import build_briefing
        rows = {r["label"]: r for r in build_briefing()["treatment"]["rows"]}
    assert [rows[k]["n"] for k in ("Mitigate", "Accept", "Transfer", "Avoid", "Not set")] == [2, 2, 0, 0, 1]
    assert rows["Mitigate"]["note"] == "1 past target date"
    assert rows["Accept"]["note"] == "1 without sign-off"
    assert rows["Not set"]["note"] == "needs a decision"
    assert rows["Transfer"]["note"] == ""
    assert "How we are treating them" in _page(app)


def test_vulnerability_aging_bands(app):
    from datetime import datetime, time

    from app.models import db
    from app.models_spotlight import SpotlightFinding

    def seen(days):
        return datetime.combine(ago(days), time(12, 0))

    rows = [  # (age in days or None, severity, status, suppressed)
        (0, "CRITICAL", "open", False),
        (30, "HIGH", "open", False),        # last day of 0-30
        (31, "HIGH", "reopen", False),      # first day of 31-60
        (60, "CRITICAL", "open", False),    # last day of 31-60, not past the line
        (61, "HIGH", "open", False),        # first day past the line
        (200, "CRITICAL", "open", False),
        (None, "HIGH", "open", False),      # Spotlight gave no first-seen date
        (100, "MEDIUM", "open", False),     # below the line we report
        (100, "HIGH", "closed", False),     # fixed
        (100, "HIGH", "open", True),        # suppressed in Falcon
    ]
    with app.app_context():
        for i, (age, sev, status, sup) in enumerate(rows):
            db.session.add(SpotlightFinding(
                spotlight_id=f"s{i}", aid=f"a{i}", cve_id=f"CVE-2026-{i:04d}", cve_severity=sev,
                spotlight_status=status, is_suppressed=sup,
                created_timestamp=seen(age) if age is not None else None))
        db.session.commit()
    with app.test_request_context():
        from app.briefing import build_briefing
        ag = build_briefing()["aging"]
    got = {b["label"]: (b["crit"], b["high"]) for b in ag["bars"]}
    assert got == {"0-30": (1, 1), "31-60": (1, 1), "61-90": (0, 1), "Over 90": (1, 0)}
    assert (ag["past"], ag["unknown"], ag["critical"], ag["high"]) == (2, 1, 3, 3)
    html = _page(app)
    assert "2 past 60 days" in html
    assert "1 more with no first-seen date" in html


def test_aging_without_spotlight_data(app):
    html = _page(app)
    assert "No open Critical or High findings from Spotlight." in html


def test_reporting_window_sets_comparison_and_trend(app):
    """30 days, 3, 6 or 12 months, as on Cairn's leadership report."""
    from app.briefing import _months_back
    from app.models import RegisterSnapshot, db
    assert _months_back(date(2026, 5, 31), 3) == date(2026, 2, 28)
    assert _months_back(date(2026, 1, 15), 12) == date(2025, 1, 15)
    _risk(app, likelihood=5, impact=5)
    with app.app_context():
        db.session.add(RegisterSnapshot(snapshot_date=ago(40), active=2, red=2, amber=0, green=0))
        db.session.add(RegisterSnapshot(snapshot_date=ago(200), active=6, red=5, amber=1, green=0))
        db.session.commit()
    c = app.test_client()
    _login(c)

    def get(q):
        return c.get(f"/reports/briefing{q}").get_data(as_text=True)

    html = get("?period=6m")
    assert _text(html, "headline") == "1 of 1 active risk is RED after controls, down from 5 six months ago."
    assert "Window: last 6 months" in html and "Active risks by rating, last 6 months" in html
    assert "<span>6 months</span>" in html and "period=12m" in html
    html = get("?period=3m")       # the 200-day snapshot is older than the window's start
    assert "down from 5 three months ago" in _text(html, "headline")
    html = get("?period=12m")      # no snapshot a year old yet: no comparison claimed
    assert _text(html, "headline") == "1 of 1 active risk is RED after controls."
    assert "Changes over the last 12 months appear once the daily snapshot" in html
    assert "from a year ago" not in html
    html = get("?period=bogus")    # falls back to 30 days
    assert "down from 2 a month ago" in _text(html, "headline")
    assert "<span>30 days</span>" in html


# -- What the briefing carries from the vulnerability reports ------------------------
def test_briefing_names_the_top_fix_and_the_fixes_off_the_register(app):
    from test_vuln_reports import _seed
    _seed(app)
    html = _page(app)
    # r1 closes the most (CVE-1 Critical KEV internet-facing, plus CVE-2) and is on SKR-001.
    assert ("Top fix: =Upgrade nginx to 1.27.3. Closes 2 findings on 2 hosts "
            "(1 known-exploited).") in html
    assert "Not on the register." not in html
    # r2 and r3 are not on any risk.
    assert "Register 2 of the top 3 fixes so their exposure has an owner." in html
    assert 'id="unregistered"' in html and "Top 3 fixes not on register" in html


def test_overdue_work_outranks_the_register_line(app):
    """Three slots: the register line waits behind committed work that is late."""
    from test_vuln_reports import _seed
    _seed(app)
    _risk(app, likelihood=2, impact=2, due_date=ago(5))
    html = _page(app)
    nxt = html[html.index("What's next"):]
    assert "Close or re-plan 1 overdue remediation action." in nxt
    assert nxt.index("Top fix:") < nxt.index("overdue") < nxt.index("Register 2 of the top 3")


def test_the_off_register_count_is_not_added_to_need_action(app):
    """The Need action comparison comes from snapshots that never recorded it."""
    import re as _re
    from test_vuln_reports import _seed
    _seed(app)
    html = _page(app)
    tiles = html[html.index('class="attn"'):html.index('id="unregistered"')]
    total = sum(int(n) for n in _re.findall(r'class="n [a-z]+">(\d+)<', tiles))
    kpi = html[html.index("Need action") - 200:html.index("Need action")]
    assert int(_re.findall(r'>(\d+)</div>', kpi)[-1]) == total


def test_time_to_fix_is_measured_against_the_target(app):
    from test_vuln_reports import _seed
    _seed(app)
    html = _page(app)
    line = _text(html, "fix-time")
    # CVE-7 (Critical) and CVE-6 (High) each took 20 days; targets 15 and 30.
    assert line == "Fix time (90-day median): Critical 20 days (target 15) · High 20 (target 30)"
    assert 'style="color:var(--red);font-weight:bold">20 days' in html
    assert 'style="color:var(--red);font-weight:bold">20<' not in html   # High is on target


def test_an_unnamed_fix_reads_as_its_product_never_an_id():
    from app.vuln_reports import plain_fix_name
    assert plain_fix_name({"title": "Upgrade X", "products": ["X 1"]}) == "Upgrade X"
    assert plain_fix_name({"title": None, "products": ["7-Zip 19.00"]}) == "7-Zip 19.00 update"
    assert plain_fix_name({"title": None, "products": [], "rem_id": "rem-1"}) == "Unnamed fix"


def test_no_spotlight_data_adds_nothing(app):
    _risk(app, likelihood=2, impact=2)
    html = _page(app)
    assert 'id="fix-time"' not in html and 'id="unregistered"' not in html
    assert "Top fix" not in html


def test_two_sheets_the_brief_then_go_deeper(app):
    from test_vuln_reports import _seed
    _seed(app)
    from app.briefing import TITLE_CHARS
    long_title = ("Ransomware deployed through an unpatched internet-facing VPN appliance "
                  "at the main office during a long holiday weekend with no on-call coverage")
    assert len(long_title) > TITLE_CHARS > 64
    _risk(app, likelihood=5, impact=5, threat_description=long_title)
    html = _page(app)
    assert html.count('class="sheet"') == 2
    assert ".sheet + .sheet { break-before: page; }" in html
    first, second = html.split('id="go-deeper"')
    # Page 1 is the brief; the detail tables live on page 2.
    assert "What's next" in first and "Needs attention" in first
    assert "Top risks after controls" in second and "Top risks after controls" not in first
    # Titles get room on page 2: the 64-character cut is gone, 110 is the line.
    assert long_title[:TITLE_CHARS] + "..." in second
    fixes = second[second.index('id="top-fixes"'):second.index('id="fix-times"')]
    assert "=Upgrade nginx to 1.27.3" in fixes and "SKR-001" in fixes
    assert "<td>nginx 1.24.0 update</td>" in fixes and "the nginx" not in fixes and '<td class="no">No</td>' in fixes
    times = second[second.index('id="fix-times"'):]
    assert "Slowest 1 in 10" in times and "15 days" in times
    assert "Terms." in second and "Terms." not in first


def test_go_deeper_without_spotlight_is_just_the_risks(app):
    _risk(app, likelihood=2, impact=2)
    html = _page(app)
    second = html.split('id="go-deeper"')[1]
    assert 'id="top-fixes"' not in second and 'id="fix-times"' not in second
    assert "Go deeper on page 2: the top risks." in html
