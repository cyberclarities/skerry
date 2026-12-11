"""The three posture checks, worked out in one place.

The rules, stated once:

  * **macOS baseline (N / N-1).** An admin sets the lowest acceptable
    version on the current major release (N) and, optionally, on the one
    before it (N-1), for example 27.1 and 26.7.2. A Mac passes only if its
    major release is one of those two and its version is at or above that
    release's minimum. 26.7.1 fails. 25.x fails. A major newer than N (a
    beta) fails too, because nobody has approved it. With no baseline set,
    the check does not run, and the page says so. Skerry will not invent a
    bar nobody chose.

  * **Check-in.** A Mac whose last check-in is older than the window
    (default 30 days) fails, and so does one that has never checked in. A
    Mac that has stopped talking to Jamf is unmanaged in practice, whatever
    the console count says.

  * **FileVault.** Fails only when Jamf reports FileVault off. When Jamf
    does not say, the Mac is counted as unknown, not as a pass and not as a
    failure.

Rapid Security Response letters ("(a)") ride along for display; the
comparison uses the numbered version only.
"""

import re
from datetime import date, datetime, timedelta, timezone

from ..models import db
from ..models_jamf import (
    CHECK_FILEVAULT,
    CHECK_OS,
    CHECK_STALE,
    STATE_CLOSED,
    STATE_OPEN,
    JamfComputer,
    JamfFinding,
    JamfPostureDay,
)

VERSION_RE = re.compile(r"^\s*(\d+)(?:\.(\d+))?(?:\.(\d+))?\s*$")


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def parse_version(text):
    """'26.7.2' -> (26, 7, 2). '27.1' -> (27, 1, 0). Anything else -> None."""
    if text is None:
        return None
    match = VERSION_RE.match(str(text).split(" ")[0])
    if not match:
        return None
    return tuple(int(part or 0) for part in match.groups())


def fmt(version):
    major, minor, patch = version
    return f"{major}.{minor}.{patch}" if patch else f"{major}.{minor}"


class Baseline:
    """The admin's N and N-1 minimums. `ok` is False when none is set."""

    def __init__(self, current="", previous=""):
        self.current = parse_version(current) if current else None
        self.previous = parse_version(previous) if previous else None

    @classmethod
    def from_settings(cls):
        from .. import app_settings as s
        return cls(s.get(s.JAMF_OS_CURRENT), s.get(s.JAMF_OS_PREVIOUS))

    @property
    def ok(self):
        return self.current is not None

    @property
    def minimums(self):
        found = {}
        if self.current:
            found[self.current[0]] = self.current
        if self.previous:
            found[self.previous[0]] = self.previous
        return found

    def label(self):
        if not self.ok:
            return "not set"
        parts = [f"N: {fmt(self.current)}+"]
        if self.previous:
            parts.append(f"N-1: {fmt(self.previous)}+")
        return ", ".join(parts)

    def failure(self, os_version):
        """Why this version fails, or None when it passes."""
        version = parse_version(os_version)
        if version is None:
            return "macOS version not reported" if not os_version else (
                f"macOS version '{os_version}' could not be read")
        floor = self.minimums.get(version[0])
        if floor is None:
            if version[0] > self.current[0]:
                return f"macOS {fmt(version)} is newer than the approved releases"
            return f"macOS {fmt(version)} is not N or N-1 ({self.label()})"
        if version < floor:
            return f"macOS {fmt(version)} is below {fmt(floor)}"
        return None


def validate_baseline(current, previous):
    """Check the admin's input. Returns a list of problems, empty when fine."""
    problems = []
    cur = parse_version(current) if current else None
    prev = parse_version(previous) if previous else None
    if current and cur is None:
        problems.append(f"'{current}' is not a version. Use a form like 27.1 or 26.7.2.")
    if previous and prev is None:
        problems.append(f"'{previous}' is not a version. Use a form like 26.7.2.")
    if previous and not current:
        problems.append("Set N before N-1.")
    if cur and prev and prev[0] >= cur[0]:
        problems.append(f"N-1 ({fmt(prev)}) must be an older major release than "
                        f"N ({fmt(cur)}).")
    return problems


def failures(computer, baseline, stale_days, today_utc=None):
    """{check: detail} for every check this Mac fails right now."""
    now = today_utc or _now()
    found = {}
    if baseline.ok:
        why = baseline.failure(computer.os_version)
        if why:
            found[CHECK_OS] = why
    if computer.last_contact_at is None:
        found[CHECK_STALE] = "Has never checked in"
    else:
        age = (now - computer.last_contact_at).days
        if age >= stale_days:
            found[CHECK_STALE] = (f"Last check-in {computer.last_contact_at:%Y-%m-%d}, "
                                  f"{age} days ago")
    if computer.filevault_enabled is False:
        found[CHECK_FILEVAULT] = "FileVault is off"
    return found


def stale_days_setting():
    from .. import app_settings as s
    try:
        return max(1, int(s.get(s.JAMF_STALE_DAYS)))
    except ValueError:
        return 30


def evaluate(baseline=None, stale_days=None):
    """Re-run every check against the stored computers. Returns (opened, closed).

    Opens a finding the first time a Mac fails a check, reopens the same row
    if it fails again later, and closes it when the Mac passes or leaves
    Jamf. Triage state and risk links belong to people and are left alone.
    The caller commits.
    """
    baseline = baseline or Baseline.from_settings()
    stale_days = stale_days or stale_days_setting()
    now = _now()
    opened = closed = 0
    existing = {(f.computer_id, f.check_key): f for f in JamfFinding.query.all()}
    still_failing = set()

    for computer in JamfComputer.query.filter_by(present=True).all():
        for check, detail in failures(computer, baseline, stale_days, now).items():
            key = (computer.id, check)
            still_failing.add(key)
            row = existing.get(key)
            if row is None:
                row = JamfFinding(computer_id=computer.id, check_key=check,
                                  first_seen_at=now, state=STATE_OPEN)
                db.session.add(row)
                existing[key] = row
                opened += 1
            elif not row.is_open:
                row.state, row.closed_at = STATE_OPEN, None
                opened += 1
            row.detail = detail[:500]
            row.last_seen_at = now

    for key, row in existing.items():
        if row.is_open and key not in still_failing:
            row.state, row.closed_at = STATE_CLOSED, now
            closed += 1

    db.session.flush()
    record_day(baseline, stale_days)
    return opened, closed


def counts(baseline=None):
    """Today's headline numbers, from the open findings."""
    baseline = baseline or Baseline.from_settings()
    present = JamfComputer.query.filter_by(present=True)
    open_q = JamfFinding.query.filter_by(state=STATE_OPEN)
    return {
        "computers": present.count(),
        "os_failing": (open_q.filter_by(check_key=CHECK_OS).count()
                       if baseline.ok else None),
        "stale": open_q.filter_by(check_key=CHECK_STALE).count(),
        "filevault_off": open_q.filter_by(check_key=CHECK_FILEVAULT).count(),
        "filevault_unknown": present.filter(JamfComputer.filevault_enabled.is_(None)).count(),
    }


def record_day(baseline, stale_days):
    today = date.today()
    row = db.session.get(JamfPostureDay, today) or JamfPostureDay(day=today)
    figures = counts(baseline)
    row.computers = figures["computers"]
    row.os_failing = figures["os_failing"]
    row.stale = figures["stale"]
    row.filevault_off = figures["filevault_off"]
    row.filevault_unknown = figures["filevault_unknown"]
    row.baseline = baseline.label()[:100]
    row.stale_days = stale_days
    db.session.add(row)


def history(days=30):
    since = date.today() - timedelta(days=days)
    return (JamfPostureDay.query.filter(JamfPostureDay.day >= since)
            .order_by(JamfPostureDay.day.desc()).all())
