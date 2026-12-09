"""Splashtop Open API client for team vulnerabilities.

Two calls wide:

    GET /api/open/v1/users/basic_info                 find the team ID
    GET /api/open/v1/teams/{team_id}/vulnerabilities  page through team CVEs

Per Splashtop's API reference (docs.splashtop.com, "Vulnerabilities" and
"General Splashtop User Information"). The vulnerabilities endpoint is open
to Team Owner and Team Super Admin, and is on Splashtop's list of calls a
read-only token can make. Use a read-only token. Nothing here writes back.

Auth is a static Web API token sent as a Bearer header. There is no refresh:
a 401 means the token is wrong, revoked, or from the other region.
"""

import logging
import time
from datetime import date
from urllib.parse import urlsplit

import requests

log = logging.getLogger(__name__)

# Splashtop runs separate stacks per region. A token from my.splashtop.eu is
# not valid on the US host, and the failure is a plain 401.
REGIONS = {
    "us": "https://webapi.splashtop.com",
    "eu": "https://webapi.splashtop.eu",
    "oc": "https://webapi.splashtop.nr",
}
ALLOWED_HOST_SUFFIXES = (".splashtop.com", ".splashtop.eu", ".splashtop.nr")

MIN_PAGE_SIZE = 20
MAX_PAGE_SIZE = 500

# Splashtop's envelope reports success as 200 or 20200; their example shows
# the string "success". Accept all three rather than guess which one a given
# tenant's backend returns.
SUCCESS_RESULTS = {"success", "200", "20200"}

# Team ID sources in basic_info, most likely first. The reference shows every
# scope carrying the same number; it does not promise they always match.
TEAM_ID_SCOPES = (
    ("inventory", "team_id"),
    ("team_computers", "stb_team_id"),
    ("team_users", "stb_team_id"),
    ("service_desk", "team_id"),
)


class SplashtopError(RuntimeError):
    """Any failure talking to Splashtop. Carries enough to act on."""


class SplashtopClient:
    def __init__(self, token, region="us", base_url=None, team_id=None,
                 timeout=60, verify=True):
        if not token:
            raise SplashtopError(
                "Splashtop API token is not configured. Set SPLASHTOP_API_TOKEN.")
        region = (region or "us").strip().lower()
        if base_url:
            _check_base_url(base_url)
        self.base_url = (base_url or REGIONS.get(region) or "").rstrip("/")
        if not self.base_url:
            raise SplashtopError(
                f"Unknown Splashtop region '{region}'. Valid values: "
                f"{', '.join(sorted(REGIONS))} -- or set SPLASHTOP_BASE_URL.")
        self.token = token
        self.team_id = str(team_id).strip() if team_id else None
        self.team_id_source = "SPLASHTOP_TEAM_ID" if self.team_id else None
        self.timeout = timeout
        self.verify = verify
        self._session = requests.Session()
        # Read these after iter_vulnerabilities finishes.
        self.total = None
        self.complete = False
        self.stop_reason = None

    def _headers(self):
        return {"Authorization": f"Bearer {self.token}", "Accept": "application/json"}

    # -- team ------------------------------------------------------------------
    def resolve_team_id(self):
        """Use SPLASHTOP_TEAM_ID if set; otherwise read it from basic_info."""
        if self.team_id:
            return self.team_id
        body = self._get("/api/open/v1/users/basic_info")
        scopes = (body.get("data") or {}).get("scopes") or {}
        for scope, field in TEAM_ID_SCOPES:
            value = (scopes.get(scope) or {}).get(field)
            if value not in (None, ""):
                self.team_id = str(value)
                self.team_id_source = f"basic_info scopes.{scope}.{field}"
                return self.team_id
        raise SplashtopError(
            "Could not find a team ID for this token. Set SPLASHTOP_TEAM_ID.")

    # -- fetch -----------------------------------------------------------------
    def iter_vulnerabilities(self, page_size=MAX_PAGE_SIZE, max_pages=200, params=None):
        """Yield (page_number, [team_cves]) until the last page.

        Sorted by CVE name so page boundaries are stable while a pull runs.
        `complete` is True only when the pull reached Splashtop's last page.
        """
        team_id = self.resolve_team_id()
        size = max(MIN_PAGE_SIZE, min(int(page_size), MAX_PAGE_SIZE))
        path = f"/api/open/v1/teams/{team_id}/vulnerabilities"
        self.total, self.complete, self.stop_reason = None, False, "max_pages"
        fetched = 0
        page = 0
        while page < max_pages:
            page += 1
            query = {"page": page, "page_size": size, "order_by": "name", "order": "asc"}
            query.update(params or {})
            body = self._get(path, query)
            data = body.get("data") or {}
            rows = data.get("team_cves") or []
            pagination = data.get("pagination") or {}
            total_pages = _int(pagination.get("total_pages"))
            if _int(pagination.get("total_count")) is not None:
                self.total = _int(pagination.get("total_count"))
            fetched += len(rows)
            yield page, rows

            if total_pages is not None and page >= total_pages:
                self.complete, self.stop_reason = True, "end"
                return
            if not rows:
                # An empty page. The end only if the totals agree.
                self.complete = (total_pages is not None and page >= total_pages) or (
                    self.total is not None and fetched >= self.total)
                self.stop_reason = "end" if self.complete else "empty_page"
                return
            if total_pages is None and len(rows) < size:
                # No pagination block: a short page is the last page.
                self.complete, self.stop_reason = True, "end"
                return
        log.warning("Splashtop pull stopped at max_pages=%s; results incomplete.", max_pages)

    def _get(self, path, params=None, attempts=4):
        url = f"{self.base_url}{path}"
        last_error = None
        for attempt in range(1, attempts + 1):
            try:
                resp = self._session.get(url, params=params, headers=self._headers(),
                                         timeout=self.timeout, verify=self.verify)
            except requests.RequestException as exc:
                last_error = f"network error: {exc}"
                time.sleep(min(2 ** attempt, 30))
                continue

            if resp.status_code == 200:
                body = _json(resp)
                result = str(body.get("result", "success")).lower()
                if result not in SUCCESS_RESULTS:
                    raise SplashtopError(
                        f"Splashtop returned result '{body.get('result')}': {_safe_error(resp)}")
                return body
            if resp.status_code == 401:
                raise SplashtopError(
                    "Splashtop rejected the token (401). Check SPLASHTOP_API_TOKEN, and "
                    "that SPLASHTOP_REGION matches the console the token came from.")
            if resp.status_code == 403:
                raise SplashtopError(
                    f"Splashtop refused the request (403): {_safe_error(resp)}. The "
                    f"vulnerabilities API needs a Team Owner or Team Super Admin token, "
                    f"and AEM on the team.")
            if resp.status_code == 429:
                wait = _int(resp.headers.get("Retry-After")) or min(5 * attempt, 60)
                log.warning("Splashtop rate limit hit; waiting %ss", wait)
                time.sleep(min(wait, 120))
                last_error = "429 rate limited"
                continue
            if 500 <= resp.status_code < 600:
                last_error = f"HTTP {resp.status_code} {_safe_error(resp)}"
                time.sleep(min(2 ** attempt, 30))
                continue
            raise SplashtopError(
                f"Splashtop request failed: HTTP {resp.status_code} {_safe_error(resp)}")
        raise SplashtopError(f"Splashtop request failed after {attempts} attempts: {last_error}")

    def test_connection(self):
        """Resolve the team, pull one page of 20. Returns (ok, message)."""
        try:
            team = self.resolve_team_id()
            for _page, rows in self.iter_vulnerabilities(page_size=MIN_PAGE_SIZE, max_pages=1):
                total = f"{self.total:,}" if self.total is not None else "an unknown number of"
                return True, (f"Connected to {self.base_url}, team {team} "
                              f"(from {self.team_id_source}). Splashtop lists {total} "
                              f"CVE(s); the first page returned {len(rows)}.")
            return True, f"Connected to {self.base_url}, team {team}. No CVEs returned."
        except SplashtopError as exc:
            return False, str(exc)
        except Exception as exc:  # noqa: BLE001
            return False, f"Unexpected error: {exc}"


def _check_base_url(url):
    """SPLASHTOP_BASE_URL receives the token. Refuse anything that is not
    HTTPS to a Splashtop host, so a typo cannot send it somewhere else."""
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    if parts.scheme != "https" or not host.endswith(ALLOWED_HOST_SUFFIXES):
        raise SplashtopError(
            f"SPLASHTOP_BASE_URL must be an https:// URL on a Splashtop host "
            f"(*.splashtop.com, *.splashtop.eu, *.splashtop.nr); got '{url}'.")


def _json(resp):
    try:
        body = resp.json()
    except ValueError as exc:
        raise SplashtopError(f"Splashtop returned non-JSON: {(resp.text or '')[:200]}") from exc
    if not isinstance(body, dict):
        raise SplashtopError("Splashtop returned an unexpected response shape.")
    return body


def _safe_error(resp):
    try:
        body = resp.json()
    except ValueError:
        return (resp.text or "")[:200]
    if not isinstance(body, dict):
        return str(body)[:200]
    data = body.get("data") if isinstance(body.get("data"), dict) else {}
    parts = [str(data.get("error") or "")] + [str(m) for m in (body.get("messages") or [])[:3]]
    text = "; ".join(p for p in parts if p)
    return (text or str(body))[:200]


def _int(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def parse_date(value):
    """Splashtop dates are YYYY-MM-DD, sometimes with a time. Date or None."""
    if not value:
        return None
    try:
        return date.fromisoformat(str(value).strip()[:10])
    except ValueError:
        return None
