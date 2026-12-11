"""Jamf Pro API client for computer inventory. Read only.

Two calls wide:

    POST /api/oauth/token                 client credentials -> bearer token
    GET  /api/v4/computers-inventory      page through computers

Per Jamf's developer reference (developer.jamf.com). v4 is current; Jamf
marked v3 deprecated on 2026-07-14. A server too old for v4 answers 404,
and the client falls back to v3, then v1, once, and remembers which worked.

The API client needs one privilege: Read Computers. The inventory sections
read here are GENERAL, HARDWARE, OPERATING_SYSTEM, DISK_ENCRYPTION and
USER_AND_LOCATION. Nothing here reads FileVault recovery keys; that is a
separate endpoint behind View Disk Encryption, and this job has no use for it.
"""

import logging
import time
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

import requests

log = logging.getLogger(__name__)

INVENTORY_PATHS = ("/api/v4/computers-inventory", "/api/v3/computers-inventory",
                   "/api/v1/computers-inventory")
SECTIONS = ("GENERAL", "HARDWARE", "OPERATING_SYSTEM", "DISK_ENCRYPTION",
            "USER_AND_LOCATION")
MIN_PAGE_SIZE = 1
MAX_PAGE_SIZE = 2000


class JamfError(RuntimeError):
    """Any failure talking to Jamf. Carries enough to act on."""


class JamfClient:
    def __init__(self, url, client_id, client_secret, timeout=60, verify=True):
        if not (url and client_id and client_secret):
            raise JamfError("Jamf is not configured. Set JAMF_URL, JAMF_CLIENT_ID and "
                            "JAMF_CLIENT_SECRET.")
        self.base_url = _check_url(url)
        self.client_id = client_id
        self.client_secret = client_secret
        self.timeout = timeout
        self.verify = verify
        self._session = requests.Session()
        self._token = None
        self._token_expires = None
        self.inventory_path = None
        # Read these after iter_computers finishes.
        self.total = None
        self.complete = False
        self.stop_reason = None

    # -- auth ------------------------------------------------------------------
    def _bearer(self):
        now = datetime.now(timezone.utc)
        if self._token and self._token_expires and now < self._token_expires:
            return self._token
        try:
            resp = self._session.post(
                f"{self.base_url}/api/oauth/token",
                data={"grant_type": "client_credentials", "client_id": self.client_id,
                      "client_secret": self.client_secret},
                headers={"Accept": "application/json"},
                timeout=self.timeout, verify=self.verify)
        except requests.RequestException as exc:
            raise JamfError(f"Could not reach {self.base_url}: {exc}") from exc
        if resp.status_code in (400, 401):
            raise JamfError("Jamf rejected the API client (HTTP "
                            f"{resp.status_code}). Check JAMF_CLIENT_ID and "
                            "JAMF_CLIENT_SECRET, and that the client is enabled.")
        if resp.status_code != 200:
            raise JamfError(f"Jamf token request failed: HTTP {resp.status_code} "
                            f"{(resp.text or '')[:200]}")
        body = _json(resp)
        token = body.get("access_token")
        if not token:
            raise JamfError("Jamf returned no access token.")
        life = _int(body.get("expires_in")) or 300
        # Renew a minute early so a long page never starts on a dying token.
        self._token = token
        self._token_expires = now + timedelta(seconds=max(life - 60, 30))
        return token

    # -- fetch -----------------------------------------------------------------
    def iter_computers(self, page_size=500, max_pages=200):
        """Yield (page_number, [computers]) until the last page.

        Sorted by id so page boundaries hold while the pull runs. `complete`
        is True only when the pull reached the end of Jamf's list.
        """
        size = max(MIN_PAGE_SIZE, min(int(page_size), MAX_PAGE_SIZE))
        self.total, self.complete, self.stop_reason = None, False, "max_pages"
        fetched = 0
        for page in range(max_pages):
            query = [("page", page), ("page-size", size), ("sort", "id:asc")]
            query += [("section", s) for s in SECTIONS]
            body = self._inventory(query)
            rows = body.get("results") or []
            if _int(body.get("totalCount")) is not None:
                self.total = _int(body.get("totalCount"))
            fetched += len(rows)
            yield page + 1, rows
            if self.total is not None and fetched >= self.total:
                self.complete, self.stop_reason = True, "end"
                return
            if len(rows) < size:
                # A short page is the last page, if the count agrees or is absent.
                self.complete = self.total is None or fetched >= self.total
                self.stop_reason = "end" if self.complete else "short_page"
                return
        log.warning("Jamf pull stopped at max_pages=%s; results incomplete.", max_pages)

    def _inventory(self, query):
        paths = (self.inventory_path,) if self.inventory_path else INVENTORY_PATHS
        for path in paths:
            resp = self._get(path, query)
            if resp is None:   # 404: this server does not have that version
                continue
            self.inventory_path = path
            return resp
        raise JamfError("This Jamf Pro server has no computers-inventory endpoint "
                        "(tried v4, v3, v1). Check JAMF_URL points at Jamf Pro.")

    def _get(self, path, params, attempts=4):
        url = f"{self.base_url}{path}"
        last_error = None
        for attempt in range(1, attempts + 1):
            headers = {"Authorization": f"Bearer {self._bearer()}",
                       "Accept": "application/json"}
            try:
                resp = self._session.get(url, params=params, headers=headers,
                                         timeout=self.timeout, verify=self.verify)
            except requests.RequestException as exc:
                last_error = f"network error: {exc}"
                time.sleep(min(2 ** attempt, 30))
                continue
            if resp.status_code == 200:
                return _json(resp)
            if resp.status_code == 404:
                return None
            if resp.status_code == 401:
                # A token can be revoked mid-run. Get a new one, once.
                if attempt == 1:
                    self._token = None
                    continue
                raise JamfError("Jamf rejected the access token (401).")
            if resp.status_code == 403:
                raise JamfError("Jamf refused the request (403). The API client's role "
                                "needs the Read Computers privilege.")
            if resp.status_code == 429:
                wait = _int(resp.headers.get("Retry-After")) or min(5 * attempt, 60)
                log.warning("Jamf rate limit hit; waiting %ss", wait)
                time.sleep(min(wait, 120))
                last_error = "429 rate limited"
                continue
            if 500 <= resp.status_code < 600:
                last_error = f"HTTP {resp.status_code}"
                time.sleep(min(2 ** attempt, 30))
                continue
            raise JamfError(f"Jamf request failed: HTTP {resp.status_code} "
                            f"{(resp.text or '')[:200]}")
        raise JamfError(f"Jamf request failed after {attempts} attempts: {last_error}")

    def test_connection(self):
        """Get a token, read one computer. Returns (ok, message)."""
        try:
            for _page, rows in self.iter_computers(page_size=1, max_pages=1):
                total = f"{self.total:,}" if self.total is not None else "an unknown number of"
                return True, (f"Connected to {self.base_url} using {self.inventory_path}. "
                              f"Jamf lists {total} computer(s).")
            return True, f"Connected to {self.base_url}. No computers returned."
        except JamfError as exc:
            return False, str(exc)
        except Exception as exc:  # noqa: BLE001
            return False, f"Unexpected error: {exc}"


def _check_url(url):
    """JAMF_URL receives the client secret. HTTPS only, no path tricks."""
    parts = urlsplit(url.strip())
    if parts.scheme != "https" or not parts.hostname:
        raise JamfError(f"JAMF_URL must be an https:// URL to your Jamf Pro server; "
                        f"got '{url}'.")
    port = f":{parts.port}" if parts.port else ""
    return f"https://{parts.hostname.lower()}{port}"


def _json(resp):
    try:
        body = resp.json()
    except ValueError as exc:
        raise JamfError(f"Jamf returned non-JSON: {(resp.text or '')[:200]}") from exc
    if not isinstance(body, dict):
        raise JamfError("Jamf returned an unexpected response shape.")
    return body


def _int(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def parse_time(value):
    """Jamf timestamps are ISO 8601, usually with a Z. Naive UTC, or None."""
    if not value:
        return None
    text = str(value).strip().replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        try:
            parsed = datetime.fromisoformat(text[:19])
        except ValueError:
            return None
    if parsed.tzinfo is not None:
        parsed = parsed.astimezone(timezone.utc).replace(tzinfo=None)
    return parsed
