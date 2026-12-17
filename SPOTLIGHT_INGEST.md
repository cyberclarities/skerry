# Spotlight Ingest — Setup and Operation

CrowdStrike Falcon Spotlight findings land in a staging queue. A person
reviews them. Some become risks in the register. Nothing becomes a risk on
its own.

---

## 1. Background — why a queue and not a direct import

Skerry's register holds a few dozen risks that people have thought about.
Spotlight on a mid-size estate returns tens of thousands of findings a night.
Piping one into the other turns the register into a scanner report, and a
register nobody trusts is a register nobody reads.

So the shape is a queue in front of the register:

```
Falcon Spotlight API
        │  nightly pull, FQL-filtered
        ▼
  spotlight_findings          ← staging. One row per host+CVE, Critical and
  spotlight_hosts               High only. Every affected product is listed
  spotlight_deletions           on the row. Deletions are remembered.
  spotlight_remediations        Fix names, keyed on Spotlight's remediation ID.
        │
        │  an operator reviews and decides
        ▼
  spotlight_elevations        ← the decision record: what was elevated,
        │                       by whom, what the suggested scores were
        ▼
      risks  +  vulnerability_findings   ← the register, unchanged
```

The last arrow is a **copy**, not a link. Elevation writes ordinary
`VulnerabilityFinding` rows against the new risk, so every existing export,
Risk Action Request, open/High count, and "oldest open" line keeps working with
no change at all. The staging row remembers which risk it became and which
copied row carries its data — that is what makes "where did this number come
from?" answerable later.

---

## 2. Issue — the database upgrade path

Skerry has no Alembic and no migration history; `create_app()` calls
`db.create_all()` on boot. That method creates tables that do not exist and
leaves alone the ones that do.

**So the upgrade is: pull the code, restart. There is no migration step.**

The four new tables (`spotlight_hosts`, `spotlight_findings`,
`spotlight_elevations`, `spotlight_sync_runs`) are created on first boot. A later
release added `spotlight_remediations`, the same way. Not
one column is added to, removed from, or altered on `users`, `risks`,
`audit_log`, `trend_log`, `vulnerability_findings`, `lookup_items`, or
`nist_csf_reference`.

That constraint is enforced by a test, not by good intentions:
`tests/test_spotlight_ingest.py::test_existing_schema_and_data_survive_the_upgrade`
builds a database from the pre-change models, adds rows, boots with the new
models, and asserts that every legacy `CREATE TABLE` statement is
byte-identical and every row unchanged. Run it before you deploy.

Two consequences worth knowing:

- `spotlight_findings.risk_id` and `spotlight_findings.vuln_finding_id`
  are **plain indexed integers, not foreign keys**. A real FK to `risks`
  would change how the existing admin delete-risk route behaves. Referential
  integrity is handled in the application: `SpotlightElevation.risk`
  resolves to `None` when the risk has been deleted, and the elevation row
  keeps the risk reference (`SKR-014`) so the history stays readable.
- Take a copy of `data/risk_register.db` before the first boot anyway.
  Free, and it costs you nothing to have it.

### Rollback

Revert the code and restart. The new tables stay in the file, unread and
unreferenced — SQLite does not care, and neither does the old code. If you
want them gone, `DROP TABLE` the four `spotlight_*` tables on a copy first
and check the app still starts.

---

## 3. Configuration

### 3.1 CrowdStrike API client

In the Falcon console: **Support and resources → API clients and keys → Create
API client.**

Grant exactly one scope:

| Scope | Permission |
|---|---|
| Spotlight vulnerabilities | **Read** |

Nothing in this integration writes back to CrowdStrike. A key with more than
read on one service is more key than the job needs — and it is the key that
ends up in a `.env` file on a server.

Note the **base URL** the console shows you when the client is created. The
wrong region returns a 401 with a perfectly valid key, which is a confusing
half hour.

### 3.2 Environment

Add to `.env` (docker-compose already passes the whole file through):

```dotenv
# --- CrowdStrike Falcon Spotlight ---------------------------------------
FALCON_CLIENT_ID=your-client-id
FALCON_CLIENT_SECRET=your-client-secret

# us-1 | us-2 | eu-1 | us-gov-1 | us-gov-2
FALCON_CLOUD_REGION=us-1
# Or set the base URL directly and ignore the region:
# FALCON_BASE_URL=https://api.us-2.crowdstrike.com

# The Spotlight API requires an FQL filter — there is no "everything" query.
# Keep expired in it; see 3.3.
SPOTLIGHT_FQL_FILTER=status:'open',status:'reopen',status:'expired'

# Records per request (max 5000) and requests per sync. The product is the
# most one sync can pull. See section 4.
SPOTLIGHT_PAGE_SIZE=1000
SPOTLIGHT_MAX_PAGES=1000

# Severities kept. Enforced in Skerry on every record, whatever the filter.
SPOTLIGHT_SEVERITIES=CRITICAL,HIGH
SPOTLIGHT_SYNC_ENABLED=true
SPOTLIGHT_SYNC_HOUR=5
SPOTLIGHT_SYNC_MINUTE=30
FALCON_HTTP_TIMEOUT=60
```

Restart, then go to **Admin → Spotlight Sync** and press **Test connection**.
It pulls exactly one record and reports what it found or what went wrong.

### 3.3 Choosing an FQL filter

The default pulls every open and reopened finding, plus expired ones. On a
large estate that is a queue no one can work. Narrow it until the New count
is a number a person can actually get through.

Two rules hold whatever you narrow by:

- **Keep `status:'expired'`.** Spotlight marks a finding expired when the
  host is deleted or has not checked in for 45 days, and drops it from the
  API three days later. Leave expired out and those findings simply stop
  coming back, which Skerry cannot tell apart from a patch. A retired server
  would read as remediated on its risk.
- **Do not narrow by `cve.severity`.** `SPOTLIGHT_SEVERITIES` already keeps
  only Critical and High. Skerry has to see the Medium and Low open records
  so a CVE rescored below High is still known to be open; filter them out at
  the API and a rescore looks like a fix.

Narrowing by host (product type, tags, groups) is safe for closure only if
you never change the filter afterward: a host that falls outside a new
filter reads as patched on the next sync.

FQL joins with `+` for AND and `,` for OR:

| Goal | Filter |
|---|---|
| Open findings (default) | `status:'open',status:'reopen',status:'expired'` |
| Open, High and Critical only | `status:'open'+cve.severity:['HIGH','CRITICAL']` |
| Open, CISA KEV only | `status:'open'+cve.is_cisa_kev:true` |
| Open on servers | `status:'open'+host_info.product_type_desc:'Server'` |
| Open, ExPRT High or above | `status:'open'+cve.exprt_rating:['HIGH','CRITICAL']` |
| Open, seen in the last 30 days | `status:'open'+last_seen_within:'30'` |

Filterable fields, per the CrowdStrike API definition: `aid`, `cid`,
`last_seen_within`, `status`, `cve.id`, `cve.is_cisa_kev`,
`cve.remediation_level`, `cve.cps_rating`, `cve.exprt_rating`,
`cve.exploit_status_to_include`, `cve.severity`, `cve.base_score`,
`cve.types`, `host_info.asset_criticality`, `host_info.asset_roles`,
`host_info.internet_exposure`, `host_info.tags`, `host_info.groups`,
`host_info.product_type_desc`, `host_info.platform_name`,
`suppression_info.is_suppressed`, `suppression_info.reason`,
`host_info.instance_state`. Wildcards are not supported.

You can override the filter for a single run from the Spotlight Sync page
without changing `.env`.

---

## 4. How the sync behaves

Endpoint: `GET /spotlight/combined/vulnerabilities/v1`, facets `cve`,
`host_info`, `remediation`. Paged on the `after` token,
`SPOTLIGHT_PAGE_SIZE` records a page (default 1000, API maximum 5000), at
most `SPOTLIGHT_MAX_PAGES` pages (default 1000). Their product is the most
one sync can pull. Before 2026-12-03 the page size was fixed at 400 and the
cap at 500, a 200,000-record ceiling that a mid-size tenant hits every
night; a run stopped there closed nothing and still said success.

| Situation | What happens |
|---|---|
| Finding below Critical/High | **Not stored.** Set by `SPOTLIGHT_SEVERITIES`. |
| Finding seen for the first time | New row, state **New** |
| Same host+CVE reported for several products | **One row**, listing every affected product. Spotlight issues one record per product; Skerry keys rows on host+CVE, not on Spotlight's record id. |
| Same finding on a later pull | Row updated in place. No duplicate. Affected products reflect the latest pull. |
| An operator deleted it, Spotlight still reports it open | **Skipped.** It stays out of the queue. |
| An operator deleted it, Spotlight stopped reporting it | Marked closed on the Deleted list. If it ever comes back, that is a reopen: it returns as **New**. |
| Spotlight stops reporting it (patched) | Marked **closed**, dated that night, and drops out of the queue. **Row kept.** The default filter fetches open findings only, so this is how a fix shows up. Only from a complete pull; see below. |
| Spotlight reports it expired (host deleted, or offline 45 days) | Marked **expired** and drops out of the queue. **Row kept.** Not treated as a fix: a copy on a risk stays **Open** and the risk's audit log says the host went away. The risk owner decides whether to mark it Remediated. |
| Re-rated below Critical/High while still open | **Left open.** The CVE is still on the host; only its score changed. An unelevated row is removed by the startup cleanup; an elevated one stays open on its risk. It is never reported as fixed. |
| Spotlight reports it closed | Marked **closed**. **Row kept.** |
| A closed finding is reported open again | Reopens in place. Its triage state is left alone. If it is on a risk and its copy says Remediated, the copy goes back to **Open**, with an audit entry. |
| The pull stops short (page cap, or an empty page Spotlight says is not the end) | Run recorded as **partial**, with how far it got against Spotlight's total. Everything it did see is updated, but **nothing is closed by absence**. Raise `SPOTLIGHT_PAGE_SIZE` or `SPOTLIGHT_MAX_PAGES`. |
| Operator already triaged or dismissed it | Triage state **left alone.** A sync never undoes a human decision. |
| One malformed record | Counted as skipped, sync continues |
| Token expires mid-run | Re-authenticates and continues |
| Rate limited (429) | Waits the `X-RateLimit-RetryAfter` the API asks for |
| Any failure | Run recorded as **failed** with the error. It does not leave yesterday's numbers looking current. |
| **Run sync now** pressed | The sync starts on a background thread and the page returns at once. The Sync page refreshes every 15 seconds until it finishes. Missing credentials fail straight away, in the request. |
| A sync is already running | A second manual sync is refused, and the nightly run skips rather than running alongside. |
| The app restarts mid-sync | The run is marked **failed**, "Interrupted," on the next start. Everything committed before the restart is kept; run the sync again to finish. |

Closed findings are kept, not deleted. A closed finding that was once
elevated is evidence, and deleting evidence to tidy a queue is how you lose
the ability to answer a question six months later.

Closing by absence is trusted only from a sync that could have seen the
finding: the configured filter (not a one-off manual filter), a pull that
reached the end (Spotlight sent no next-page token, or its own total was
met), not stopped at the page cap, and at least one record returned. An
empty response is treated as a hiccup or a broken filter, never as proof
that everything was fixed. An empty page that still points at more results
is not the end either; trusting it once closed every finding past it. The
same rule governs deleted findings.

After every sync that finishes, closures are pushed onto findings already
copied into risks: they flip to *Remediated*, and nothing else changes. A
severity or date an operator corrected by hand is never overwritten. If
Spotlight later reports the finding open again, the copy goes back to
*Open*; a rollback or reimage would otherwise leave the risk saying fixed,
and the queue would not show it either, because the finding is elevated.
Expired findings are never flipped to Remediated. Each of these changes is
written to the risk's audit log. **Reconcile remediated findings** on the
Sync page runs the Remediated step on demand.

If your runs have been stopping at the old 200,000 ceiling, the first
complete run after the upgrade closes every finding patched since, in one
night, and flips the elevated ones to Remediated. Tell the risk owners
before it happens.

---

## 5. Working the queue

**Spotlight Ingest** in the sidebar opens the host rollup: one row per host,
ordered by KEV count, then worst severity, then highest CVSS. That ordering
is the point — it puts the thing being exploited today above the thing with
the prettiest CVSS number.

Three routes into a decision:

- **Host view → Review.** The normal case. One host's open findings become
  one risk.
- **CVE view.** One row per CVE, longest-open first. See 5.1.
- **Finding view.** A flat filterable list. Select any rows and elevate the
  selection.

Then either:

- **Elevate** — opens a pre-filled risk form. Nothing is written until you
  press **Create** on that form.
- **Mark triaged** — looked at, not yet decided.
- **Dismiss** — needs a reason, and records who and when. A queue where
  things disappear with no reason attached is a queue nobody trusts.
  The row stays in the queue's history.
- **Delete** — for noise. The row is removed and the host+CVE is remembered
  on the **Deleted findings** list (linked under the counters), with who
  deleted it, when, and the reason if one was given. It stays out while
  Spotlight keeps reporting it open. If Spotlight stops reporting it and it
  later reappears, that is a reopen, and it comes back as New. **Restore**
  on the Deleted list brings it back on the next sync. A finding attached to
  a risk cannot be deleted; it is that risk's evidence.

"Stopped reporting it" is judged only by a scheduled or default manual sync
that reaches the end of Spotlight's results. A manual sync with a one-off
filter, or a run recorded as partial, proves nothing by what it left out.

### 5.1 Working by CVE

The **CVE view** button on the host or finding view groups the queue by CVE.
This is the path for a widely-discovered issue: one CVE, many hosts, one risk.

Age is how long the CVE has been open on our hosts, counted from the earliest
finding Spotlight has for it. That is the exposure window we own. The CVE's
publish date shows beside it, but a CVE published two years ago that landed
on a new server last week is a last-week problem.

By default the view shows CVEs open **60 days or more**, oldest first, and
says how many younger ones it is holding back. The **Open on our hosts**
filter changes the line (any age, 30, 60, 90, 180 days). The column headers
re-sort by host count, or by risk (KEV, then ExPRT.AI, then CVSS, then host
count). Every other filter, Type and Internet-facing included, applies and
carries through to the CVE page.

**Review** opens the CVE: its description, scores, KEV status, and every
affected host. Uncheck any host that does not belong, then **Elevate**. When
the selection is a single CVE, the risk form is built from that CVE's own
data: the threat description names the CVE, the affected software, the host
count and types, the ratings, the publish date, the published description,
KEV status with the CISA deadline, and the longest-open host. The
vulnerability detail carries the CVSS vector, exploit status, the affected
software, and each host with its type and days open. All of it is editable
before you create the risk.

**Bulk delete by CVE.** One product often carries a dozen CVEs that the same
patch fixes, and the queue shows all of them. Click the **Product** header to
group CVEs by product (oldest first within each), keep the one you will track,
check the rest, and press **Delete selected CVEs**. Give a reason; it is kept
on the Deleted findings list.

Each finding goes exactly as the per-finding Delete does it: the host+CVE is
remembered, stays out while Spotlight reports it open, and comes back if it
closes and later reopens. Findings attached to a risk are left alone. The
delete covers only what the filters show, so filtering to one host type
deletes those CVEs on those hosts and nowhere else. A host that turns up with
a deleted CVE in a later sync arrives as New, because that host was never
deleted. Up to 500 CVEs per action.

**Delete hosts that are gone from CrowdStrike.** A system retired from
Falcon can linger in the queue, because Spotlight keeps reporting a host's
vulnerabilities for a while after the agent stops checking in. Set **Not seen
in Falcon** to 30+ days (or whatever fits your retirement process) to list
those hosts, read the **Last seen** column, check the ones that are truly
gone, and press **Delete selected hosts**. One host at a time works from the
host page with **Delete host**.

This is not the CVE delete. It takes every finding on the host, closed and
dismissed included, not just what the filters show. Each finding is
remembered on the Deleted findings list, so the rule is the same: while
Spotlight still reports the host's CVEs open, they stay out. Once a complete
sync stops returning them, the marks are closed, and if the host ever comes
back to Falcon under the same agent ID, it returns to the queue as New. A
host with any finding on a risk keeps that finding and its host row; the
rest of its findings go. Up to 500 hosts per action.

### 5.2 Upgrading an existing queue

The first start after this version cleans the existing queue once:
duplicate rows for one host+CVE are merged into one, and findings below
Critical/High are deleted. When duplicates disagree, the row a person acted
on survives (elevated, then dismissed, then triaged), and its products list
gains the others'. Any finding already attached to a risk is kept whatever
its severity. The cleanup is logged, and it does nothing on later starts.

---

## 6. The suggested scores, and where they come from

The elevation form arrives with likelihood and impact filled in, and the
arithmetic printed above them. They are suggestions. You set the final
numbers.

**Likelihood** starts from the CrowdStrike **ExPRT.AI** rating, not the CVSS
base score, because ExPRT weighs observed exploitation and a base score does
not change no matter what attackers are actually doing.

| ExPRT.AI rating | Starting likelihood |
|---|---|
| Critical | 5 |
| High | 4 |
| Medium | 3 |
| Low | 2 |

With no ExPRT rating present, it falls back to the CVSS base score one band
lower than the ExPRT equivalent — a score with no exploitation signal
deserves less confidence than a rating that has one.

Then, capped at 5:

- **+1** if any CVE in scope is on the CISA KEV catalog
- **+1** (if not KEV) if any CVE has exploit status *Actively used*
- **+1** if any host in scope is flagged internet-facing in Falcon

**Impact** starts from the highest CVSS v3.1 base score in scope, using the
FIRST qualitative bands (9.0+ → 5, 7.0+ → 4, 4.0+ → 3, 0.1+ → 2), then:

- **+1** if any host carries Critical or High asset criticality in Falcon
- **+1** (if not the above) if any host is a server or domain controller
- **+1** if the scope covers 10 or more hosts

Worst case drives both, deliberately — a risk covering ten hosts is at least
as bad as its worst host, and averaging would hide the one that matters.

**Control effectiveness is left blank on purpose.** A control you have not
tested is not a control you can claim, and the scanner has no opinion on
yours.

**Business process is left blank too**, and it is the one field that matters
most. Spotlight cannot tell you what the host does for the business. Leave it
empty and the action request reads like a scan report instead of a risk.

Every suggestion, and the rationale that produced it, is written to the
elevation record and appended to the risk's notes. So when someone asks in
six months why `SKR-014` was scored 5 × 5, the answer is in the record rather
than in someone's memory.

Sources for the scales:

- ExPRT.AI ratings and `exploit_status` codes — CrowdStrike Falcon Spotlight
  API, `/spotlight/combined/vulnerabilities/v1`, `cve` facet.
- CVSS v3.1 qualitative severity ranges — FIRST, *Common Vulnerability
  Scoring System v3.1: Specification Document*, section 5.
  https://www.first.org/cvss/v3.1/specification-document
- CISA Known Exploited Vulnerabilities catalog —
  https://www.cisa.gov/known-exploited-vulnerabilities-catalog

---

## 7. What elevation writes

For a selection of staged findings, one **Risk** with:

| Risk field | Filled from |
|---|---|
| `asset_system` | Hostname, or a host summary for a multi-host risk |
| `threat_description` | Plain-language summary — counts, KEV status, oldest finding |
| `vulnerability_detail` | One line per CVE, worst-first, with the API endpoint cited |
| `threat_intel_source` | `CrowdStrike Falcon Spotlight` |
| `assurance_source` | `Vulnerability Scan` |
| `risk_velocity` | Rapid / Moderate / Slow, from exploitation signal |
| `remediation_action` | The remediations Spotlight identifies |
| `date_identified` | Earliest Spotlight `created_timestamp` in scope |
| `nist_csf_subcategory` | `ID.RA-01`, so CSF Coverage is populated by default |
| `notes_history` | Ingest provenance and the full score rationale |

Plus one `VulnerabilityFinding` per staged finding, with `vulnerable_product`
prefixed by the hostname — because on a multi-host risk, "OpenSSL 1.1.1k"
eleven times tells the reader nothing, and "web03 | OpenSSL 1.1.1k" tells
them where to go.

Plus audit log entries, exactly as a manually-created risk gets.

A finding already on a risk cannot be elevated a second time. Selecting it
again is not an error — it is skipped, and you are told how many were.

---

## 8. Permissions

| Action | Role |
|---|---|
| View the ingest queue | Any logged-in user |
| Elevate, triage, dismiss, delete, restore | Operator or Admin |
| Run a sync, test the connection, reconcile | Admin |

Sync is admin-only because it touches an external system with a stored key.

---

## 9. Running the tests

```bash
python -m pytest tests/ -q
```

Nineteen tests, no network, no CrowdStrike tenant required. They cover the
schema-safety guarantee, the normalizer against a saved payload, dedupe
across repeated syncs, the "sync never undoes a triage decision" rule, the
scoring suggestions, the elevation copy, double-elevation refusal, and what
happens to an elevation record when its risk is deleted.

The API response shape in `tests/sample_spotlight_payload.json` is built from
the published CrowdStrike endpoint definition. **Before you trust the first
real sync, run one against your own tenant with a narrow filter** — something
like `status:'open'+cve.is_cisa_kev:true` — and check the parsed fields on a
host you know. Field names vary between Falcon tenants and API versions, and
the honest position is that this has been tested against a saved payload, not
against your CID.
