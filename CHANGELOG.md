# Changelog

Each release, newest first. The version shown under the logo in the app is
kept in `app/version.py`; see that file for how to release a new one.

## 1.12 (2026-12-18)

### Command-line backup (new)
- `scripts/backup.sh` backs up the database from the Docker host into
  `~/backups`, running or stopped. The copy is taken with SQLite's backup
  API, integrity-checked, and written mode 600. `--keep DAYS` prunes the
  tool's own older backups; `--quiet` is for cron. Fails with a non-zero
  exit. ADMIN_GUIDE.md 9.2 and 9.3 now use it in place of the one-liners.

### Bulk removal of vulnerability rows (new)
- On a risk page, Operators who can edit the risk and Admins can tick
  vulnerability rows and remove them in one step. **Select remediated**
  ticks every Remediated row; the confirmation warns when a selection
  includes rows that are not Remediated.
- Same effect as the trash icon, row by row: each scanner finding returns
  to its ingest queue as New, so a machine that regresses shows up again.
  Nothing is marked Remediated by removing it.
- The audit log records each removed row with its host and status. The
  single-row trash icon now writes the same entry.
- Only the risk's own rows are removed; ids from another risk are ignored.

### New Findings report (new)
- **Reports > New Findings** shows what each source's latest sync stored
  for the first time, or the last 24 hours, 7 days, or 30 days. Spotlight
  findings are grouped by CVE, and a CVE no host has carried before is
  marked as a first sighting, apart from a known CVE spreading to new
  hosts. Splashtop shows CVEs new to the team; Jamf shows Macs newly
  failing a check. KEV and actively exploited CVEs sort first.
- The page says when a sync was partial, and when a window reaches a
  source's first sync, so a baseline is not read as news.
- CSV export of every new row across the three sources.
- Read-only. No schema change.

### Security (OWASP review, REVIEW-2026-12-17.md)
- **Request size cap.** Request bodies over 2 MB are refused with a 413
  page before they are read. Before, anyone who could reach the sign-in page
  could upload an unlimited file, because the CSRF check reads the form
  before sign-in is known. Database import keeps a larger cap, 1 GB by
  default, for a signed-in admin only. New settings `MAX_CONTENT_LENGTH` and
  `DB_IMPORT_MAX_BYTES`; behind Stile, nginx's `client_max_body_size` must
  also allow your largest backup.
- **Display names are unique.** Two users can no longer share one. Before,
  an operator with the same name as a risk's owner got that owner's edit
  rights, and owner email went to whichever namesake the database returned
  first. Owner rights and owner email now apply only when exactly one active
  user has the name. An SSO sign-up whose name is taken becomes
  `Name (email)`. A pair from before still signs in; the startup log names it.
- **Content Security Policy.** Every page now sends one. Scripts run only
  with a per-request nonce. Inline `onchange` and `onclick` handlers on the
  risk form, Remediation Leverage, and the Briefing were moved into script
  blocks. `CSP_REPORT_ONLY=true` sends the policy as report-only if a page
  misbehaves.
- **Safe back links on Splashtop and Jamf triage.** The return address on
  both forms now goes through the same check as sign-in, so `//other.site`
  no longer leaves Skerry.
- **SSO with no group mapped.** The startup log now warns that every user
  the identity provider signs in gets in as a viewer. On a multi-tenant
  discovery URL (`common`, `organizations`, `consumers`) with no group, SSO
  sign-in is refused, since that would admit any Microsoft account.
- **Sign-in audit.** Every sign-in and sign-out, local or SSO, SSO account
  creation, and a role change by group membership each write an `AUDIT` line
  to the log, with account, role, and client address.
- **Signed-in pages are not cached.** Every response to a signed-in user
  carries `Cache-Control: no-store`, so the back button after sign-out does
  not bring register pages back. Static files still cache.
- **X-Forwarded-Host is no longer trusted.** Nothing used it; Caddy and Stile
  both pass the browser's `Host` through.
- **Authenticator sign-in for local accounts.** Password sign-in now takes a
  six-digit code from an authenticator app. A local user without one sets
  it up at their next sign-in: scan a QR code, confirm a code, save ten
  recovery codes. **Account security** in the sidebar makes new recovery
  codes and moves the authenticator to a new phone. Admins reset a lost one
  from the Users page, or from the host with `flask --app run reset-mfa`.
  SSO sign-in is unchanged. `LOCAL_MFA_REQUIRED=false` makes it optional.
- **Sign-out ends every session.** Signing out ends the user's sessions on
  every device, a copied cookie included, instead of only clearing the
  browser it was clicked in.
- **Per-account sign-in limit.** Besides the per-address limit, 20 failures
  per hour on one account, from any addresses, wrong passwords and codes
  together (`LOGIN_USER_RATE_LIMIT`). Successes do not count.
- **`ADMIN_PASSWORD` under 12 characters is refused** at startup, the same
  floor as every password set in the app.
- **Database download no longer times out, or freezes the app.** The one
  Gunicorn worker now serves requests on four threads (`GUNICORN_THREADS`).
  Before, a download to a slow browser, or one left on its Save dialog,
  held the only worker: nobody else got a page, and after
  `GUNICORN_TIMEOUT` the worker was killed with the download half sent
  (`WORKER TIMEOUT` in the log). Behind Stile it was the default, since
  Stile streams large responses instead of spooling them to disk.
- **The sidebar scrolls.** On a window shorter than the menu, Sign out sat
  below the bottom edge where it could not be reached.
- Two new tables, `user_mfa` and `user_session_versions`, created at
  startup. One new package, segno, for the QR code.

### Vulnerability reports (new)
- **Remediation Leverage.** Open Spotlight findings grouped by the fix that
  closes them, ranked by a reward score printed on the page: severity,
  times CISA KEV, active exploitation, internet exposure, and asset
  criticality. Shows findings, hosts, CVEs, and whether each fix is on a
  register risk, with Elevate for the ones that are not. Fixes overlap, so
  the totals count each finding once. Export to CSV.
- **Vulnerability Aging.** Open findings by severity and age, time to fix
  against targets, opened against closed by month, and the longest open.
  Spotlight, Splashtop, and Jamf each on their own tab; the last two count
  age from Skerry's first sync and say so.
- **Process Health.** Triage backlog, reopened findings, stale hosts still
  holding findings, and top fixes with no register risk.
- **One-Page Briefing renamed Briefing, now two pages: the brief, then
  Go deeper.**
  Page 1 stands alone. What's next names the single fix that closes the
  most exposure, and says if it is not on the register. The vulnerability
  panel adds median time to fix for Critical and High against target.
  Needs attention adds how many of the top ten fixes are not on the
  register, kept out of "Need action" so its comparison with older
  snapshots stays true. Page 2 has the top five risks with titles up to
  110 characters, the top five fixes and whether each is on the register,
  and time to fix against target. With a month of history, three next
  steps and five long risk titles, the old single page ran about a
  quarter inch onto a second sheet; each page now has room to spare.
- **Fix names.** A new table, `spotlight_remediations`, keeps each
  Spotlight fix's name against its ID. It fills on the next sync; until
  then the report shows the ID and product.
- New setting `VULN_FIX_TARGETS` (days to fix by severity). New table only.
  Pull the code and restart.

### Jamf Posture (new)
- **Device posture from Jamf Pro.** A nightly, read-only pull of Mac
  inventory, checked three ways: macOS on the approved N / N-1 releases, a
  check-in within 30 days, and FileVault on. Each failure is a row in a
  queue to triage, dismiss with a reason, or raise as a risk on the same
  pre-filled form the other queues use.
- **The macOS baseline is set in the app.** Admin, Jamf Sync takes the
  lowest accepted version for N (e.g. 27.1) and N-1 (e.g. 26.7.2), and the
  check-in window. Anything else fails, including a release newer than N.
  Saving re-checks every Mac at once. With no baseline set, the OS check
  does not run.
- **Evidence, not a test result.** Risks raised from Jamf show how many of
  their Macs still fail. Skerry never records a control test on its own.
- **No CVEs from Jamf.** Falcon already reports them through Spotlight.
- Setup: `JAMF_INGEST.md`. New tables only. Pull the code and restart.

### Admin menu
- **Sync links show only when configured.** Spotlight Sync needs the Falcon
  client ID and secret, Splashtop Sync the API token, Jamf Sync all three
  Jamf settings. The pages still open by address.

### Splashtop Ingest (new)
- **Pull vulnerabilities from Splashtop AEM.** A second queue, beside
  Spotlight, fed nightly from Splashtop's team vulnerabilities API. Review,
  triage, dismiss with a reason, or elevate one or more CVEs to a risk on
  the same pre-filled form Spotlight uses. Read-only against Splashtop.
- **One row per CVE, not per host.** Splashtop reports how many computers
  carry a CVE, not which ones, and the queue says so rather than inventing
  hosts. Identifying the affected systems happens in the Splashtop console.
- **Same closure rules as Spotlight.** Zero computers, or absence from a
  complete pull, closes a CVE. A partial or empty pull closes nothing. A
  rescore below High is not a patch. Copies on risks flip to Remediated,
  and back to Open on a reopen, with an audit entry each time.
- Setup and behavior: `SPLASHTOP_INGEST.md`. New tables only; no existing
  table changes. Pull the code and restart.

### One-Page Briefing
- **Reporting window: 30 days, 3, 6 or 12 months.** The same choices as
  Cairn's leadership report, picked from the buttons across the top. The
  window sets how far back the four figures and the headline compare, and
  how much history the trend chart draws. The rest of the page is today's
  register either way. The window prints in the banner, so a PDF says what
  it covers. Opens on 30 days; the trend there now covers 30 days, not 90.
  A comparison stays off until the daily snapshot is as old as the window.

### Register
- **Action Owner column and filter.** The register shows who owns the
  remediation action next to the risk owner (now labeled Risk Owner). A new
  **Action Owner** filter picks one person, or **Unassigned** for risks
  with no action owner. Search now matches action owner too.

### Spotlight Ingest
- **The sync can pull more than 200,000 records.** Page size was fixed at
  400 and the page cap at 500, so a larger tenant stopped at exactly
  200,000 every night, closed nothing, and reported success. Page size is
  now `SPOTLIGHT_PAGE_SIZE` (default 1000, maximum 5000) and the cap is
  `SPOTLIGHT_MAX_PAGES` (default 1000).
- **A run that stops short says so.** It is recorded as **partial**, not
  success, with how far it got against Spotlight's own total, and it closes
  nothing by absence.
- **An empty page is not the end of the results.** If Spotlight sends an
  empty page that still points at more, the run stops and is partial. It
  used to be trusted as complete, which closed every finding past it.
- **A retired host is not a patch.** The default filter now includes
  `status:'expired'` (host deleted, or offline 45 days). Expired findings
  are marked expired, not closed, and their copies on risks stay Open with
  an audit note, instead of reading Remediated.
- **A reopen reaches the risk.** A finding on a risk that Spotlight reports
  open again goes back from Remediated to Open.
- **Status changes on risks are audited.** Every Remediated, reopen, and
  expired change the sync makes is written to the risk's audit log.

### Upgrading
- In `.env`: set `SPOTLIGHT_PAGE_SIZE=1000` (400 now leaves the ceiling at
  400,000), add `SPOTLIGHT_MAX_PAGES=1000`, and add `status:'expired'` to
  `SPOTLIGHT_FQL_FILTER`. A filter set in `.env` overrides the new default,
  and the sync logs a warning while expired is missing.
- If Sync history shows runs stopped at 200,000, the first complete run
  closes every finding patched since in one night, and flips the elevated
  ones to Remediated. Tell the risk owners first.
- **Every local password account is asked to set up an authenticator app at
  its next sign-in, the admin included.** Have a phone with Microsoft
  Authenticator, Google Authenticator, or a password manager that does
  codes ready before you upgrade, and tell local users it is coming. SSO
  users see no change. To roll it out later, set `LOCAL_MFA_REQUIRED=false`
  in `.env` first; users can still turn it on from Account security.
- Keep `SECRET_KEY` as it is. It now also unlocks the stored authenticator
  keys; a new one means resetting every user's authenticator.
- If you set `ADMIN_PASSWORD` in `.env`, it must be 12 characters or more,
  or the app will not start.
- Rebuild: `docker compose up -d --build`. The new tables are created at
  startup; no other database change.

## 1.11.2 (2026-12-01)

### Register
- **Hide closed is on by default.** The register opens on the risks still
  in play. Turn the switch off to see closed ones; that choice is kept in
  the page address like the other filters. A link asking for Closed by
  status, with the switch not set, still shows them.

### Upgrading
- Rebuild: `docker compose up -d --build`. No settings or database change.

## 1.11.1 (2026-12-01)

### Spotlight Ingest
- **Sort hosts by finding count.** On the Hosts view, click the Findings
  header for largest first, again for smallest first. Hosts with the same
  count keep the worst-first order. The sort holds through filter changes,
  starts back on page 1, and the × beside the header returns to the default.

### Upgrading
- Rebuild: `docker compose up -d --build`. No settings or database change.

## 1.11 (2026-12-01)

### Register
- **Service Desk column.** Each risk shows whether it went to the Service
  Desk: the incident number once recorded, Sent until then, Failed when no
  send went through, or Not sent. Hover for the date; click to open the
  risk's Service Desk card. Shown while ticketing is on, and kept after it
  is switched off if anything was ever sent.
- **Service Desk filter.** Sent, Not sent, or Failed only. Not sent and
  Failed are the list of older risks that still need to go to the desk.
  A risk with one good send counts as Sent, even if a later resend failed.
- **Send selected to Service Desk.** Tick risks in the register and send
  the ones that have not gone, with one confirmation that gives the count.
  Built for clearing older risks that never went to the desk:
  - It never resends. A risk with a send that went through is skipped;
    a deliberate second incident still goes from the risk page.
  - At most 25 per click, oldest Risk ID first. Exchange Online holds a
    mailbox to 30 messages a minute, and the daily notices share it.
  - It stops at the first failure, so a mail outage leaves one failed row,
    not 25.
  - Operators can send only risks they created or own, the same as the
    Send button. Each send is recorded and audited the same way, marked
    "sent from the register" on the risk's Service Desk card.
- **Excel export** adds Service Desk Sent (date, or Failed) and Service Desk
  Incident after the RAG column.

### Upgrading
- Rebuild: `docker compose up -d --build`. No settings or database change.

## 1.10.1 (2026-12-01)

### Email
- **Mail goes out as "Risk Register", not "Skerry".** Notice subjects read
  `[Risk Register] Overdue Action: SKR-042`, and the Service Desk ticket says
  "Logged in Risk Register" and "Sent by Risk Register". If a mail rule or a
  Service Desk rule matches on `[Skerry]`, change it to `[Risk Register]`.
- **`MAIL_NAME`** sets the name, default `Risk Register`. On SMTP it is also
  the sender name. On Graph the sender name is the mailbox display name,
  set in Exchange.

### Upgrading
- Rebuild: `docker compose up -d --build`. No settings change.

## 1.10 (2026-11-30)

### Email through Microsoft 365
- **Send through Microsoft Graph.** Set `MAIL_TRANSPORT=graph` and Skerry
  signs in as its own app registration and sends as one shared mailbox. No
  mailbox password, and no reliance on SMTP AUTH, which Microsoft turns off
  by default for existing tenants at the end of December 2026.
- **Scoped to one mailbox.** The send permission is granted in Exchange
  Online with RBAC for Applications, limited to the From mailbox. The app
  registration carries no Mail.Send permission in Entra, which would let it
  send as anyone. ADMIN_GUIDE.md 7.3 has the steps and the check.
- **Certificate or client secret.** A certificate is preferred; its key sits
  in `secrets/`, mounted read-only and kept out of git and the image.
- **Failures in words.** A wrong secret, an unknown app, a mailbox outside
  the scope, or a missing certificate file each get a plain message on the
  Service Desk card and in the log, with Microsoft's code on the end.
- Everything that sent over SMTP sends the same way through Graph: the daily
  notices, Service Desk tickets, and Send test.

### Email settings
- **`MAIL_FROM`** is the From address for either transport. `SMTP_FROM`
  still works when it is blank.
- **Email Settings names the transport** and, when mail is not set up, says
  which setting is missing.
- A Graph setup with a missing piece is logged at startup.

### Upgrading
- Rebuild: `docker compose up -d --build`. No settings change.

## 1.9 (2026-11-26)

### Service Desk tickets
- **Send a risk to SolarWinds Service Desk.** Each risk page has a Service
  Desk card with a **Send to Service Desk** button, for any risk, new or
  old. It emails the saved record to the SWSD dropbox address; the subject
  becomes the incident title and the body its description. Admins, and
  operators on risks they created or own.
- **A second send has to be confirmed.** SWSD opens a new incident for every
  email, so the card shows when the risk was sent and by whom, and a resend
  asks first. The server checks too, not just the page.
- **Every attempt is recorded**, sent or failed, on the risk and in its audit
  log, with a field for the incident number SWSD assigns.
- **Auto-send new risks**, off by default: RED only, RED and AMBER, or all.
  Covers risks created by hand and from Spotlight. A failed send never
  blocks the save; the risk is saved and the failure is shown.

### Email Settings page
- **Admin > Email Settings** chooses what Skerry sends: the Service Desk
  address, the auto-send rule, which fields go in the ticket, and an on/off
  switch for each daily notice (overdue, review due, board escalation).
- **Sensitive fields are off by default.** Threat text, vulnerability
  detail, remediation, asset, hosts, and CVEs only go out when switched on.
  More people can read the service desk than the register.
- **Send test** sends a sample risk, marked TEST, with the saved choices.
- Every change is written to the application log with who made it. The mail
  server and its password stay in `.env`.

### Email notifications
- **Accepted risks get the review-due reminder.** The daily job skipped
  every Accepted risk, so the one review that keeps an acceptance from
  standing forever never sent a reminder, though the dashboard and the
  Reviews Due report showed it. Accepted risks still get no overdue or
  board escalation notices.
- **The mail server has 30 seconds to answer.** There was no limit, so a
  dead server could hang a page as well as the nightly job.

### Sign-in
- **Skerry's cookies have their own names** (`skerry_session`,
  `skerry_remember`) instead of Flask's default `session`. Browsers share
  cookies across ports on the same hostname, so Skerry and CAIRN on one host
  (`localhost:8443` and `localhost:7443`) signed each other out. Everyone signs
  in once more after the upgrade.

### Spotlight ingest
- **Delete hosts that are gone from CrowdStrike.** The host view has a
  checkbox on each row and a **Delete selected hosts** button, and each host
  page has **Delete host**. Every finding on the host goes, in any state, and
  each is remembered the same way a deleted finding is: it stays out while
  Spotlight still reports it, and the host returns as New only if it comes
  back to Falcon after a sync has stopped seeing it. Findings on a risk stay,
  and so does their host. Up to 500 hosts at a time; operators and admins.
- **Not seen in Falcon** filter (14, 30, 60, 90+ days) on every ingest view,
  read from the agent's last check-in. The host view shows a **Last seen**
  column, and the host page shows when a sync last returned the host.

### Upgrading
- Rebuild: `scripts/upgrade.sh`. Two new tables are created on startup; no
  settings change. Ticketing stays off until an admin turns it on under
  Email Settings. To use it, set up a category dropbox in SolarWinds and
  put `SMTP_FROM` on its allowed list; see ADMIN_GUIDE.md section 7.

## 1.8 (2026-11-09)

### Upgrade script
- **`scripts/upgrade.sh`** upgrades a running install in one step: backs up
  the database, `.env`, and Caddy's CA; pulls the code; rebuilds on freshly
  pulled base images; restarts; and checks that the new version is the one
  answering. If the check fails, it puts the old version back. `--check`
  shows what is waiting, and `--rollback` returns to an earlier run. See
  **UPGRADE.md**.
- Run it even with no new release. It is how Alpine, Python, and Caddy
  security fixes reach a running install; a plain rebuild reuses the base
  image cached on the first build.

### Security
- **Authlib 1.9.5.** Four security releases since 1.9.1. Three are in
  authorization-server code Skerry does not run; the fourth is in the JOSE
  code that checks Entra sign-in tokens.
- **gunicorn 26.2.0**, from 22.0.0. Two years of HTTP parser hardening for
  servers behind a proxy, which is how Skerry runs. Its new management
  socket is turned off; Skerry does not use it.
- **dnspython 2.9.2.** Fixes a resource exhaustion in zone file parsing.
- **Base OS.** The web image is pinned to Python 3.12 on Alpine 3.24 and
  Caddy to 2.11 on Alpine. Alpine 3.21, which earlier builds may still be
  on, went out of support on 2026-11-01.
- **Every package is pinned and hash-checked.** The image installs from the
  new `requirements.lock`, so a rebuild can no longer pull a different
  transitive package than the one tested.
- **Backups stay out of git and the image.** `backups/` holds database
  copies and a copy of `.env`; it was not excluded from either.

### Dependencies
- SQLAlchemy 2.0.57, Flask-Limiter 4.1.1, docxtpl 0.20.2, APScheduler
  3.11.3, WTForms 3.3.2, Flask-WTF 1.3.0, requests 2.34.2, email-validator
  2.3.0, python-dotenv 1.2.4.
- Eight packages leave the image: rich, markdown-it-py, mdurl, Pygments,
  pytz, six, docxcompose, and babel. 41 installed, down from 49.
- Bootstrap 5.3.8, Bootstrap Icons 1.13.2, and Chart.js 4.6.1, with new
  integrity hashes. htmx stays on 1.9.12 for now.
- Running the tests locally now needs Python 3.11 or newer. The container
  runs 3.12.

### Upgrading
- Rebuild: `scripts/upgrade.sh`, which pulls fresh base images. No settings
  change.

## 1.7.4 (2026-11-04)

### Navigation
- **Admin** collapses the same way as Reports: click the heading to fold it
  away. Each browser remembers the choice, and the group always opens when
  you are on an admin page.

### Documentation
- **ADMIN_GUIDE.md** brought up to date with the code. The ones that
  matter most:
  - The shipped `docker-compose.yml` publishes HTTPS on host port 8443 and
    nothing on port 80. The guide said 443 with a redirect from 80. Every
    address, `BASE_URL`, and the SSO redirect URI now carry `:8443`, with
    how to move to 443.
  - The host-level backup used a plain `cp`, described as safe because of
    WAL mode. The database is not in WAL mode. Backups now use SQLite's
    backup function through the container.
  - Operators can set treatment to Accept; only the sign-off is admin-only.
  - Changing `ADMIN_EMAIL` after first start creates a second admin.
  - New: scheduled jobs, the daily snapshot, the Spotlight admin pages and
    permissions, and every environment variable the app reads.
  - Paths and the Caddy volume name follow the `skerry` folder, and the
    guide's version line now tracks the app's.
- `.env.example` shows `BASE_URL` with `:8443`, and the README clones into
  `skerry`, to match.
- **USER_GUIDE.md** brought up to date with the code:
  - New section 13, **Working the Spotlight Ingest Queue**: the views,
    elevate, triage, dismiss, delete, bulk delete by CVE, and what the next
    sync does with each. Admin sections renumbered 14 to 17.
  - Operators can close and accept the risks they can edit; only the
    acceptance sign-off is Admin-only. The guide and its role table said
    otherwise.
  - Deleting a risk keeps its audit and trend history, out of sight; the
    guide said it was erased.
  - A hand-entered vulnerability finding cannot be edited to Remediated;
    the guide said to do that. Spotlight-linked findings update themselves.
  - Logging a review restarts the risk's review clock; its control test
    result does not update the risk's own test fields.
  - Owner-name matching ignores capitalization; RAG bands written for
    decimal scores; dashboard cards, the sign-in address, and the
    collapsible sidebar groups match the app.
- Em dashes cleared from both guides, headings and links included. The
  dashes left in the role tables are "no" marks, not punctuation.

## 1.7.3 (2026-11-04)

### Navigation
- **Excel Export** moved from its own Export section to the end of
  **Reports** in the sidebar.
- **Reports** collapses: click the heading to fold the list away. Each
  browser remembers whether you left it open or closed; it always opens
  when you are on a report.

## 1.7.2 (2026-11-04)

### Reports
- **One-Page Briefing:** two panels where the tested-controls bar was.
  - **How we are treating them:** active risks by treatment (Mitigate,
    Accept, Transfer, Avoid, Not set). Mitigations past their target date,
    acceptances without a sign-off, and risks with no treatment chosen are
    called out in red.
  - **How long vulnerabilities have been open:** open, unsuppressed Critical
    and High Spotlight findings by days since Spotlight first saw them on a
    host (0-30, 31-60, 61-90, over 90), with the 60-day line from the CVE
    review marked and the count past it.
  - The page still prints on one Letter page.

## 1.7.1 (2026-11-04)

### Reports
- **One-Page Briefing:** removed the "Do our risk scores rest on tested
  controls?" bar. Untested controls still show in the headline's why it
  matters, in the top risks ("controls unproven"), and in What's next.

## 1.7 (2026-11-05)

### Reports
- **One-Page Briefing** for executives and trustees, live from the register:
  a generated headline with its number and why it matters, four figures
  with their change from a month ago, the 90-day trend by rating, a heat
  map, how many risk scores rest on tested controls, what needs attention,
  the top five risks, and up to three next steps. Prints on one Letter page;
  use Print, then Save as PDF, to send it.

### Upgrading
- Rebuild: `docker compose up -d --build`. No settings change.

## 1.6 (2026-11-04)

### Dashboard
- **Needs attention panel** at the top: overdue actions, reviews past due,
  acceptances due within 30 days, RED risks resting on unproven controls,
  and KEV findings past their CISA due date. Each tile opens its list.
- **Register trend:** active risks by rating, one point per day, drawn from
  the new daily snapshot.
- Overdue actions moved from the top row into the panel.

### Reports
- **Control Assurance:** risks whose score after controls rests on controls
  never tested, tested over a year ago, or failed, with what the score falls
  back to if they do not hold.
- **Reviews Due:** risks past their review date, and acceptances coming due.

### Daily snapshot
- One row of register counts per day, just after midnight UTC. History
  starts the day this version is installed.

### Spotlight
- **KEV past CISA due** filter on the host, finding, and CVE views.

### Fixes
- The review-due emails and the dashboard now share one review rule. An
  acceptance sign-off now counts as a review for the emails too.

### Upgrading
- Rebuild: `docker compose up -d --build`. The new snapshot table is created
  on startup; no settings change.

## 1.5 (2026-11-04)

### Register
- **Set the CSF mapping from the register.** A CSF column shows each risk's
  subcategory; click it to change one risk, or tick several and use **Set CSF
  for selected**. One pick sets the subcategory, category, and function
  together, so they always agree. Changes go in the audit log, and operators
  can only change risks they created or own.

### Upgrading
- Rebuild: `docker compose up -d --build`. No settings change.

## 1.4 (2026-11-04)

The first release with a version number. It shows under the logo in the
sidebar.

### Spotlight ingest
- **CVE view.** One row per CVE, longest-open first, showing CVEs open 60
  days or more by default. Review a CVE, then elevate it as one risk built
  from the CVE's own data.
- **Bulk delete by CVE.** Sort by product, keep the CVE you will track, and
  delete the rest. Only what the filters show is deleted.
- **Type filter** on the host, finding, and CVE views.
- **Manual sync runs in the background.** The page returns at once and
  refreshes until the sync finishes; a second sync is refused while one runs.
- **Fixed:** a CVE rescored below High was marked closed while still open,
  and shown Remediated on its risk. It now stays open.
- **Fixed:** deleting a risk, or removing a finding from one, left its
  Spotlight findings stuck as Elevated. They now return to the queue as New.
- **Fixed:** one record that failed to save could fail the whole sync.
- **Fixed:** large tenants could run the app out of memory.

### Register and dashboard
- **Register:** hide closed risks, filter on several statuses at once, and
  keep filters in the address so a refresh or bookmark keeps them.
- **Heat map:** one count per cell; hover for the split by rating.
- **Dashboard:** every figure counts active risks only, so the top row and
  the heat map agree.

### Exports
- **Risk Action Request** replaces the Decision Request. It asks the CIO and
  CISO to mandate a course of action: Background, Issue, Options,
  Recommendation, four mandate boxes, and signature lines for both. The
  signers can be changed per request.
- Both documents use the PB-000 template colors.

### Security
- Authlib 1.9.1 and dnspython 2.9.0. `pip-audit` reports no known
  vulnerabilities.

### Upgrading
- Rebuild: `docker compose up -d --build`. A restart alone does not pick up
  the new dependencies or templates.
- `GUNICORN_TIMEOUT` now defaults to 300. If your `.env` sets 1800 from the
  October stopgap, change it to 300 or remove the line.
