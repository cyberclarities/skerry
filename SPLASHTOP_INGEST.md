# Splashtop Ingest: Setup and Operation

Splashtop AEM vulnerabilities land in a staging queue, the same way Spotlight
findings do. A person reviews them. Some become risks. Nothing becomes a risk
on its own.

---

## 1. Background: what Splashtop gives us, and what it does not

Splashtop's Open API exposes vulnerabilities through one endpoint:

```
GET /api/open/v1/teams/{team_id}/vulnerabilities
```

It returns one row per CVE for the whole team: the CVE, its CVSS score and
level, whether it is on the CISA KEV list, a count of affected computers,
Splashtop's remediation status and deadline, and an AI-written summary.

It does not return which computers. There is no per-host vulnerability
endpoint in Splashtop's API reference as of this writing. So the Splashtop
queue is a list of CVEs across the estate, not CVEs on hosts, and it is a
separate queue from Spotlight rather than more rows in it. Spotlight's whole
model is host+CVE; pouring Splashtop in would mean making up hosts.

What that means in practice: the queue tells you a CVE is on 14 machines.
Finding out which 14 is a trip to the Splashtop console. The elevation form
says this in the threat description, so the risk owner knows before they
score business impact.

```
Splashtop Open API
        |  nightly pull, every CVE, every level
        v
  splashtop_vulnerabilities   <- staging. One row per CVE. Critical, High,
  splashtop_sync_runs            and anything on CISA KEV.
        |
        |  an operator reviews and decides
        v
  splashtop_elevations        <- what was elevated, by whom, suggested scores
        v
      risks + vulnerability_findings   <- the register, unchanged
```

## 2. Issue: the upgrade path

Three new tables, created on first boot by `db.create_all()`. Not one column
is added to or changed on any existing table. **Pull the code, restart.**
The existing schema test (`test_existing_schema_and_data_survive_the_upgrade`)
still passes, and it is worth running before you deploy.

Rollback is the same as Spotlight's: revert the code and restart. The three
`splashtop_*` tables stay in the file, unread.

## 3. Configuration

### 3.1 The token

In the Splashtop web console, signed in as a **Team Owner or Team Super
Admin**: Account Settings, Web API Tokens, Manage, Create. Turn on **Read
Only**.

Splashtop lists "Query vulnerabilities and OS versions" among the calls a
read-only token can make, so read-only is enough. A token that can create
users and push patches is more token than this job needs, and it is the token
that ends up in a `.env` file on a server.

The vulnerabilities API is only open to Team Owner and Team Super Admin, and
it needs AEM on the team. A token from a lesser role, or a team without AEM,
gets a 403, and the Sync page shows Splashtop's reason.

### 3.2 Environment

All settings, with comments, are in `.env.example`. The short version:

```dotenv
SPLASHTOP_API_TOKEN=your-read-only-token
SPLASHTOP_REGION=us            # us | eu | oc
SPLASHTOP_TEAM_ID=             # blank: read it from the token
SPLASHTOP_SEVERITIES=CRITICAL,HIGH
SPLASHTOP_INCLUDE_KEV=true
SPLASHTOP_SYNC_ENABLED=true
SPLASHTOP_SYNC_HOUR=5
SPLASHTOP_SYNC_MINUTE=45
```

Region matters. A token from my.splashtop.eu is a 401 on the US host, and a
401 looks exactly like a bad token. Restart, then go to **Admin, Splashtop
Sync** and press **Test connection**. It reports the team ID it found and
where it found it. Pin that number in `SPLASHTOP_TEAM_ID`.

The Splashtop Ingest menu item appears once a token is set.

## 4. How the sync behaves

| Situation | What happens |
|---|---|
| CVE at Critical or High, or on CISA KEV | New row, state **New** |
| CVE below that, seen for the first time | **Not stored.** Counted as "below level" on the run. |
| Same CVE on a later pull | Updated in place. No duplicate. |
| Rescored below High while still on computers | **Left open.** A rescore is not a patch. |
| Splashtop lists it with zero computers | **Closed**, dated that night. Row kept. |
| A complete pull stops returning it | **Closed**, dated that night. Row kept. |
| The pull stops short (page cap, empty page before the last one, or no rows at all) | Run recorded as **partial**. What it saw is updated. **Nothing is closed by absence.** |
| A closed CVE comes back | Reopens. Its triage state is left alone. |
| It is on a risk and closes | The copy on the risk goes to **Remediated**, with an audit entry. |
| It is on a risk and reopens | The copy goes back to **Open**, with an audit entry. |
| An operator triaged or dismissed it | Left alone. A sync never undoes a person's decision. |
| 401 | Fails with a message naming the token and the region. No retry: a static token does not fix itself. |
| 403 | Fails with Splashtop's reason and the role it needs. |
| 429 | Waits for `Retry-After` if Splashtop sends one, otherwise backs off. |
| Any failure | Run recorded as **failed** with the error. |

Pages are pulled sorted by CVE name, 500 at a time, so the page boundaries
hold still while a pull runs.

## 5. Working the queue

**Splashtop Ingest** lists open CVEs in New and Triaged, KEV first, then by
CVSS, then by computer count. Filter by queue state, CVSS level, KEV, or
search the CVE and summary. Check rows and:

- **Elevate to risk.** Opens the same pre-filled form as Spotlight. Several
  CVEs can become one risk when the same patch fixes them.
- **Triaged.** Seen, not yet decided.
- **Dismiss.** Requires a reason. The reason is kept with the CVE.
- **Back to New.**

Splashtop's summary is shown on each CVE's page, labeled as AI-generated by
Splashtop. Check it against the NVD entry before you quote it in a risk.

Deleting a risk, or removing one CVE from a risk, returns the Splashtop row
to the queue as New, same as Spotlight.

## 6. The suggested scores

They are suggestions, with the arithmetic printed above them, and they rest
on less than Spotlight's do. Splashtop gives a CVSS score, a KEV flag, and a
computer count. That is the whole input.

**Likelihood** starts from the highest CVSS in scope, one band below its
severity: 9.0+ gives 4, 7.0+ gives 3, 4.0+ gives 2. There is no
exploitation signal beyond KEV to justify more. **+1** if any CVE is on CISA
KEV.

**Impact** starts from the same CVSS, using the FIRST CVSS v3.1 qualitative
bands (9.0+ gives 5, 7.0+ gives 4, 4.0+ gives 3). **+1** if any CVE is on 10
or more computers.

**Not scored, and the rationale says so:** which computers, whether any of
them are servers or internet-facing, and asset criticality. Splashtop does
not report them. Splashtop's own `risk_level` is shown on the CVE page but
kept out of the arithmetic, because Splashtop does not document what goes
into it, and a number we cannot explain is not one we put in a score.

Control effectiveness and business process are left blank, as with
Spotlight.

Sources: CVSS v3.1 bands, FIRST specification section 5
(https://www.first.org/cvss/v3.1/specification-document). KEV, CISA Known
Exploited Vulnerabilities catalog
(https://www.cisa.gov/known-exploited-vulnerabilities-catalog). API shapes,
Splashtop Open API reference (https://docs.splashtop.com/reference/vulnerabilities-5-9-9.md,
https://docs.splashtop.com/reference/general-splashtop-user-information-5-1.md)
and Splashtop's read-only API list
(https://support-splashtopbusiness.splashtop.com/hc/en-us/articles/52521431405467-Read-only-APIs).

## 7. What has not been verified

This was built against Splashtop's published API reference and tested
against mocked responses in that shape. It has **not** run against a live
Splashtop tenant. Three things to confirm on the first real sync:

1. **The team ID.** The reference shows the same number under every scope in
   `basic_info`. If Test connection finds one that returns a 403 or no CVEs,
   set `SPLASHTOP_TEAM_ID` by hand.
2. **Whether Splashtop keeps fixed CVEs in the list with zero computers, or
   drops them.** Either one closes the row. If it does neither, and fixed
   CVEs stay listed with their old count, closure will not work, and Sync
   history will show the Closed column stuck at zero.
3. **The remediation status values.** The reference names
   `control_applied` and `overdue` as examples and lists no others. They
   are stored and shown as Splashtop sends them. Nothing is decided on them.
