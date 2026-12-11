# Jamf Posture: Setup and Operation

Jamf Pro tells us whether each Mac is on an approved macOS release, still
checking in, and encrypted. Skerry pulls that nightly, checks every Mac
against a baseline an admin sets in the app, and puts each failure in a
queue. A person reviews the queue. Some failures become risks. Nothing
becomes a risk on its own, and nothing writes a control test result.

---

## 1. Background: why posture and not CVEs

Spotlight and Splashtop are vulnerability feeds. Jamf Pro is not a scanner.
Its inventory knows the macOS version, the last check-in, and FileVault
state, and it does not know CVEs. Falcon is on every Mac and already reports
their CVEs through the Spotlight queue, so a CVE feed from Jamf would only be
the same findings twice.

What Jamf adds is evidence that three controls are working:

| Check | Fails when | NIST CSF 2.0 |
|---|---|---|
| **macOS N / N-1** | The Mac is not on the current major release at or above its floor, or the previous major release at or above its floor | PR.PS-02 |
| **Check-in** | No check-in for the window (default 30 days) or more, or never | ID.AM-01 |
| **FileVault** | Jamf reports FileVault off | PR.DS-01 |

```
Jamf Pro API (read only)
        |  nightly pull, every Mac
        v
  jamf_computers        <- latest inventory per Mac
        |
        |  checks run against the baseline set in Skerry
        v
  jamf_findings         <- one row per Mac per failed check: the queue
  jamf_posture_days     <- one row of counts per day, for the trend
        |
        |  an operator reviews and decides
        v
  jamf_elevations       <- which findings went to which risk, and who did it
        v
      risks             <- the register, unchanged
```

## 2. Issue: the upgrade path

Five new tables, created on first boot by `db.create_all()`. No column is
added to or changed on any existing table. **Pull the code, restart.**

Rollback: revert the code and restart. The `jamf_*` tables stay in the file,
unread.

## 3. Configuration

### 3.1 The API client

In Jamf Pro: **Settings, System, API roles and clients.**

1. **API Roles** tab, **New**. Name it `Skerry read`. Give it one privilege:
   **Read Computers**. Save.
2. **API Clients** tab, **New**. Assign only the `Skerry read` role. Enable
   it, save, and **Generate client secret**. Copy the ID and secret.

Read Computers is the whole job. Skerry never reads FileVault recovery keys,
so it does not need View Disk Encryption, and a client with write privileges
is more key than this job needs, sitting in a `.env` file on a server.

### 3.2 Environment

All settings, with comments, are in `.env.example`:

```dotenv
JAMF_URL=https://yourorg.jamfcloud.com
JAMF_CLIENT_ID=...
JAMF_CLIENT_SECRET=...
JAMF_SYNC_ENABLED=true
JAMF_SYNC_HOUR=5
JAMF_SYNC_MINUTE=15
```

`JAMF_URL` must be `https://`. The client secret goes to that host, so a
typo is refused rather than followed.

Restart, then go to **Admin, Jamf Sync** and press **Test connection**. It
reports which inventory endpoint the server answered and how many Macs it
lists. The **Jamf Posture** menu item and the **Jamf Sync** admin link
appear once all three settings are present.

### 3.3 The macOS baseline, in the app

On **Admin, Jamf Sync**, an admin sets:

- **N:** the lowest accepted version of the current major release, e.g. `27.1`.
- **N-1:** the lowest accepted version of the previous major release, e.g. `26.7.2`.
  Leave it blank to accept the current release only.
- **Check-in days:** default 30.

With those values, `27.1.3` and `26.7.2` pass. `26.7.1`, `25.x`, and `28.0`
fail. A major release newer than N fails too: a beta nobody approved is
outside the baseline, not ahead of it.

**With N blank, the OS check does not run,** and the Posture page says so.
Skerry will not guess a bar nobody chose. Clearing N closes any open OS
findings, because there is no longer anything to measure against.

The side panel lists every macOS version in the fleet with a count, so the
baseline can be set from what is actually out there. Saving re-checks every
Mac against stored inventory at once; there is no need to wait for a pull.
Each change goes to the application log with who made it, like every other
admin setting.

When Apple ships a release, moving the floor is a person's decision. Raise
N, raise N-1, save, and the queue shows who is now behind.

## 4. How the sync behaves

| Situation | What happens |
|---|---|
| A Mac in Jamf for the first time | New computer row |
| Same Mac on a later pull | Updated in place |
| A complete pull stops returning a Mac | Marked gone. Its findings close. Row kept. |
| The pull stops short (page cap, a short page before Jamf's stated total, or no Macs at all) | Run recorded as **partial**. What it saw is updated. **No Mac is marked gone.** |
| A Mac starts failing a check | Finding opens, state **New** |
| It passes again | Finding closes, dated that night. Row kept. |
| It fails again later | The same row reopens. Its triage state is left alone. |
| An operator triaged or dismissed it | Left alone. A sync never undoes a person's decision. |
| Jamf does not report FileVault | Counted as "not reported". Not a pass, not a failure. |
| Token refused | Fails with a message naming the client ID and secret. |
| 403 | Fails, naming the Read Computers privilege. |
| 429 | Waits for `Retry-After` if sent, otherwise backs off. |
| Any failure | Run recorded as **failed** with the error. |

Pages are pulled sorted by Jamf ID, 500 at a time, so page boundaries hold
while a pull runs. The client asks for `/api/v4/computers-inventory` first.
Jamf marked v3 deprecated on 2026-07-14; a server too old for v4 answers 404,
and the client falls back to v3, then v1.

## 5. Working the queue

**Jamf Posture** shows four counts across the top (Macs, outside N / N-1, no
check-in, FileVault off), then the open findings in New and Triaged. Filter
by queue, by check, or search Mac name, serial, or user. Check rows and:

- **Raise risk.** Opens the same pre-filled form the other queues use.
  Several Macs, or several checks, can become one risk.
- **Triaged.** Seen, not yet decided.
- **Dismiss.** Requires a reason, kept with the finding. A loaner that is
  wiped between users is a fair dismissal; write that down.
- **Back to New.**

**All Macs** lists every Mac with its version, build, FileVault state, last
check-in, and any check it fails now.

Below the queue: the last 30 days of counts, and every risk raised from Jamf
with how many of its Macs **still fail**. That second number is evidence for
whoever records the control test on the risk. Skerry does not record it.

Deleting a risk returns its Jamf findings to the queue as New.

## 6. The suggested scores

Starting points, with the arithmetic shown on the form:

| Check | Likelihood | Impact | Why |
|---|---|---|---|
| macOS N / N-1 | 3 | 3 | A known-fix gap, exploited only if reachable |
| Check-in | 3 | 3 | State unknown; no updates or policy reach it |
| FileVault | 2 | 4 | Low odds of loss on any one day, high cost when a laptop goes missing |

The worst check in the selection sets each score. **+1 likelihood** when 10%
or more of the fleet is in the selection. Impact assumes the Mac holds
company data; the person filling in the form knows whether it does.

These are judgment, not measurement, and the form says so.

## 7. What has not been verified

Built against Jamf's published API reference and tested against mocked
responses in that shape. It has **not** run against a live Jamf Pro server.
Confirm on the first real sync:

1. **The inventory response shape.** Jamf's reference for v4 lists the field
   names it accepts in filters and sorts but does not show a response body.
   Skerry reads `results` and `totalCount`, as earlier versions return. If
   Test connection reports zero Macs on a server that has hundreds, this is
   the first place to look.
2. **Where FileVault state lives.** Skerry reads
   `diskEncryption.fileVault2Enabled`, and falls back to the boot partition's
   `partitionFileVault2State` for older servers. If every Mac shows "not
   reported", neither field came back.
3. **Rapid Security Responses.** A Mac on `26.7.2 (a)` is compared as
   `26.7.2`. The letter is shown, not scored.

Sources: Jamf Pro API reference, computers inventory v3 and v4
(https://developer.jamf.com/jamf-pro/reference/get_v4-computers-inventory),
client credentials (https://developer.jamf.com/jamf-pro/docs/client-credentials).
