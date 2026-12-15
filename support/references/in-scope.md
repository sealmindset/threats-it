# The in-scope gate (`scope.json`, `scope.md`)

An asset or indicator that does not exist, or does not run the thing the threat names, is not a finding. Reporting
one makes the analyst stop trusting the run (owner, 2026-12-10). So **no asset, indicator or identity counts in a
finding, a headline, a VEX statement, an incident-response answer or a message unless it passed both checks below,
with the evidence saved**. Everything else is listed under its class, never counted as affected, exposed or contacted.

Read-only throughout. Never connect to an indicator, resolve it, or probe a public endpoint to learn its state.

## The two checks

1. **In scope.** It is in an inventory the run read (Defender devices, Intune, Azure Resource Graph, Arc, vCenter; the
   directory for an identity or app; the vendor's own record for the vendor's service), **and** it runs the product
   and version the threat names, with the build or version **read** (software inventory, file version, the running
   kernel string, the product's own version call). A version inferred from a host name, an OS label, an image name
   or a role is not read.
2. **Tested live, inside the window.**
   - **An asset:** last seen within 7 days of the run's read time (owner, 2026-12-10; a shorter window may be chosen,
     with its reason in `last_seen_why`, never a longer one), not powered off, deallocated or decommissioned, and the
     service **running or listening**
     within those 7 days: a service state, a listening port, a process started, or ExtraHop seeing it serve the
     protocol. "Installed" is not "running".
     - For a flaw in the kernel or operating system that is reached over the network, the service check is a
       **listening port read per machine** (owner, 2026-12-10). A running affected kernel alone does not pass.
     - For a flaw reached locally (a device plugged in, a local user), the running affected kernel passes the service
       check; an affected kernel that is only installed (selectable at boot) does not.
     - For client software (a viewer, a browser), the program started within the 7 days.
   - **An indicator:** the connection **completed**, not only attempted (a success event, a flow with bytes both
     ways, a proxy log entry with a response), inside the run's window; and the destination's state comes from
     **passive sources only**: our own DNS logs, our own proxy logs, or the feed's own tag (parked, sinkholed,
     expired). Nothing of the indicator's is contacted to find out.

## Code: a dependency in a repository

A repository has no service to run, so it has its own two checks (owner, 2026-12-15), as `"kind": "asset"` with
`"component": "code"`, in a set of its own (`in_scope.py` refuses a set that mixes code with other items):

1. **In scope.** The repository was **read** (its host's API: `inventory`, with the repository and its head commit as
   `record`; `"archived": true` when the host says so), **and** its lockfile at the default branch head was read
   (`version`, `"how": "lockfile"`, its `value`, `ref` the branch and commit, `affected` true or false). A declared
   range in a manifest is not a lockfile: with no lockfile the version is not read, and closes with the owner reading
   the installed version where it runs, or committing a lockfile.
2. **Read within the window.** The lockfile read within 7 days of the run's read time. An archived repository is
   LISTED, NOT CONFIRMED; a fixed release is NOT IN SCOPE.

CONFIRMED here means **affected in code**: the lockfile holds an affected release. It does not show the code runs
anywhere, is reached or was used. Its rows are kind `code` in `scope-classified.json`, counted apart from running
assets, and `check_scope.py` holds a count of repositories (or lockfiles) to the code count and refuses one called
exposed, exploited, compromised, contacted or at risk: the words for it are affected, vulnerable, unfixed or
unpatched. Whether it runs is a separate asset, on the machine where it runs.

## Identities, credentials, grants and cloud objects

A user, service principal, application, managed identity, credential, group, role assignment or cloud object (a
storage account, a subscription) has no version and runs no service, so it has its own two checks (owner,
2026-12-11), as `"kind": "identity"`:

1. **In scope.** The directory object was **read** (Entra ID, Azure Resource Graph) **and a record ties it to the
   threat**: the vendor's own list of what was affected (`"how": "vendor record"`), or an app id, credential id or
   resource id that matches one named in the threat's record (`"how": "id match"`). A name, a tag, a role, a group
   membership or a configuration setting is not a tie.
2. **Live at the read.** Enabled, or, for something that signs in with its own secret or certificate (a service
   principal, an application, a credential), holding a **valid** credential, at a read within 7 days of the run's
   read time. Disabled is LISTED, NOT CONFIRMED (it exists and can be turned back on). Expired, revoked, no
   credential, deleted or never created is NOT IN SCOPE.

**Exposed then** is kept apart. A credential in the leaked data, a key in the exported file: `exposed_then` records
when inside the window and from which record. It is stated, never counted as live: a credential exposed then and
revoked since is NOT IN SCOPE now, with its exposure in its row. A YES to "were secrets exposed" (Q7, `"gate":
"exposed"`) lists them in `exposed_then`; a sentence may give that count with the word "exposed".

## Clear-text credentials

A credential readable in clear text (owner, 2026-12-11; `references/clear-text.md`) is its own finding, never the
threat's exposure, as `"kind": "clear-text"` in the set `clear-text`. `cleartext.py ledger` writes these items from
what the run's reads held as they were saved; nobody types them. Its own two checks:

1. **Found.** Its place was read in this run and a pattern rule matched it there (`location`; `rule` one of the
   pattern rules). A name hint alone (`name-hint`), bodies logged (`logged-body`) or a credential-named response
   header logged (`logged-response-header`), is NOT ASSESSED, "needs owner
   confirmation", until the owner's record says whether it is a credential (`owner`, `confirms` true or false).
2. **Still there.** A read within 7 days of the run's read time still shows it (`present`, `state` present). Gone
   from a later read of the same object is NOT IN SCOPE; found or still there only at a read older than 7 days is
   LISTED, NOT CONFIRMED.

The item holds the object id, the element path, the rule, the value's length and its entropy band, and never the
value, a prefix, a suffix or a hash of it (`in_scope.py` refuses a `value`, `prefix`, `hash`, `sha256`, `sample`,
`snippet` or similar key, and any field that holds a credential). Its label (`CT-001`) is not its object id, and
`scope.md` shows label, place and element, never the object id: that is in the appendix only. The word for a CONFIRMED
one is "readable in clear text".

## The classes

| Class | When | Counts? |
|---|---|---|
| **CONFIRMED** | Passed both checks | Yes: only these count |
| **LISTED, NOT CONFIRMED** | In an inventory, but stale, the service was read and not shown running, or (an indicator) the connection was only attempted or failed, or (an identity) disabled, or its state read more than 7 days before | No |
| **NOT IN SCOPE** | Proven dead (powered off, deallocated), decommissioned or deleted; a version read and not affected; (an indicator) parked, sinkholed or expired per a passive source; (an identity) expired, revoked, no credential, deleted, never created, or a record shows it is not the one the threat names | No |
| **NOT ASSESSED** | A check could not be read. The row names the access or read that closes it | No |

The classes are worked out by `in_scope.py` from the evidence, in that order of precedence (NOT IN SCOPE, then LISTED,
NOT CONFIRMED, then NOT ASSESSED, then CONFIRMED). They are never typed: `check_scope.py` works them out again and
refuses a ledger whose classes differ.

## The ledger: `data/derived/scope.json`

Written by the project's assess script from saved reads, never typed:

```json
{
  "as_of": "2026-12-10T12:00:00Z",
  "window": ["2026-11-10T00:00:00Z", "2026-12-10T12:00:00Z"],
  "last_seen_days": 7,
  "threat": {"product": ".NET Framework 4.8 with IIS", "affected": "below build 4.8.9300", "component": "application", "reach": "network"},
  "sets": {"iis-hosts": "IIS hosts on an affected .NET build", "contacted": "indicators our devices reached"},
  "items": [
    {"id": "<device id, resource id, object id>", "label": "<what the documents call it>", "kind": "asset", "sets": ["iis-hosts"],
     "inventory": {"source": "Defender device inventory", "record": "<id in it>", "read": "data/raw/...json", "read_at": "2026-12-10T11:02:00Z"},
     "version": {"value": "4.8.4645", "affected": true, "how": "software inventory", "source": "Defender software inventory", "read": "...", "read_at": "..."},
     "seen": {"last_seen": "2026-12-10T08:00:00Z", "source": "Defender DeviceInfo", "read": "...", "read_at": "..."},
     "power": {"state": "on", "source": "Defender sensor health", "read": "...", "read_at": "..."},
     "service": {"kind": "process", "state": "running", "at": "2026-12-09T14:00:00Z", "detail": "w3wp.exe started",
                 "source": "Defender DeviceProcessEvents", "read": "...", "read_at": "..."}},
    {"id": "203.0.113.7", "label": "IND-1", "kind": "indicator", "sets": ["contacted"],
     "connection": {"state": "completed", "at": "2026-12-01T09:00:00Z", "detail": "ConnectionSuccess",
                    "source": "Defender DeviceNetworkEvents", "read": "...", "read_at": "..."},
     "destination": {"state": "active", "from": "dns", "source": "our DNS server log", "read": "...", "read_at": "..."}},
    {"id": "<object id>", "label": "<what the documents call it>", "kind": "identity", "type": "service principal", "sets": ["linked"],
     "inventory": {"source": "Entra ID service principals", "record": "<object id>", "read": "...", "read_at": "..."},
     "tie": {"how": "vendor record", "value": "<what the record names>", "matches": true, "source": "the vendor's notice", "read": "...", "read_at": "..."},
     "state": {"state": "valid", "detail": "1 secret valid to 2027-03-01", "source": "Entra ID service principals", "read": "...", "read_at": "..."},
     "exposed_then": {"at": "2026-11-20T00:00:00Z", "detail": "its secret was in the exported data", "source": "the vendor's notice", "read": "...", "read_at": "..."}},
    {"id": "<object id>|<element path>|jwt", "label": "CT-001", "kind": "clear-text", "sets": ["clear-text"],
     "object": "<object id>", "path": "properties.value > set-header[@name='Authorization']/value[1]",
     "place": "Microsoft.ApiManagement/service/apis/policies", "rule": "jwt", "length": 412, "entropy_band": "high",
     "location": {"source": "Azure Resource Manager", "read": "data/raw/...json", "read_at": "2026-12-10T11:02:00Z", "matched": "jwt"},
     "present": {"state": "present", "source": "Azure Resource Manager", "read": "...", "read_at": "..."}}
  ]
}
```

A clear-text item is written by `cleartext.py ledger` (`references/clear-text.md`), never by the assess script or by
hand, and never holds the value.

- `status` on a check is the gate's own marker and nothing else: `not read` or `absent` (with `closes`), or, on the
  inventory only, `decommissioned` or `deleted` (with `source`, `read` and `read_at`, since it takes the item out of
  scope). A system's own status field (an Arc agent's "Connected", a site's "Running") goes under another key, such
  as `agent_status`; a check holding any other `status` is refused by name.
- Each check is an object with `source` (the system, as a reader would look for it), `read` (the saved read under
  `data/`, for the checks only: no document prints it) and `read_at`. A check that could not be read is
  `{"status": "not read", "closes": "<the access or read that closes it>"}`; an asset no inventory holds has
  `"inventory": {"status": "absent", "closes": "..."}`.
- `version.how` is how the version was read: `software inventory`, `file version`, `running kernel`, `product call`,
  `package list`, `vendor record`. Anything else (`name`, `image`, `os label`, `role`, `inferred`) is not a read.
- `power.state`: `on`, `off`, `deallocated`, `decommissioned`, `deleted`. Without a power read, a service seen within
  the 7 days shows the machine was on.
- `service.kind`: `service`, `listening`, `process`, `ndr`, `running-kernel`; `service.state`: `running`, `listening`,
  `stopped`, `not running`, `installed only`. A service shown `running` or `listening` carries `at`, the time it was
  seen so: the read time is not when it ran.
- `component` is `application`, `kernel` or `client` (client software counts only once its program started: `process`);
  `reach` is `network` or `local`. Both are written exactly so. On the threat they set what shows the thing running; on
  an item they may narrow it (a kernel host under an application threat), never widen it (a `local` item under a
  `network` kernel threat is refused).
- Times: `as_of` is the run's read time, the latest read any check rests on; no check's `read_at` is after it, no
  `last_seen`, service `at`, connection `at` or `exposed_then` `at` is after its own read, and `as_of` and the window
  are full times (`YYYY-MM-DDTHH:MM:SSZ`), never dates alone.
- An identity: `type` (required) is `user`, `service principal`, `application`, `managed identity`, `credential`,
  `group`, `grant` or `resource`; `tie.how` is `vendor record` or `id match`, with `matches` true or false (anything else,
  such as `name`, `tag` or `role`, is not a tie); `state.state` is `enabled`, `valid`, `disabled`, `expired`,
  `revoked`, `no credential`, `deleted` or `never created` (a service principal, application or credential is
  never only `enabled`: it is valid or not). `exposed_then` (identities only) needs `at` inside the window.
- `connection.state`: `completed`, `attempted`, `failed`. `destination.from`: `dns`, `proxy` or `feed`, and nothing
  else; `destination.state`: `active`, `parked`, `sinkholed`, `expired`.

`in_scope.py <project>` classifies every item and writes `data/derived/scope-classified.json` and `scope.md`: one row
per item with its class, source, read time, last seen and service state (or connection and destination), the counts
by set and class, and what closes each NOT ASSESSED. `scope.md` names no file of the run: the source is the system a
reader looks in.

## Where a count is held to the ledger (`check_scope.py`)

The build fails when a counted item lacks gate evidence:

- **VEX:** a statement `affected` lists its assets (`assets` and the older `hosts`, both read) and identities
  (`identities`), each in the ledger and CONFIRMED, none twice. `under_investigation` may list items of any class
  that are in the ledger. An `affected` statement with no asset fails. Its `action_statement`, `impact_statement`,
  `status_notes` and `evidence` are read like a document's sentences. `dist/openvex.json` is written only after
  every check of the build has passed.
- **Headline:** an entry that counts assets or indicators carries `"counts": {"set": "<set>", "class": "CONFIRMED"}`
  and its value is that count. An entry counting another class says the class in its label ("not confirmed", "not
  assessed", "not in scope").
- **Incident-response answers:** a YES to a question with a `gate` in `ir-questions.json`, or in the head's
  `questions` or `extra` (exposed, exploited, compromised, indicators, spread, persistence), lists its `assets` (and
  `identities`) or `indicators`. Every item any YES lists, in `assets`, `identities` or `indicators`, is CONFIRMED,
  none twice; an answer that is not YES lists only items in the ledger. A YES to Q7, secrets exposed, or Q8, secrets
  used (`"gate": "exposed"`), lists `exposed_then`: each in the ledger with its exposed-then evidence (a secret used
  was exposed). Any answer's or message's `exposed_then` list is held to the same.
- **Messages:** a message's `assets`, `identities` or `indicators`, each CONFIRMED.
- **Clear-text credentials** (`references/clear-text.md`): a clear-text item is refused in a VEX statement, in the
  threat's answers (`assets`, `identities`, `indicators`, `exposed_then`) and in a message's assets, identities or
  indicators; it is listed only under `clear_text`, on the clear-text question (`"gate": "clear-text"`, a YES listing
  every CONFIRMED one, the answer YES whenever the ledger holds one) and in a precaution message (every CONFIRMED one
  in one, when messages are drafted). A run with incident-response answers and a clear-text set answers the
  clear-text question. A headline figure of the set says readable in clear text in its label. In a clause that says
  readable in clear text (or in clear text, clear-text, plain text), a count of credentials, secrets, keys, tokens,
  passwords, connection strings, named values, places or values is a count of the clear-text set, and the clause may
  not call them exposed, compromised, stolen, leaked, breached or exploited; a count of the set is never an
  identity's exposed count. "Needs owner confirmation" names the NOT ASSESSED class. A part of the set may be counted
  in such a clause when the ledger gives it (1.21.2): the CONFIRMED places by rule, by kind of place and by direction
  (request, response), and how many resources and objects each part, and the whole set, is on ("6 are values stored
  in plain text, on 5 instances"). A part the ledger does not give (an owner's share) fails; say it without the
  clear-text words, or by label.
- **The documents:** every published Markdown file of the project (all but `scope.md`, `README.md` and the vendor
  assessment's three, which count the vendor's own incidents; `check_tpra.py` holds an exposure of ours to tenant
  evidence). Clause by clause, a count of assets (hosts, servers, machines, devices, VMs, instances, assets, nodes,
  sites, apps), indicators (addresses, IPs, domains, URLs, indicators) or identities (accounts, identities, users,
  credentials, secrets, keys, tokens, principals, apps, subscriptions, grants, readers) called affected, exposed,
  vulnerable, exploitable, exploited, compromised, impacted, leaked, breached, stolen, unfixed, unpatched, below the
  fix or contacted is a CONFIRMED count of that kind, or a count of the class the same clause names. A count is read
  in digits, with commas, in bold or code, with a plus, as a number word, before its noun or after it ("Hosts
  affected: 7"), and in tables; a number just after a capitalised word is part of a name ("Windows 11"). "Of 7" is
  allowed only with a CONFIRMED numerator in the clause ("Of the 7 hosts we read, 1 is affected"). With "exposed" and
  no other such word, an identity count may be the ledger's exposed-then count. In a table whose header names a class
  exactly (CONFIRMED, LISTED, NOT CONFIRMED, NOT IN SCOPE, NOT ASSESSED), each number in that column is a count of
  that class. An item's label or id that is not CONFIRMED, called affected without its class in the clause, fails.
  Not read as ours: a clause about the threat in the world ("compromised 400 servers worldwide", "the vendor said",
  "across its customers") and an attacker's hypothetical ("if", "an attacker who"). In a table, a column whose header
  counts a noun as affected ("Affected hosts") holds CONFIRMED counts, and a first cell that does ("Affected hosts" |
  7) makes the numbers of the row's value cells its counts (a cell of six words or fewer, past any parenthesis: "7",
  "7 of 30"); a longer cell is prose and is read as prose, so its "91 days" is not the first cell's count (1.21.2).
  A cell that opens with one of the run's own labels ("TM20 Misuse of a stolen key ...", "P1 Request filter",
  "CT-004") names an item: it makes no count of the row's numbers and calls none of the row's labels anything; a
  label that is the start of a count's name ("V2 instances exposed") is not one. Other columns (a port, a published
  figure) are not counts. A number after a
  product or version word ("Windows 11", "Server 2016", "UEK R7", "Phase 2") is part of a name. "Of 7 hosts" makes a
  bare number in an affected clause of the same sentence a count of hosts. Only the published documents are read
  (`check_local.py`'s list), never a working note. This is a backstop for prose, not a parser: a count carried
  across two sentences is not caught, and the lists above are the gate.
- With no ledger, any of the above fails: "counted items lack gate evidence".
- Every check's `read` must be a saved read that exists under `data/`; a destination state from anything but `dns`,
  `proxy` or `feed` is refused.

## The reads that give each check (read-only)

| Check | Where | Read |
|---|---|---|
| Inventory, last seen, sensor | Defender | `DeviceInfo \| where DeviceId in (<ids>) \| summarize arg_max(Timestamp, OnboardingStatus, SensorHealthState, OSPlatform, OSBuild) by DeviceId` |
| Version | Defender | `DeviceTvmSoftwareInventory \| where DeviceId in (<ids>) and SoftwareName has "<product>"`, or the vulnerable file's version from `DeviceImageLoadEvents` / `DeviceFileEvents` |
| Power, Azure | Resource Graph | `resources \| where id in~ (<ids>) \| project id, powerState=tostring(properties.extended.instanceView.powerState.code)` |
| Arc | Resource Graph | `resources \| where type =~ 'microsoft.hybridcompute/machines' \| project id, status=properties.status, lastStatusChange=properties.lastStatusChange, kernel=properties.osVersion` |
| Process started | Defender | `DeviceProcessEvents \| where Timestamp > ago(7d) and DeviceId in (<ids>) and FileName =~ "<binary>"` |
| Listening | Defender | `DeviceNetworkEvents \| where Timestamp > ago(7d) and DeviceId in (<ids>) and ActionType == "ListeningConnectionCreated" \| summarize by DeviceId, LocalPort` |
| Connection completed | Defender | `DeviceNetworkEvents \| where RemoteIP in (<indicators>) \| summarize by DeviceId, RemoteIP, ActionType` (`ConnectionSuccess` completed; `ConnectionRequest` attempted; `ConnectionFailed` failed) |
| Destination, passive | Our DNS / proxy | the DNS server or proxy log table the run can read; or the tag in the feed's own record |
| Identity, directory and state | Microsoft Graph | `GET /servicePrincipals/{id}?$select=id,appId,accountEnabled,passwordCredentials,keyCredentials`, `GET /applications/{id}?$select=id,appId,passwordCredentials,keyCredentials`, `GET /users/{id}?$select=id,accountEnabled` |
| Grant | Resource Graph | `authorizationresources \| where type =~ 'microsoft.authorization/roleassignments' and properties.principalId in (<ids>) \| project id, principalId=properties.principalId, roleDefinitionId=properties.roleDefinitionId, scope=properties.scope` |
| Tie | The threat's record | the vendor's own notice or list, archived; or the app, credential or resource id it names, matched to the directory read |

A destination's state learned by connecting to it, resolving it from our side, or any outside lookup service is not a
passive source and is refused.
