# Network detection (ExtraHop)

ExtraHop watches network traffic inside the organisation and raises detections. /threats-it searches it, read-only,
for a threat's indicators (owner, 2026-12-10: "run ExtraHop as default with the rest of the threat hunt", `--ndr` for
only that search, `--no-ndr` to leave it out).

## When it runs

| Input | ExtraHop |
|---|---|
| `/threats-it <feed>` | Phase 5e, after the tenant hunt, when ExtraHop is set up. Not set up: one line says so, and the run goes on |
| `/threats-it <feed> --no-ndr` | Not run. Every place its result would be says "skipped (`--no-ndr`)" |
| `/threats-it <feed> --ndr` | Only this: scaffold, archive, extract the indicators, search ExtraHop, write `ndr.md` and `ndr-brief.md` |
| `/threats-it --ndr <project>` | Only this, with the earlier project's indicators, into that project |

`--ndr` goes with a feed or a project and nothing else; `--no-ndr` only with a feed; never both.

## Set up

Two consoles can be set up, each on its own: the **appliance** (on the network) and **RevealX 360** (ExtraHop's cloud
console). Each numbers its own detections and devices, so each is searched, and every result names
its console. Every figure is one console's own and none is added across them: both can report the same sensor's
traffic, so a sum would count it twice. A console with none of its settings is not searched and not mentioned; one with some is "not set up" with what
is missing, and the other still runs.

The appliance is set up by `~/.claude/threats-it/extrahop.json` (or `THREATS_IT_EXTRAHOP` naming another file), or
`EXTRAHOP_URL` and a key in the environment. That file lives only on the analyst's machine and is never committed:

- `url`: `https://` and the name the appliance's certificate carries. `http://` is refused, except to 127.0.0.1 (tests).
- `ca_file`: the authorities that sign its certificate (PEM), when this Python's list does not hold them.
- `key_file`: a file with the line `EXTRAHOP_API_KEY=...` (git-ignored, `chmod 600`). The key is never written into
  the profile, a project or a report, and no saved read carries it.
- `pin_sha256`: only for an appliance whose certificate has **expired**, and only after its owner has confirmed the
  fingerprint. The chain and the name are still checked; when the expiry is the only fault and the certificate is this
  exact one, the connection is used, and the key is sent only after that check. Every saved read says how TLS was checked.

RevealX 360 is set up by `REVEALX360_API_ENDPOINT` (`https://<tenant>.api.cloud.extrahop.com`, or its `/oauth2/token`
URL), `REVEALX360_ID` and `REVEALX360_SECRET`: the REST API credential its administrator creates (API Access), as lines
in the key file or in the environment; `revealx360_url` and `revealx360_ca_file` may be in `extrahop.json`. The ID and
secret are exchanged for a bearer token (OAuth client credentials) that is kept in memory only and renewed before it
lapses; no saved read carries the ID, the secret or the token.
- **TLS inspection** (owner, 2026-12-10). Where a TLS-inspecting proxy re-signs the RevealX 360 API with a root
  certificate that has no key usage extension, Python 3.13 and later refuse it under their strict X.509 profile
  ("CA cert does not include key usage extension"). Then, and only then, and only for RevealX 360, the connection is
  made again with the strict profile off; the chain and the name are still checked, any other fault still refuses,
  and every saved read says "X.509 strict profile off". Excluding the RevealX 360 API host from inspection removes it.

`extrahop.py <dir> access` with nothing set up exits 2 ("NOT SET UP"), sends nothing, and records
`{"set_up": false, "why": ...}` so the table of what ran says ExtraHop was not searched and why.

## The search

`extrahop.py data/raw/ndr-<date> access`, then `extrahop.py data/raw/ndr-<date> hunt ioc.json` over the hunt's window.
GET, and POST only to the search calls (and RevealX 360's token request): nothing is changed on either console.

- **Detections:** every detection in the window, read in pages of 1,000; those that name an indicator are kept. An
  address matches whole (10.0.0.1 is not 10.0.0.12), a prefix at the start of an address, a name or hash in any case
  anywhere in the detection.
- **Devices:** a device search for each indicator address, active in the window.
- **Records** (flow, DNS, HTTP): one probe, then a search per indicator when the console's records can be read.
  Records kept in RevealX 360 answer 422 on the appliance. RevealX 360 opens its records resource only with Premium
  Investigation (ExtraHop, RevealX 360 REST API Guide, Records: "You can access this REST API resource only if your
  RevealX 360 system has a cloud-based recordstore with Premium Investigation") and otherwise answers 403 "The
  specified path is invalid." Both are NOT ASSESSED; they close with Premium Investigation, or a person searching
  Records in the RevealX 360 console. Whether Premium Investigation is licensed is not read by the skill.
- Exit 0: everything answered. Exit 4: a part not read for lack of access, or kept elsewhere: named, and the run goes
  on. Exit 3: a read failed: stop and ask once. Exit 2: not set up, or a certificate that fails its check.

## The documents

`data/derived/ndr-head.json`, written by the analyst: `title`, `as_of`, `feed` (where the indicators came from, in
words a reader can follow: a public URL and the day it was read, or "the indicators of the earlier assessment ..."),
and optional `raw` and `limits`. The build then runs `ndr_build.py` and `check_ndr.py`:

- **`ndr.md`**, the technical companion: the verdict; what was searched (appliance, window, indicators by kind, how
  they match, every read with its call, status and rows); what the indicator file holds that this search does not take
  (web request terms, ASNs: named as not searched, in both documents, and never counted among the indicators); every detection and device naming an indicator, by id;
  what was not assessed and what closes it; the rest of the window (how many detections have no status, are assigned
  to no one, have a ticket); the limits.
- **`ndr-brief.md`**, for readers with no technical background: what this is, what was found, what happens if no one
  acts, the benefits beyond this threat, what is involved, and what is not claimed. Every figure in it is in `ndr.md`,
  and it names `ndr.md`.

Neither document prints a user name or a device name (a device name can carry a person's name): ExtraHop shows them
under the detection and device ids. Neither names a file of the run. A full run's table of what ran carries the
ExtraHop rows, and what ExtraHop names is reported in `technical.md` and the incident-response answers by id.

## What the documents never say

- That an indicator was contacted. A detection that names an indicator is not a completed connection: an indicator
  counts as contacted only when the in-scope ledger confirms the connection completed and its state from a passive
  source (`references/in-scope.md`).
- "No network activity", "clean" or "nothing happened". A detection is what ExtraHop chose to raise, on the traffic its
  sensors watch, for as long as it keeps it. "No detection names an indicator" is the most a clean search says.
- "None found" when the detections were not all read, or when ExtraHop was not set up or was skipped.
- That a detection is or is not the attack. That is for the security operations team to confirm.
