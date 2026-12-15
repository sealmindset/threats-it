# /threats-it

**/threats-it 1.24.0.** What each release changed: [CHANGELOG.md](CHANGELOG.md). `/threats-it update` checks for a newer
one.

A Claude Code skill that answers "does this new threat affect us?" with proof.

Give `/threats-it` a security advisory link, a pasted article, a list of CVEs or a list of attacker indicators. It
archives the sources, checks every claim against the official records (CISA KEV, MSRC, the CVE record, vendor
advisories), maps each attack to MITRE ATT&CK, searches your Microsoft tenant for the indicators and behaviours, measures
your Sentinel detection coverage, writes VEX statements (plus OpenVEX), and builds a briefing for leaders (the CEO page),
a technical companion for engineers and a generated appendix, as Markdown and PDF. An independent fact-check runs before it calls anything
done. `/threats-it chains` looks at what your low and informational findings add up to, with no threat feed.
`/threats-it model <subject>` lists every threat one of your systems, or a named technology, could face, and marks
each one Susceptible, Not susceptible or Not assessed from read-only evidence in your tenant, AWS account and code.
A feed run also writes a threat model of the product the feed is mainly about and a risk assessment of its vendor.
`/threats-it --tpra <vendor>` assesses the risk of depending on one vendor: its incidents, how it handles data and
access, and who it depends on in turn, rated by area, with the questions to send the vendor and the conditions
for using it. When the vendor's solution uses AI, it also answers thirty AI questions: the data it needs, how data
moves and whose secrets, whose AI and which models, whether our data trains them, who else gets it, and what happens
when the AI is wrong (`--ai` asks them all, `--no-ai` leaves them out). Nothing of the vendor's is scanned or tested.
A feed run also writes `ir.md` for the security operations analyst: each incident-response question (exploited?
compromised? data taken? contained? would we see it again?) answered YES, NO or NOT PROVEN, every YES and NO with
proof to re-run, every NOT PROVEN with the access or log that would settle it, and `ir-brief.md`, the same answers in
plain English with what each means and why it matters (`--no-ir` leaves both out; `/threats-it --ir <project>` writes
them for an earlier project).
When an ExtraHop appliance or RevealX 360, ExtraHop's cloud console, is set up, a feed run also searches each one's
network detections, devices and connection records for the feed's indicators, read-only, and writes `ndr.md` and
`ndr-brief.md` (`--no-ndr` leaves that search out; `--ndr` runs only it, for a feed or an earlier project).
Only what is live and in scope is counted: a host, indicator or account counts as affected only once the run has read
it in an inventory or the directory and seen it live, and the build fails when a document counts anything else
(`scope.md` lists the rest, each with why).

More detail: [docs/overview.md](docs/overview.md).

## How to run it

| You type | What runs |
|---|---|
| `/threats-it <feed>` | Everything: the analysis of the feed, a threat model, a vendor risk assessment, the incident-response answers, the messages for the CSIRT channel, and the ExtraHop network detection search when it is set up |
| `/threats-it <feed> --no-tpra` | The analysis and the threat model. Nothing of the vendor's is looked up |
| `/threats-it <feed> --no-model` | The analysis and the vendor assessment |
| `/threats-it <feed> --no-model --no-tpra` | The analysis only |
| `/threats-it <feed> --model <subject>` | Everything, with the threat model made of the subject you name |
| `/threats-it <feed> --tpra <vendor>` | Everything, with the vendor you name assessed |
| `/threats-it model <subject>` | A threat model only, no feed |
| `/threats-it --tpra <vendor> [links or notes]` | A vendor assessment only, no feed |
| `/threats-it --model <subject> --tpra <vendor>` | A threat model and a vendor assessment, no feed |
| `/threats-it --tpra <vendor> --ai` | A vendor assessment with every AI question answered, even when public material does not show AI |
| `/threats-it <feed> --no-ai` | Everything, with the AI part of the vendor assessment left out |
| `/threats-it <feed> --no-ir` | Everything, without the incident-response answers for the SOC analyst |
| `/threats-it <feed> --no-dm` | Everything, without the messages for the CSIRT channel |
| `/threats-it <feed> --no-ndr` | Everything, without the ExtraHop network detection search |
| `/threats-it --ir <project>` | The incident-response answers for an earlier project, from its evidence |
| `/threats-it <feed> --ndr` | Only the ExtraHop network detection search, for the indicators in the feed |
| `/threats-it --ndr <project>` | Only the ExtraHop network detection search, for an earlier project's indicators |
| `/threats-it chains` | What your low and informational findings add up to, no feed |
| `/threats-it refresh <project>` | An earlier project again, on today's facts |
| `/threats-it update` | Updates the skill and does nothing else |
| `/threats-it help` | Shows this list and does nothing else |
| `/threats-it` | Asks for the threat source |

`<feed>` is an advisory or article link, a file, pasted text, a list of CVEs or a list of attacker indicators.
`<subject>` is one of your systems or a named technology. `<vendor>` is a company name or its domain. A flag's
value runs to the next flag, so quotes are optional.

```
/threats-it https://example.com/advisory-about-a-new-flaw
/threats-it CVE-2026-12345 CVE-2026-12346 --no-tpra
/threats-it https://example.com/advisory --model the customer API
/threats-it model the customer API
/threats-it --tpra example-vendor.com
/threats-it --tpra example-vendor.com --ai
/threats-it https://example.com/advisory --no-ir
/threats-it https://example.com/advisory --ndr
```

- **The subject and the vendor come from the feed.** The model is of the product the feed is mainly about, and
  the assessment is of that product's vendor. When that is not clear, it asks you once before it starts.
- **It tells you what it chose before it starts**: the version running, the subject, the vendor and its domains, whether the AI part
  of the vendor assessment runs, whether the incident-response answers and the CSIRT messages are written, and
  whether ExtraHop is searched (or that it is not set up).
- **A product the feed names is modelled only when it is found in your environment.** Otherwise the report says
  "not present, not modelled". A subject you name with `--model` always gets a model; when it is not found, the
  model is generic and carries no verdict.
- **One model and one vendor per run.** Others the feed names are listed with the command that covers each.
- **Every vendor assessment checks for AI.** When the vendor's solution uses AI, it answers thirty AI questions:
  the data it needs, how data moves and whose secrets, whose AI and which models, whether our data trains them,
  who else gets it, and what happens when the AI is wrong. `--ai` asks them all when you know it uses AI;
  `--no-ai` leaves them out.
- **The incident-response answers are black and white.** `ir.md` answers each incident-response question YES, NO
  or NOT PROVEN, leads with what to act on now, gives every YES and NO proof to re-run, and says for every NOT
  PROVEN which access or log would settle it. `ir-brief.md` gives the same answers in plain English, with what each
  means and why it matters. People are named by object id; names stay in the appendix.
- **Messages for the CSIRT channel are drafted, never posted.** `dm.md` drafts one message per lead from the
  incident-response answers, as a flag to triage or a precaution to take, opened by a lead-in that counts the leads
  by area (the attack, post-incident hygiene, still open) so the list reads as leads for the teams that own them.
  Evidence clocks stay out of the messages. Once you record what you posted, `CSIRT.md` gives the CSIRT team the
  record behind each one and where to verify it. `--no-dm` leaves them out.
- **ExtraHop is searched when it is set up.** When an ExtraHop appliance, RevealX 360 (ExtraHop's cloud console) or
  both are set up for the skill, every threat run searches each one's detections, devices and connection records for
  the feed's indicators, read-only, and writes `ndr.md` (every detection and device by id and console, what could not
  be read and what closes it) and `ndr-brief.md` (the same in plain English). RevealX 360 opens its connection
  records only with Premium Investigation; without it they are reported as not assessed. When it is not set up, the
  run says so and the documents say "not searched", never "nothing found".
  `--no-ndr` leaves it out; `--ndr` runs only it. It is set up once, in `~/.claude/threats-it/extrahop.json` on your
  machine only; the README's Install section says how.
- **Behaviours are hunted, not only indicators.** When the attack comes in through a web server, the run looks for
  what it has to do there: a shell or tool started by the web server's worker process, directly or through the
  compiler; what was run next; files left behind; where it connected; and who sent the request. Each is compared
  with what that server did before the attack began, and the result is one sorted list of findings: evidence tied
  to the threat for a person to read in the tenant now, then what is new as questions for the application's owner,
  then what was seen before. The script never says compromised: a person does. No command line is read out of the
  tenant. An empty result is never called clean: some attacks start no process at all, and a server with no process
  logs was not looked at. `/threats-it --ir <project>` adds the hunt to an earlier project.
- **Related alerts are one lead, and every blind stage gets a draft.** When open alerts or incidents touch what is in
  scope, the incident-response answers group them by what they share (an account, a device, a file hash, an address
  or an app, by id), so a spray, an odd app sign-in and a new process on one server read as one lead and one message,
  and say how long each waited for a person, from the records already read ("not measured" with the access that
  closes it, where they do not keep it). For every attack stage no live rule covers, the technical companion gives a
  detection draft keyed on behaviour, never on an indicator, with the table it reads and whether we collect it:
  each one NOT TESTED and never deployed by the skill, for the security operations team to try. The skill never
  disables an account, revokes a token, isolates a host or changes a rule.
- **Only what is live and in scope counts.** A host, server or indicator is counted as affected, exposed or contacted
  only when it is CONFIRMED: in an inventory the run read, running the version the threat names (read, never guessed
  from its name), seen within 7 days with the service running or listening; for an indicator, a connection to it that
  completed, with its state from our own DNS or proxy logs or the feed's own tag, never from contacting it. A flaw in
  the kernel reached over the network needs a listening port read on that machine, and client software counts once
  its program has started. A repository counts as affected in code when its lockfile at the default branch head,
  read within 7 days, holds an affected release: counted apart from running assets, and never called exposed or
  running. Everything else is listed under its class in `scope.md` (listed but not confirmed, not in scope, not
  assessed with what would settle it).
- **Accounts and credentials count the same way.** An account, app, service principal, credential or grant counts
  only when the directory object was read and a record ties it to the threat (the vendor's own list, or an app,
  credential or resource id match; never a name, tag or role), and it is enabled, or holds a valid credential, at a
  read within 7 days. Disabled is listed but not confirmed; revoked, expired, deleted or with no credential is not in
  scope. One exposed during the attack and revoked since is stated as "exposed then", and never counted as live.
- **A credential readable in clear text is a finding of its own.** Every run that reads configuration or logs checks
  each value in memory as it is saved: a key or password in a connection string, a shared access signature, a signed
  token, a private key, a key with a known issuer's prefix, a Basic or Bearer literal, or a long random key where
  credentials are kept. The value is never saved, printed, hashed or kept in part; only where it is, the rule, its
  length and how random it is. It is CRITICAL only when a pattern matched at a place the run read and a read within 7
  days still shows it there; a name like "password" alone needs its owner to confirm it. Logging of credentials is
  read from the logging setting, never from the logs, and nothing found is ever tried. It gets its own section in the
  technical companion, a line in the briefing, its own incident-response answer and a precaution message for each
  owning team, and never counts in the threat's exposure. Finding one does not stop the run; a sign one was used does.
- **The build fails when anything counts what is not CONFIRMED**: a VEX statement, a headline figure, an
  incident-response YES, a CSIRT message, or a sentence or table in a published document. `dist/openvex.json` is
  written only once every check has passed. The sentence check is a backstop: a count carried across two sentences
  is not caught. A project made before 1.19.0 is held to it once its `scripts/build.sh` is copied from the template;
  from then on, a count with no ledger (`data/derived/scope.json`) behind it fails too.
- **The briefing is the CEO page**: should you be concerned, what this is about, impact and blast radius, resolved
  or still under investigation and why, whether outside help is needed, what was considered and found, and what is
  not claimed, one or two lines each, agreeing with `ir.md`. The detail (attacker behaviours, the VEX table, the
  attack chains) opens the technical companion.
- **No document points at your machine.** No published document names a file, folder, drive or hash of the run,
  the project or the repository. Each says where a reader looks instead: the system and the call or query keyed on
  ids, the console path, or a public source's URL and the day it was read.
- **Every document is also a PDF, laid out to fit.** A page is portrait where its tables fit, Letter landscape
  where one does not, and 11x17 landscape for a table too wide even for that; the build stops rather than publish a
  cut-off column. Windows paths print as written. `THREATS_IT_PDF=portrait` keeps every page portrait. Each PDF's
  properties (Creator) and `dist/openvex.json` (`tooling`) name the /threats-it version that built them.
- **The threat model starts with "Where to start"**: the few projects that remove the most threats, in the
  order to fund them, so the reader does not face the whole list first.

## What you get

Each run is a project folder of Markdown documents, each with its PDF in `dist/` (portrait, with Letter landscape
or 11x17 landscape pages where a table needs them):

| File | For |
|---|---|
| `briefing.md` | Leaders: should you be concerned, impact, resolved or not, outside help, what was considered, what is not claimed |
| `technical.md` | Engineers: the full briefing first (behaviours, VEX table), then method, attack chains, every search and its result, exposure, detection coverage, gaps |
| `appendix.md` | The names and identifiers behind every count, generated |
| `ir.md`, `ir-brief.md` | The incident-response answers: for the SOC analyst, and in plain English |
| `ndr.md`, `ndr-brief.md` | The ExtraHop network detection search: by detection and device id, and in plain English |
| `scope.md` | The in-scope gate: every asset, indicator and identity the run considered, CONFIRMED or not and why, with its source, read time, last seen and service state (for an identity: its type, what ties it to the threat, its state, and what was exposed then, stated and never counted) |
| `dm.md`, `CSIRT.md` | The messages for the CSIRT channel, drafted for you to post; then, for the CSIRT team, the record behind each posted one and where to verify it |
| `threat-model.md`, `threats-and-verdicts.md`, `leverage-and-coverage.md` | The threat model, when a subject was modelled |
| `tpra.md`, `vendor-questions.md`, `conditions.md` | The vendor assessment, when a vendor was assessed |
| `dist/openvex.json` | Machine-readable status for tooling, written only once every check of the build has passed |

What each holds: [docs/overview.md](docs/overview.md#what-do-i-get).

## Install

macOS or Linux, from a clone or without one:

```bash
bash install.sh
curl -fsSL https://raw.githubusercontent.com/sealmindset/threats-it/main/install.sh | bash
```

Windows (PowerShell):

```powershell
.\install.ps1
irm https://raw.githubusercontent.com/sealmindset/threats-it/main/install.ps1 | iex
```

It installs `~/.claude/commands/threats-it.md` and the support files in `~/.claude/threats-it-support/`. To update,
type `/threats-it update` in Claude Code (it checks, shows what is new, then runs this installer), or run the
installer again. If you changed an installed file, it stops and names the file instead of overwriting it
(`--overwrite` replaces it). Restart Claude Code afterwards. make-it is not needed.

If you also have make-it: a make-it older than its release that drops /threats-it puts its own old copy of the command back when it updates. Update make-it, then run this installer again; it says when it has replaced make-it's copy.

You also need Python 3, the Azure CLI signed in with `az login` (read access to the tenant), and `pandoc` and
`weasyprint` for the PDFs. With no tenant access it still runs the research and writes a generic assessment.

### ExtraHop (optional)

To search an ExtraHop appliance (network detection and response) in every threat run, create
`~/.claude/threats-it/extrahop.json` on your machine:

```json
{
  "url": "https://<the appliance's name>",
  "ca_file": "~/.claude/threats-it/extrahop-ca.pem",
  "key_file": "~/.claude/threats-it/extrahop.env"
}
```

- `url`: `https://` and the name the appliance's certificate carries. `http://` is refused, except to 127.0.0.1
  for the tests.
- `ca_file`: the certificate authorities that sign that certificate (PEM), when Python's own list does not hold
  them. Leave it out otherwise.
- `key_file`: a file holding the line `EXTRAHOP_API_KEY=...`, an ExtraHop REST API key whose user can read
  detections and devices. `chmod 600` it. The key is sent only in the request header, and never written into a
  project, a saved read or a report.
- `pin_sha256`: only for an appliance whose certificate has expired, and only after its owner has confirmed the
  certificate's SHA-256 fingerprint. The chain and the name are still checked, and the key is sent only when the
  certificate is that exact one. Every saved read records how the certificate was checked.

To search RevealX 360, ExtraHop's cloud console, as well (or instead), put its REST API credential in the same key
file, from RevealX 360's API Access page (its administrator creates it):

```
REVEALX360_API_ENDPOINT=https://<tenant>.api.cloud.extrahop.com/oauth2/token
REVEALX360_ID=...
REVEALX360_SECRET=...
```

The ID and secret are exchanged for a short-lived token, kept in memory only. Each console numbers its own
detections, so each is searched and reported on its own. RevealX 360 opens its records to the API only with Premium
Investigation (ExtraHop's RevealX 360 REST API Guide); without it, records are reported as not assessed. If TLS
inspection re-signs the connection with a root certificate that has no key usage extension,
which Python 3.13 and later refuse under their strict checks, the RevealX 360 connection is made again with only that
strict profile off: the chain and the name are still checked, and every saved read says so. Excluding the RevealX 360
API host from inspection removes the need.

The environment can set the same things instead (`EXTRAHOP_URL`, `EXTRAHOP_API_KEY`, `EXTRAHOP_CA_FILE`,
`EXTRAHOP_PIN_SHA256`; `REVEALX360_API_ENDPOINT`, `REVEALX360_ID`, `REVEALX360_SECRET`, `REVEALX360_CA_FILE`), and
`THREATS_IT_EXTRAHOP` names another settings file. To try it, run
`/threats-it <feed> --ndr`: it searches ExtraHop and nothing else. With nothing set up, a threat run says ExtraHop is
not set up and goes on.

## What it reads

- The sources you give it, and the official records it checks them against.
- Your Microsoft tenant through Microsoft Graph, Log Analytics and Azure Resource Graph, with your `az login`.
- When the attack comes in through a web server, the process, file and network events of your IIS servers and their
  IIS logs, where a Log Analytics workspace holds them: what the web server's worker process started, wrote and
  connected to, and who sent the request. A server with no such logs is reported as not assessed, never as clean.
- For a threat model or a vendor assessment, also your AWS account and your code, read-only.
- Findings your own security tools already hold (Secure Score, Defender, and optionally your AuditGitHub instance).
- Your ExtraHop appliance and RevealX 360 (network detection and response), each when it is set up: read-only through
  their REST APIs, their detections, devices and, where they can be read, flow, DNS and HTTP records. Every threat run
  searches them unless `--no-ndr`. Records that cannot be read (kept in RevealX 360, which opens them to the API only
  with Premium Investigation) are reported as not assessed, with what would close the gap.
- Your organisation profile, `~/.claude/threats-it/environment.md`.

## Read-only in the tenant and on ExtraHop

It only reads: GET requests and queries. It changes nothing and probes none of your public endpoints.
On ExtraHop (the appliance and RevealX 360) it sends GET requests and the search calls only (and, to RevealX 360,
the token request), refuses any other call before it is sent, and changes nothing there.
It never emails a vendor, signs in to, scans or tests anything of a vendor's. A vendor assessment reads the
vendor's public pages, DNS records and certificate, and nothing more; the run names the vendor before it starts,
and `--no-tpra` skips it. If it finds a real indicator it stops, tells you, keeps the evidence and fixes nothing.

## Your data stays on your machine

Each assessment is a local git project under `~/threat-briefs/` that is never pushed. A projects folder that syncs to the cloud is refused, because tenant
evidence must not go there.
No published document names a file, folder, drive or hash of the run, the project or the repository: each
says where a reader looks instead.

The organisation profile maps your tenant and its gaps. It lives only at `~/.claude/threats-it/environment.md`: it
is never committed, and the installer never reads, moves or overwrites it. The ExtraHop settings and key file kept
beside it in `~/.claude/threats-it/` are treated the same way. `ndr.md` and `ndr-brief.md` print no user or device
name from ExtraHop: they give detection and device ids, and ExtraHop shows the names.

## Tests

`bash tests/test-<name>.sh` for each file in `tests/`. They run the scripts against a stand-in tenant and a
stand-in ExtraHop appliance and RevealX 360 on 127.0.0.1 (`tests/stand-in/`); nothing contacts a real tenant or
ExtraHop.

## History

/threats-it was part of [make-it](https://github.com/sealmindset/make-it) until 2026-11-27, and its history from there is
kept in this repository. See [CHANGELOG.md](CHANGELOG.md).
