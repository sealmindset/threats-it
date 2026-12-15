# /threats-it — Does this new threat affect us? Answered with proof

**/threats-it 1.24.0.** What each release changed: [CHANGELOG.md](../CHANGELOG.md). `/threats-it update` checks for a
newer one.

---

## What is it?

`/threats-it` takes a threat warning — a security advisory, a news article, a list of flaws (CVEs) or a list of
attacker fingerprints (indicators) — and finds out what it means for **your** organisation. It reads the sources,
checks every claim against the official records, looks for the attacker's fingerprints in your Microsoft cloud
logs (and in your ExtraHop network detection, when it is set up) without changing anything, and writes a
briefing for leaders (the CEO page) and a technical companion for engineers.

> **In one sentence:** Paste the link; get back "has this happened here, would we notice, how exposed are we" —
> with every number traceable to saved evidence.

> ℹ️ **This is a security-team skill.** It needs read access to your Microsoft tenant through the Azure CLI. Without
> that access it still produces a verified general assessment, and says what it could not check.

---

## What is it used for?

- **A new threat lands** and someone asks "does this affect us?" — before anyone has had time to read ten articles.
- **Checking for indicators**: the attacker addresses, user agents, file hashes or apps named in the research are
  searched across every log workspace you can read, and the report says exactly which logs and how many days.
- **Checking the network too**: when ExtraHop is set up, the same indicators are searched in its detections and
  devices, and the report counts how many of the detections in that window are assigned to no one.
- **Checking for what the attack does**: indicators change by the hour, so for an attack that comes in through a web
  server the skill also looks at what the server itself did: a shell or tool its web process started, what ran next,
  files left behind, where it connected, and who sent the request. It gives a sorted list for people to decide
  on and never says compromised itself. A clean result is never called clean when some servers send no process
  logs.
- **Correcting the news**: sources go stale fast ("not exploited" on Monday, on the government's exploited list on
  Tuesday). The skill checks each claim on the day and keeps a corrections table.
- **Explaining how the attack works**: each attack becomes a step-by-step diagram, with the point where your
  controls would break it.
- **Saying what is and isn't affected** (VEX): one line per product — affected, not affected, fixed, or still being
  checked — with the evidence and the owner.
- **Counting only what is real**: a host, indicator or account counts as affected only when the run read it in an
  inventory or the directory and saw it live within 7 days; the rest is listed in `scope.md` with why, and never
  counted.
- **Seeing whether you would be alerted**: your Sentinel detection rules are checked against the logs they need;
  rules that read empty tables are reported as blind.

---

## How do I use it?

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

It keeps you updated as findings land, stops and tells you at once if it finds a real indicator, and finishes with
the file paths and anything time-sensitive (fix deadlines, log retention running out).

---

## What do I get?

| File | For |
|---|---|
| `briefing.md` / `.pdf` | Leaders, the CEO page: should you be concerned, what this is about, impact and blast radius, resolved or still under investigation and why, whether outside help is needed, what was considered and found, and what is not claimed, one or two lines each, agreeing with `ir.md` |
| `technical.md` / `.pdf` | Engineers: Part 0 is the full briefing (bottom line, what attackers did and where you stand, the VEX table, the plain questions), then method, attack chains, every query and result, exposure, detection coverage, gaps |
| `appendix.md` / `.pdf` | Generated lists of names and identifiers behind every count. For AI agent identities: where each came from (a person, a product, a platform, unknown), and the person's name where one is on record |
| `tpra.md`, `vendor-questions.md`, `conditions.md` / `.pdf` | Every feed run, and a `--tpra <vendor>` run: a third-party risk assessment of one vendor. Seven areas, and an eighth for AI in the solution unless `--no-ai`, rated High, Medium, Low or Not assessed on evidence, thirty AI criteria each answered or asked, incidents marked Confirmed or Reported, the questions to send the vendor, and the contract terms and settings behind the ratings. |
| `ir.md` / `.pdf` | The SOC analyst: every incident-response question answered YES, NO or NOT PROVEN, what to act on now first, proof to re-run for each YES and NO (saved reads, hashed files, incident numbers, object ids, paste-ready queries), and for each NOT PROVEN the access or log that would settle it, who grants it and what it would prove. Every feed run unless `--no-ir`, and a `--ir <project>` run |
| `ir-brief.md` / `.pdf` | Readers with no technical background: the same answers in plain English, from the same files as `ir.md`. A cover page (what happened, how our systems connect to it and how we know), then for each answer what it means and why it matters, ahead of the proof; tables (who, what access, on what, before and after) with labels in place of ids |
| `ndr.md` / `.pdf` | The SOC analyst: what ExtraHop holds that names the threat's indicators, by detection and device id, every read with its status, what could not be read and what closes it, and the rest of the window (detections assigned to no one) |
| `ndr-brief.md` / `.pdf` | Readers with no technical background: the same search in plain English, from the same files as `ndr.md` |
| `scope.md` / `.pdf` | Engineers and the fact-check: every asset, indicator and identity the run considered, CONFIRMED (counted) or listed but not confirmed, not in scope or not assessed, each with its source, read time, last seen and service state (for an identity: its type, what ties it to the threat, its state, and what was exposed then, stated and never counted), and what closes each gap |
| `dm.md` / `.pdf` | You, the analyst: the messages for the CSIRT channel, drafted from the answers for you to post (the skill never posts). A lead-in that counts the leads by area, one lead per message as a flag to triage or a precaution to take, what you posted word for word, and, for your visibility only, the evidence clocks and the decisions that belong to others. Unless `--no-ir` or `--no-dm` |
| `CSIRT.md` / `.pdf` | The CSIRT team, once you record what you posted: for each part, the record behind it, where to look in your own systems and what to expect there, by label and object id |
| `threats-and-verdicts.md` / `.pdf` | The one table of every threat with its verdict, per system. Threats are labelled `TM1`, `TM2`…: this run's own numbering |
| `leverage-and-coverage.md` / `.pdf` | Which projects remove the most threats and in what order, what was covered, and what the model does not show |
| `what-the-model-revealed.md` / `.pdf` | For readers who are not technical: each belief about the subject you asked the model to test, the model's answer (supported, not supported, partly, cannot say) and the threats it rests on. `/story-it` can tell it as a story |
| `threat-model.md` / `.pdf` | A card per threat the subject could face, each with a verdict from evidence: Susceptible, Not susceptible or Not assessed. It opens with "Where to start": the few projects that remove the most threats. Every feed run makes one, of the product the feed is mainly about when you run it, or of the subject named with `--model` |
| `dist/openvex.json` | Machine-readable status for tooling, written only once every check of the build has passed |

All evidence stays in the project folder (`data/`), which is a local git repository and is never pushed.

---

## What it will not do

- Change anything in your tenant, or probe your public sites.
- Email a vendor, or sign in to, scan or test anything of a vendor's. A vendor assessment reads the vendor's
  public pages, DNS records and certificate only, and `--no-tpra` skips it.
- Quote a figure it cannot trace to a saved source or a query result.
- Name a file, folder, drive or hash of your machine in a published document. Each says where a reader looks:
  the system and the call or query, the console path, or a public URL and the day it was read.
- Change anything on your ExtraHop appliance or in RevealX 360, or use a connection whose certificate fails its check.
  An expired appliance certificate is used only when it is the exact one you pinned, after its owner confirmed it;
  for RevealX 360 behind TLS inspection, only the strict profile is relaxed, and the chain and the name are still checked.
- Treat "no evidence found" as "it did not happen" — the reports say which logs were searched and for how long.
- Count a host, server, indicator or account as affected, exposed or contacted unless it is confirmed live and in
  scope: in an inventory or the directory, on an affected version that was read, seen within 7 days with the service
  running (an account enabled or holding a valid credential); for an indicator, a completed connection. "Installed"
  is not "running", a parked name is not a live one, and a revoked credential is not a live one.

---

## Before the first run

- Sign in with `az login` (read access to the tenant and its Log Analytics workspaces).
- Install `pandoc` and `weasyprint` for the PDFs.
- On the first run the skill creates your organisation profile at `~/.claude/threats-it/environment.md` from the
  template. It stays on your machine only, because it maps your logs and gaps.
- Optional: to search ExtraHop (an appliance, RevealX 360 or both) in every threat run, set it up in
  `~/.claude/threats-it/extrahop.json` and its key file (the README's Install section says how). It stays on your machine only, beside the profile.
