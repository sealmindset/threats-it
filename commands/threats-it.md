---
name: threats-it
description: Turn any threat feed — a threat-brief or advisory URL, pasted article, CVE list, IOC list or incident write-up — into a verified, organisation-specific assessment. Archives sources raw, verifies every CVE against MSRC/CISA KEV/NVD/vendor advisories, maps each attack into ATT&CK-verified attack chains with stage-by-stage flow diagrams, hunts the IOCs and behaviours read-only in the Microsoft tenant (Graph, Log Analytics, Resource Graph), measures Sentinel detection coverage, writes VEX statements (plus OpenVEX), and ships the leadership briefing + technical companion + generated appendix as Markdown and PDF, closed by an independent fact-check. Also builds a threat model of a subject (`/threats-it model <subject>`): every threat it could face, and for each one whether the organisation's own copy is susceptible, decided only by read-only evidence. A threat-feed run does all of these by default, and answers the incident-response questions for the SOC analyst in `ir.md`: YES, NO or NOT PROVEN, each with where to look in our own systems and what to expect there, each NOT PROVEN with the access that would settle it, with the same answers in plain English in `ir-brief.md` (`--no-model`, `--no-tpra`, `--no-ir` and `--no-ndr` skip a part; `/threats-it --ir <project>` adds the answers to an earlier project; when ExtraHop (an appliance, RevealX 360 or both) is set up its network detections are searched too, and `--ndr` runs only that search; `/threats-it help` lists every form). And a third-party risk assessment of one vendor (`/threats-it --tpra <vendor>`): its incidents, how it handles data and access, who it depends on, rated by area on evidence, with questions for the vendor and conditions for using it; when the vendor's solution uses AI, thirty AI criteria are answered too (`--ai`, `--no-ai`). Only when the user asks -- they run /threats-it, or ask "does this threat affect us", "do we have IOCs for X", "VEX for this advisory", "attack chain for CVE-X", "threat model for X", "vendor risk assessment for X" -- never start it on your own.
argument-hint: "<feed> [--model <subject>] [--tpra <vendor>] [--no-model] [--no-tpra] [--ai | --no-ai] [--no-ir] [--no-dm] [--no-ndr] | <feed> --ndr | --ndr <project> | model <subject> | --tpra <vendor> [--ai | --no-ai] | --ir <project> [--no-dm] | chains | refresh <project> | update | help"
allowed-tools:
  - Read
  - Write
  - Edit
  - Bash
  - Glob
  - Grep
  - WebFetch
  - WebSearch
  - AskUserQuestion
  - Agent
---

<expert_persona>

Work as a **threat intelligence analyst** — verify every claim at its source, map each attack to
ATT&CK, and report no more than was measured. /threats-it is standalone and not tied to an app.

</expert_persona>

# /threats-it

Evidence-first threat assessment. Every number in the reports comes from an archived file or a query result, and
every claim is no broader than what was measured. Support files live in `~/.claude/threats-it-support/`
(`scripts/`, `references/`, `templates/`); paths below are relative to that folder.

**Every run opens with its version.** Read `~/.claude/threats-it-support/VERSION` first, and start the first line of
every run with `/threats-it X.Y.Z` (`version unknown` when the file cannot be read, never a guess): a feed run's line
of what was chosen, and the first update of a `model`, `--tpra`, `--ir`, `--ndr`, `chains` or `refresh` run. `help`
shows its own line, and `update` says the version before and after. The build's first line names the version, and
every PDF (its Creator) and `dist/openvex.json` (its `tooling`) record the version that built them.

**Input:** whatever the user gives after `/threats-it` — a URL, a file, pasted text, a CVE list, an IOC list, or
"refresh <project>", or `chains` (no feed: what the organisation's low and informational findings add up to,
`references/finding-chains.md`), or `model <subject>` (no feed: a threat model of one of the organisation's
systems or of a named technology, `references/threat-model.md`), or `--tpra <vendor>` with optional links or notes (no feed: a third-party risk
assessment of one vendor, `references/tpra.md`), or `--ir <project>` (no feed: the incident-response answers for an earlier project, from its evidence, `references/ir.md`, and the messages for the CSIRT channel drawn from them, `references/dm.md`), or `<feed> --ndr` (only the ExtraHop network detection search, for the feed's indicators: the `ndr` step below), or `--ndr <project>` (the same for an earlier project's indicators), or `update` (no feed: update this skill, the step below), or `help` (show how to run it, the step below). If nothing is given, ask for the threat source (one question).

**A threat feed runs all four parts by default:** the analysis of the feed, a threat model (phase 5c), a vendor assessment (phase 5d) and the incident-response answers (phase 7b) with the messages for the CSIRT channel drawn from them (phase 7c), in one project. Flags only name a part's target or switch a part off.
- **What is modelled and who is assessed comes from the feed:** the model is of the product the feed is mainly about, and the assessment is of that product's vendor. Every other product and vendor the feed names is listed, not dropped, with the command that covers it.
- **Unclear means ask, once, before anything starts:** the feed is about several products equally, names none, or the product has no vendor to assess (the organisation's own system, a community project). One question, with what was found; never a guess.
- **Say what was chosen before starting,** in one line: the version running (`/threats-it X.Y.Z`), the subject, the vendor and its domains, that the vendor's public systems get passive lookups only, whether the AI part of the vendor assessment runs, whether the incident-response answers and the messages are written, whether ExtraHop is searched (set up or not), and that `--no-model`, `--no-tpra`, `--no-ai`, `--no-ir`, `--no-dm` or `--no-ndr` skips a part.
- `--model <subject>` names the subject yourself, whether or not the feed names it. `--tpra <vendor>` names the vendor yourself. A flag's value runs to the next flag.
- `--no-model` skips the threat model. `--no-tpra` skips the vendor assessment and every lookup of the vendor. A part that was skipped is said to be skipped, with the flag, where its result would be.
- **The vendor assessment's AI part runs by default** (`references/tpra-ai.md`): it settles from evidence whether the vendor's solution uses AI and, when it does, answers thirty criteria (the data it needs, how data moves and whose secrets, whose AI and which models, training on our data and onward sharing, wrong answers, drift and escalation, assurance and terms). `--ai` says the solution uses AI, so every criterion is answered even when public material does not show it. `--no-ai` skips the AI part.
- **The incident-response answers are written by default** (`ir.md`, `references/ir.md`), for a security operations analyst who needs black and white: the questions in `references/ir-questions.json` (is it real, are we exposed, exploited, compromised, was data taken, were secrets exposed and used, did it spread or persist, is it contained, is evidence about to expire, would we see it again, are related alerts untriaged), each answered YES, NO or NOT PROVEN. YES and NO carry proof the analyst can re-run (a saved read, a hashed file, an incident number, an object id, a paste-ready query keyed on ids); NO only when a search of the whole scope came back empty or a measured fact rules YES out; NOT PROVEN names the exact right or log needed, who grants it, why it is missing and what it would prove. The same answers go into `ir-brief.md` in plain English for readers with no technical background: a cover page (what happened, how our systems connect to it), then for each answer what it means and why it matters, ahead of the proof. `--no-ir` skips both. `--ir <project>` writes them for an earlier project, closing the gaps it can read-only first.
- **The messages for the CSIRT channel are drafted by default** (`dm.md`, `references/dm.md`), from the incident-response answers: one lead per message, as a flag ("Should be triaged to answer ...") or a precaution ("... should be ... as a precaution, in case ..."), plain text in the analyst's voice, opened by a lead-in that counts the messages by area (could tell us more about the attack, post-incident hygiene, still leaves us open) so the list reads as leads for the teams that own them, never as their job done for them. Evidence clocks and preservation are the security operations team's to raise: never a message, listed in `dm.md` for the analyst's visibility. The skill never posts, sends or contacts anyone. Once the analyst says what was posted, it is recorded word for word in `data/curated/dm-sent.json` and the build writes `CSIRT.md` for the CSIRT team: the record behind each part, where to look and what to expect, by label and object id. `--no-dm` skips them; `--no-ir` skips them too.
- **Network detection (ExtraHop) runs by default when it is set up** (phase 5e, `references/ndr.md`): set up means `~/.claude/threats-it/extrahop.json` (or `EXTRAHOP_URL` and a key) is there for the appliance, or RevealX 360's `REVEALX360_API_ENDPOINT`, `REVEALX360_ID` and `REVEALX360_SECRET` (in its key file or the environment), or both. The feed's indicators are searched in each console's detections, devices and connection records, read-only, each console reported on its own, and `ndr.md` and `ndr-brief.md` are written. Not set up: one line says so, `extrahop.py` records it, and the documents say network detection was not searched, never that nothing was found. `--no-ndr` skips it; `--ndr` runs only it.
- With no feed: `model <subject>`, `--tpra <vendor>`, or both together (`--model <subject> --tpra <vendor>`, one project, no analysis). A bare name that is neither a feed nor after a flag: ask what it is (one question).
- The flags do not go with `chains`, `refresh`, `update` or `help`, and `--no-model` does not go with `--model` (nor `--no-tpra` with `--tpra`, nor `--no-ai` with `--ai`, nor `--no-ir` with `--ir`, nor `--no-ndr` with `--ndr`). `--ndr` goes with a feed or a project and nothing else; `--no-ndr` only with a feed. `--ir <project>` goes with nothing but `--no-dm`, `--no-ir` only with a feed, and `--no-dm` only with a feed or `--ir <project>`. `--ai` and `--no-ai` go only with a vendor assessment: not with `--no-tpra`, and not in a run that assesses no vendor (`model <subject>` alone). Say so and stop, nothing started.

<step name="help">

**When the input is exactly `help` (any case), or `--help` or `-h`: show the list below as it is, and do nothing else.** No project, no fetch, no query, no question.

**/threats-it 1.24.1.** `/threats-it update` checks for a newer one. What each release changed: https://github.com/sealmindset/threats-it/blob/main/CHANGELOG.md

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

</step>

<step name="ndr">

**When the input is `<feed> --ndr` or `--ndr <project>`: only the ExtraHop network detection search runs** (`references/ndr.md`). No CVE check, attack chain, tenant hunt, threat model, vendor assessment, VEX, incident-response answers or messages.

1. **Set up first.** Run `extrahop.py <scratch dir> access` before making anything. Exit 2 "NOT SET UP" or "REFUSED": say so with what to give (`~/.claude/threats-it/extrahop.json`: url, ca_file, key_file, and pin_sha256 only for an expired certificate its owner confirmed; for RevealX 360, `REVEALX360_API_ENDPOINT`, `REVEALX360_ID` and `REVEALX360_SECRET` in the key file) and stop, no project made. One console refused or not set up while the other was read: exit 4, say which, and go on.
2. **The indicators.** With a feed: phase 0 (scaffold), phase 1 (archive the source) and phase 2 (extract), then write the project's `ioc.json` as phase 5 does. With a project: its newest `ioc.json`; none there, say so and stop.
3. **Search.** `extrahop.py data/raw/ndr-<today> access`, then `extrahop.py data/raw/ndr-<today> hunt <ioc.json>` (the window: the indicators' `window_start`, else the last 30 days). Follow "A failed query is not a result": exit 4 goes on, exit 3 stops and asks.
4. **Write.** `data/derived/ndr-head.json` (title, as of, feed: where the indicators came from, in words a reader can follow), then `scripts/build.sh`: it runs `ndr_build.py` and `check_ndr.py` and renders `dist/ndr.pdf` and `dist/ndr-brief.pdf`. No report pair is written or checked.
5. **Fact-check** (phase 8, item 16 of `references/fact-check.md`), commit locally, and tell the user the verdict line, what needs a person to confirm it, and what was not assessed with what closes it.

</step>

<step name="update">

**Before anything else: when the input is exactly `update` (any case), update the skill and do nothing else.** No
profile is read, no project is made, no phase runs. Any other input skips this step.

1. Check. It changes nothing, and it compares every installed file with the latest by content, not only the
   version number. Run it from a scratch folder:
   - macOS, Linux: `cd /tmp && curl -fsSL https://raw.githubusercontent.com/sealmindset/threats-it/main/install.sh | bash -s -- --check; echo "check_exit=$?"`
   - Windows (there is no bash to pipe into): `powershell -NoProfile -Command '$env:THREATS_IT_CHECK = 1; irm https://raw.githubusercontent.com/sealmindset/threats-it/main/install.ps1 | iex'`
     and `check_exit` is that command's exit code. It runs in its own process because the installer ends the
     process it runs in, and so the setting is gone when it ends.
2. Act on `check_exit`, never on your own reading of version numbers:
   - **0** -- up to date. Give the line it printed, then stop.
   - **1** -- the check could not be made. Say so with the line it printed (usually no internet). Never say "up to
     date" here. Stop.
   - **2** -- an update is there. Show the user what it printed: the installed and latest versions, the files that
     differ, and what is new. Then install, with the same installer and no arguments (drop `-s -- --check`; on
     Windows, drop `$env:THREATS_IT_CHECK = 1;`).
3. If the installer refuses because an installed file was changed by hand, show the files it named and ask (one
   select): keep them and stay on this version, or replace them. Never pass `--overwrite` or set
   `THREATS_IT_OVERWRITE` without that pick.
4. After an install, run the check again. Only exit 0 is success; if it still reports a difference, say so.
5. Tell the user the version before and after (`/threats-it 1.19.1 -> 1.20.0`, or "still 1.19.1" when nothing was
   installed) and to restart Claude Code. Stop: an update never goes on into a threat run.

The update downloads and runs the installer from the repository's main branch, as the first install did.

</step>

**Output (in `${THREATS_IT_HOME:-~/threat-briefs}/<YYYY-MM-DD>-<slug>/`, a local git repo, never pushed and never in a folder that syncs to the cloud):**
`briefing.md` + `technical.md` + generated `appendix.md`, `threat-model.md` + `threats-and-verdicts.md` + `leverage-and-coverage.md` (and `what-the-model-revealed.md` when beliefs were put to it) when a subject was modelled, `tpra.md` + `vendor-questions.md` + `conditions.md` when a vendor was assessed, `ir.md` + `ir-brief.md` (the incident-response answers, for the SOC analyst and in plain English) unless `--no-ir`, `ndr.md` + `ndr-brief.md` (the ExtraHop network detection search) when ExtraHop was searched, `dm.md` (the messages for the CSIRT channel, drafts) unless `--no-ir` or `--no-dm`, and `CSIRT.md` once a message is recorded as posted,
`dist/*.pdf` for each (portrait, with any table too wide for a portrait page on a landscape page of its own: Letter, or 11x17 when Letter is too narrow), `dist/openvex.json`, all evidence in `data/`, build scripts in `scripts/`. Optionally a covering-email draft in the reply.

**Organisation profile:** `${THREATS_IT_PROFILE:-~/.claude/threats-it/environment.md}` — tenant, workspaces, known
assets, owners, naming. Local only, **never committed anywhere** (it maps the organisation's gaps). First run: create it
from `references/environment-template.md` after phase 5's access mapping, and export `THREATS_IT_ORG` (and
`VEX_ID_BASE`) for the build.

**Prerequisites:** Python 3 (stdlib only), Azure CLI signed in (`az login`) with read access to the tenant, `pandoc`
and `weasyprint` for PDFs. No tenant access → run phases 0–4 and 6–9 as a generic assessment and say so.

## Non-negotiables
- **Read-only** in the tenant: GET and query POSTs only. No changes, no probing public endpoints, no contacting
  vendors without the user's explicit approval for that action. Real indicator found → stop, tell the user plainly,
  preserve evidence, do not remediate.
- **Prove it or don't report it.** WebFetch is for discovery only, never a figure's source (`references/sources.md`).
- **Only what is live and in scope counts** (owner, 2026-12-10; `references/in-scope.md`). No asset or indicator counts
  in a finding, a headline, a VEX statement, an answer or a message unless it passed both checks, with the evidence
  saved: in an inventory read and on an affected version that was read; seen within 7 days, not powered off, with the
  service running or listening (a listening port per machine for a kernel flaw reached over the network), or, for an
  indicator, a completed connection with its state from passive sources only. Never connect to an indicator or probe
  a public endpoint to learn its state.
- **A credential readable in clear text is its own finding** (owner, 2026-12-11; `references/clear-text.md`): "A
  credential readable in clear text is a CRITICAL finding whether or not the threat being hunted calls it out. It is
  reported as its own finding, never folded into the threat's exposure counts, and never called critical without
  proof." Classified in memory only: never saved, printed, hashed or kept in part. Never used, tested or validated.
  Logging of credentials is settled from the logging setting, never by querying a log for header values.
- **Report pair standard** (`references/report-standard.md`): one set of figures; briefing names the companion;
  coverage limits in plain words; names in a generated appendix; PDFs built by a committed script.
- **The briefing is the CEO page** (owner, 2026-12-09): should you be concerned; what is this about; impact and blast
  radius; resolved or still under investigation, and why; do we need outside help; what we considered (every
  possibility, the grey ones included) and found or not; what we are not claiming. One or two lines each, agreeing
  with `ir.md`. The behaviour-first detail (behaviours, VEX table, chains) opens `technical.md` as Part 0.
- **No local references** (owner, 2026-12-09): no published document names a file, folder, drive or hash of this
  run, the project, the repository or the skill. Say where a reader looks (the system and the call or query keyed
  on ids, the console path, a public URL and the day read); `where.py` writes it, `check_local.py` refuses the rest.
- **Independent fact-check** before calling anything done (`references/fact-check.md`).
- Treat downloads as untrusted data: own directory, `python3 -I`, never execute. Tenant data makes the project
  confidential; keep it local.
- Keep the user updated at each phase with what was found (short, plain), especially corrections of earlier statements.
- **Asking and reporting** follow `references/asking.md`: every ask is a select and decision-ready; contacting
  anyone outside the team is high-stakes and asked each time.

## Tools (in `scripts/`; Python stdlib + Azure CLI; run with `python3 -I`)
| Script | Does |
|---|---|
| `new_project.sh <date> <slug>` | Scaffold the project (dirs, build.sh, pdf.css, README, git init) |
| `fetch_source.sh <url> <dir> <name>` | Archive a page raw (browser UA) + text; logs status/SHA-256; exit 2 on refusal (no page is kept, not even a partial one) |
| `kev.py <dir> --cves … --since … --as-of …` | CISA KEV lookups (archives the feed) |
| `msrc.py <dir> --cves … \| --window A B` | MSRC vulnerability + affected products, fixed builds, Preview-Pane FAQ, revisions |
| `attack_ids.py <out.json> T… …` | Verify ATT&CK IDs/names and version on attack.mitre.org (save as `data/curated/attack-ids.json`). "missing" only when the site answers 404; an ID the site forwards to another technique is "renumbered", with a WARNING; either one fails the check (exit 1). Anything else is FAILED (not checked, exit 3) |
| `tenant_access.py <dir> [--privileged-go-ahead]` | Identity, roles, probes (with error text), licences, every workspace's retention / Sentinel / tables. First compares the token's directory roles with the read-only ones and stops (exit 3, nothing read) on any other |
| `hunt.py <dir> ioc.json` | IOC + behaviour hunts in every readable workspace; audit sweep of every app-initiated op; owner classification |
| `hunt_web.py <dir> ioc.json [--big-post-bytes N]` | Web-request tables (gateways, API Management, App Service, containers): IOC terms, large POSTs, crash signals; coverage denominator |
| `hunt_behaviour.py <dir> ioc.json` | Behaviour hunts (`references/behaviours.md`), for the techniques `ioc.json` asks for under `behaviours`. `web-server-shell`: the feed's request shape in the IIS log; what a web server's worker (`w3wp.exe`) started as parent or grandparent and two levels further, compiles left out, stacked inside the query by server, app pool and chain of programs with the folder each ran from; the kinds of command counted there (discovery, download, encoded code, new account, credential dumping, access to keys and configuration, persistence, MSBuild, a web script written from a shell, cleared logs), so no command line is read out of the tenant; the same stack before the window; files written and public connections made under the worker; the requests in flight the first time each new thing ran, and every IIS server that sender reached. Writes one sorted list of findings, rolled up across servers: `STOP AND VERIFY` (the feed's marker, a file the feed names, credential dumping, or the threat's request in flight at a first run: a person reads the rows and decides), `ASK THE OWNER` (new, or could not be compared) and `SEEN BEFORE`; each with what to check and the query that reads its rows. The script never says compromised. Also writes `behaviour-summary.json` (each step found something, found nothing or NOT ASSESSED, every first-phase query's text, what the hunt cannot see) and the derived indicators. An unknown technique or parameter is refused |
| `exposure.py <dir> presence.json [--fixmap msrc.json --cve X --since D]` | Takeover/bulk permissions, foreign credentials, roles (SPs and groups), long-lived certs, product presence, server builds vs fix |
| `sentinel_coverage.py <dir> [chains.json]` | Rule states live/partial/blind/disabled per chain; workspaces not in Sentinel |
| `detection_build.py <project>` | Detection drafts (`references/detections.md`): for each stage in `detections-head.json` that no live rule covers, the drafts in `data/derived/detections/`, with whether the table each reads is collected in any workspace read; writes `detections.json` and "Detection drafts for blind stages" in `technical.md`. Offline; never deploys, enables or runs a rule |
| `check_detections.py <project>` | Detection drafts: every stage not live has one; every draft carries "NOT TESTED; never deployed by the skill" word for word, is never called live, deployed or tested, is keyed on behaviour (no IP address, hash or run indicator), reads its own table, names the log source to turn on when the table is not collected; the section is the script's; Q15's act names it |
| `alert_groups.py <project>` | Q16's related alerts (`references/ir.md`): groups the alerts and incidents already read (Sentinel `SecurityIncident` and `SecurityAlert`, or the Graph security API) by a shared account object id, device or host, file hash, IP address or app id, and measures time to triage where the records keep it ("not measured" with the access that closes it where not); writes `alert-groups.json` and its section in `technical.md`. Offline; changes nothing |
| `openvex.py vex.json out.json --author … --id-base …` | Validate VEX statements and render OpenVEX v0.2.0 |
| `agent_origins.py <dir> [--days N]` | Where each AI agent identity came from: a person, a product, a platform or unknown, on a record and never on a name; what would settle the rest. People's names go in `appendix.md` only (`--names-outside <project>` checks) |
| `findings_sources.py <dir> [--since D]` | Findings the organisation's tools already hold, every rating: Secure Score, Defender for Cloud assessments, Defender XDR alerts and incidents, AuditGitHub (`AUDITGITHUB_API_URL` / `AUDITGITHUB_API_KEY`); each source saved with its status |
| `extrahop.py <dir> access \| hunt ioc.json [--since D --until D]` | Network detection and response (NDR): read-only ExtraHop REST API reads (GET, and POST only to its search endpoints). Each console set up is searched on its own: the appliance (`extrahop_*` reads) and RevealX 360 (`revealx360_*`, a token from its API credential, kept in memory only). `access`: each console's version, networks, threat collections, and what the credential can search. `hunt`: every detection in the window (paged), those naming an IOC, devices with an IOC address, and flow, DNS and HTTP records naming one when the console's records can be read; records kept in RevealX 360 (HTTP 422 on the appliance; HTTP 403 from RevealX 360 without Premium Investigation) are NOT ASSESSED (exit 4). Settings from `EXTRAHOP_*`, `REVEALX360_*` or `~/.claude/threats-it/extrahop.json` and its key file (local, never committed); an expired appliance certificate is used only when it is the pinned one (`EXTRAHOP_PIN_SHA256`), and the key is sent only after that check; RevealX 360 behind TLS inspection whose root has no key usage extension is read with only the strict profile off |
| `ndr_build.py <project>` | Network detection: writes `ndr.md` (every detection and device naming an indicator by id, every read with its status, what was not assessed and what closes it, the rest of the window) and `ndr-brief.md` (the same in plain English) from `data/derived/ndr-head.json` and the newest `data/raw/ndr-*/`; no user or device name is printed |
| `check_ndr.py <project>` | Network detection: the two documents are exactly what `ndr_build.py` writes, every figure in the brief is in `ndr.md`, the brief names its companion, no user or device name and no local reference |
| `in_scope.py <project>` | The in-scope gate: classifies every asset and indicator in `data/derived/scope.json` from its saved evidence as CONFIRMED, LISTED, NOT CONFIRMED, NOT IN SCOPE or NOT ASSESSED, and writes `scope-classified.json` and `scope.md` (each row with its source, read time, last seen and service state; what closes each NOT ASSESSED). Offline; a destination state from anything but our DNS, our proxy or the feed's own tag is refused |
| `cleartext.py ledger <project>` (also `report`, `check`, `scrub`) | Clear-text credentials (`references/clear-text.md`): `_common.save()` runs every read through it in memory and replaces each credential before the read reaches the disk, keeping object id, element path, rule, length and entropy band beside the read, never the value, a prefix or a hash. `ledger` puts the clear-text set into `scope.json`; `report` writes "Clear-text credentials found while hunting" into `technical.md`, the briefing's line and the places into `appendix.md`; `check` fails on a value in any saved read, derived file or published document, and prints none; `scrub` mends reads saved before 1.21.0 |
| `check_scope.py <project>` | The in-scope gate at build time: fails when a VEX `affected` statement, a headline figure, a YES to a gated question, a message or a sentence counts an asset or indicator that is not CONFIRMED, or when there is no ledger behind a count; refuses a hand-edited `scope-classified.json` or `scope.md` |
| `check_paths.py <project>` | Paths built from small findings: every link in evidence and confirmed, status "not exercised" unless a person's test record says otherwise, a break and a test plan per path |
| `model_build.py <project>` | Threat model: puts `model.json` together from `model-head.json` and one small file per card in `data/derived/threats/`, and writes `threat-model.md` (the cards), `threats-and-verdicts.md` (the table) and `leverage-and-coverage.md` from it; a card file that was cut off is named and nothing is left from the earlier run |
| `vendor_lookup.py <domain> <outdir>` | Vendor assessment: the passive lookups allowed against a vendor's own domain, once each (DNS, TLS certificate, home page headers, `security.txt`); no redirect followed, nothing retried; a lookup that did not answer is named and the script exits 3 |
| `tpra_build.py <project>` | Vendor assessment: puts `tpra.json` together from `tpra-head.json` and one small file per incident and per area in `data/derived/tpra/`, and writes `tpra.md`, `vendor-questions.md` and `conditions.md` from it |
| `check_tpra.py <project>` | Vendor assessment: "confirmed" needs a primary source, a reported incident alone never makes an area high, an exposure of ours needs tenant, AWS or code evidence, every rating has a finding, every AI criterion is answered from evidence or asked, and the three documents are exactly what the script wrote |
| `model_leverage.py` | Threat model: not run by hand. Used by `model_build.py` and `check_model.py` to work out, from the mitigation map, which projects resolve the most threat and instance pairs and in what order to fund them |
| `check_model.py <project>` | Threat model: every verdict rests on a check in evidence, "not assessed" otherwise; verified technique ids; examples with an archived source or none; every category covered; the last round added nothing |
| `refs_build.py <project>` | Writes `data/derived/references.json` and, into the documents, what the run's own ids mean and the Frameworks table, from the derived data and `references-head.json`. Never typed |
| `check_refs.py <project>` | Every run: the run's own ids are defined wherever they appear and use no published prefix; each framework is used, same shape, comparable or not used, with its archived source, lines and a word-for-word quote; no "based on" for a framework that was not used |
| `what_ran.py <project>` | Writes the one table of what ran into `technical.md`, from the run's own files: one row per search, where, and found something / found nothing / FAILED / NOT ASSESSED with the reason. No search, no judgement |
| `ir_build.py <project>` | Incident-response answers: puts `data/derived/ir.json` together from `ir-head.json` and one file per question in `data/derived/ir/`, adds each proof file's SHA-256 and each saved read's status and row count, and writes `ir.md` and `ir-brief.md` (the same answers in plain English, with what each means and why it matters) |
| `where.py <project> <pointer>` | Where a reader looks for one piece of evidence (the Graph or ARM call, Resource Graph, the Activity Log of a subscription, a workspace and query, a public URL and the day read), never the run's file; the builders use it, and `data/derived/places.json` describes what it cannot |
| `check_local.py <project>` | No published document names a file, folder, drive or hash of this run, the project, the repository or the skill, and nothing is left undescribed |
| `check_ir.py <project>` | Incident-response answers: every question answered once with YES, NO or NOT PROVEN; every YES and NO has proof that exists and answered; a NO on absence has a whole-scope search that came back empty; every NOT PROVEN names what it needs, who grants it and its value; no grey words; no email address or person's name; every figure in `technical.md`; every answer has what it means and why it matters; `ir.md` and `ir-brief.md` exactly what the script wrote |
| `dm_build.py <project>` | Messages for the CSIRT channel: writes `dm.md` (the lead-in, the drafts, what was posted, the evidence clocks and others' decisions for the analyst's visibility) and the section of `technical.md` behind each message, from `dm-head.json` and one file per message in `data/derived/dm/`; once one is recorded as posted, `CSIRT.md` for the CSIRT team. Never posts |
| `check_dm.py <project>` | Messages: one lead each, raising answers that exist; a flag closes "to answer", a precaution "as a precaution, in case"; no evidence clock, markdown, label, name or email address in a message; no grey word in a record; a posted lead-in's counts are its parts'; every figure in `technical.md` outside the section the build writes; `dm.md` and `CSIRT.md` exactly what the script wrote |
| `check_pair.py briefing.md technical.md [headline.json]` | Briefing figures/dates/CVEs ⊂ companion; headline values pinned; the table of what ran is there once and matches the run's files |

**A failed query is not a result.** `attack_ids.py`, `tenant_access.py`, `hunt.py`, `hunt_web.py`, `hunt_behaviour.py`, `exposure.py`, `agent_origins.py`,
`sentinel_coverage.py`, `findings_sources.py` and `extrahop.py` follow one rule: a query that did not answer is named at the end of
the output and listed in the script's summary JSON as `failed_queries`, and whatever was built on it reads
`NOT ASSESSED` or `FAILED` there, never an empty list, a zero or "false". A query that answered with nothing in it
is a real "none" and is reported as one. The exit status says which case it is:

- **Exit 0:** every query answered.
- **Exit 4: go on.** The only thing not read is one or more workspaces the signed-in reader has no access to (the
  workspace answered 401 or 403). That is normal for a reader without Log Analytics access. Each is printed as
  `NOT ASSESSED (no access): workspace <name> (HTTP 403)`, and every later script names the same workspaces again.
  Do not stop and do not ask: tell the user in one line which workspaces these are, and run the next script. In
  both documents each one is listed as "not assessed (no access)" under what could not be checked, with who can
  grant the access; it never counts toward "N workspaces searched", and nothing is "none" or clean for it.
  `extrahop.py`'s exit 4 is the same for a part of ExtraHop the credential may not read (401 or 403), records kept in
  RevealX 360 (422 on the appliance, 403 from RevealX 360 without Premium Investigation), or one console not searched: each is printed as `NOT ASSESSED: <part> (...). Closes with <the access>.`, and is "not
  assessed" in both documents, never "no network detections" or clean.
- **Exit 3: stop and ask.** Something failed that a re-run can fix or the user must decide on: no workspace at all
  is readable; the workspace list failed; a 429, a 5xx, a timeout, a cut-off or partial answer (`PARTIAL:` shows
  the rows that came, and that part is "not fully assessed"); a refused Graph or Resource Graph call; a redirect;
  an expired sign-in (`az login`). Each is printed as `FAILED: <query> in <workspace or service> (<status>)`.
  Exit 3 is not a crash: the parts that answered were written and can be used. Then:
  1. Stop before the next script. Tell the user in plain words which queries failed, where, with what status, and
     which part of the report each one covers (for example "the sign-in hunt in workspace X" or "who holds
     takeover permissions").
  2. Ask once, as a select: fix it and run that script again, or go on with those parts not assessed. Do not choose
     for them, and do not re-run the same failing query in a loop. A line ending `from tenant_access.py` repeats a
     failure the user already decided on: do not ask about it again.
  3. If they go on: that part is written "not assessed" in both documents, under what could not be checked, with
     the query, the workspace or service, and the status. It is never "none", "no hits", "not present", "no
     licence", "not onboarded" or "clean".

In every case `assess.py` copies each `failed_queries` list into the derived JSON so the fact-check can see it, and
a VEX statement that rests on anything not assessed is `under_investigation` (its `evidence` says what could not be
read, its `action_statement` and `owner` say who gets it read), never `not_affected`.

**An account that can change the tenant waits for the analyst.** `tenant_access.py` runs before the first hunt, and
before it reads anything it compares the directory roles in the signed-in token with the read-only ones (Global
Reader, Security Reader, Directory Readers and the reports and message-centre readers). With any other role
(Global Administrator, any administrator role, or one it does not know as read-only) it prints `STOP:` with the
role and exits 3, with nothing read and nothing written. Run no other script. Ask once, as a select with these two answers, and
do not choose for them:

- **"use a read-only account"**: they sign in with one (`az login`), then run `tenant_access.py` again.
- **"go ahead, recorded in the report"**: run `tenant_access.py` again with `--privileged-go-ahead`. Every request
  is still a read. `access.json` then carries `identity.roles_not_read_only` and `identity.privileged_go_ahead`,
  and both documents say, under what we are not claiming, that the run used an account holding that role on the
  analyst's go-ahead. Without a go-ahead the documents say the token held no directory role beyond read-only ones.

The check reads the token's active directory roles. It does not see Azure resource roles (Owner or Contributor on
a subscription) or a role held but not activated: never write "the account cannot change anything".

## Phases

**0 — Scaffold.** `scripts/new_project.sh <today> <slug>`. Exit 3 means the projects folder syncs to the cloud (iCloud, Dropbox, OneDrive, Google Drive), where tenant evidence must not go: nothing was created. Tell the user in plain words which folder and why, and offer `~/threat-briefs` or a folder they pick; then set it as the profile's Projects folder and run the script again. Earlier projects left in a synced folder are the user's to move: say they are there, don't move them. Read the organisation profile (leads to verify, not facts)
and `references/pitfalls.md`.

**1 — Intake and archive.** Archive every source raw into `data/raw/` with `fetch_source.sh`. Refused → API route or
two independent verbatim extractions, matching values only, into `data/curated/<name>.json` with provenance. Follow
the source's own links to primary research (vendor advisory, CVE record, the researcher who saw exploitation) and
archive those too. Tell the user what the source is and any immediate red flags.

**2 — Extract.** Write the project's `scripts/extract.py` to pull from the archived text: every CVE, product (count
products, not vendors), IOC (IPs, prefixes, ASNs, domains, hashes, user agents, app IDs, owner tenants, file/task
names), each attack narrative with dates, and the source's own action lists. Match quotes by regex and fail when one
is missing. Output `data/derived/facts.json`. Check day/date claims with `cal`.

**3 — Verify against primary sources.** `kev.py` for every CVE (on the day — KEV changes daily and overrides "not
exploited" claims); `msrc.py` for Microsoft CVEs and the release window around the source date; NVD/CVE record/vendor
advisories for the rest; Microsoft Learn quotes for every product-behaviour claim (`data/curated/learn-quotes.json`,
with `ms.date`). Build the corrections table (source says | verified | evidence) and list what the source missed.
Re-derive every count from raw data.

**4 — Attack chains.** For each attack: flow diagram + stage table + exposure/gap lines, exactly as
`references/attack-chains.md` (the Spring4Shell diagram is the format reference). Verify every ATT&CK ID with
`attack_ids.py`; an ID it lists as missing or renumbered is not cited: correct it and run again. Mark the source's mappings vs this report's. Add each chain's "who can do this now" table
(section 5: a person alone against a person with AI help, per stage, and what still stands in the way) -- an
assessment, never a claim that AI was used unless a source says so. Close with "what the chains have in common".
The organisation's own security testing (AuditGitHub and its scanners, anything under "Own security tooling" in
the profile) is never a chain, an indicator or a finding: `references/tenant-assessment.md`.

**5 — Organisation assessment (read-only).** After each script follow "A failed query is not a result" above: exit 4
names workspaces with no access and the run goes on; exit 3 stops and asks before the next one (a `STOP:` line about the account's role has its own two answers, above). Follow `references/tenant-assessment.md`: `tenant_access.py` →
`ioc.json` → `hunt.py` (+ `hunt_web.py` for web-borne threats; + `hunt_behaviour.py` when a chain calls for a behaviour hunt; + phase 5e, ExtraHop, unless `--no-ndr`) → `presence.json` + `exposure.py` (with the MSRC fix map for any exploited Windows CVE) →
`chains.json` + `sentinel_coverage.py` (+ a detection draft for every stage it leaves blind, partial, disabled or none, `references/detections.md`; and, when Sentinel is readable, the window's `SecurityIncident` and `SecurityAlert` saved for Q16's alert groups) → targeted follow-ups (a project `scripts/tenant/collect.py` for anything the
standard scripts do not reach, such as runtime versions or web-server logs). Copy outputs to
`data/raw/tenant-<date>/`; after any follow-up re-run the whole snapshot. Derive `data/derived/<org>.json` with a
project `scripts/assess.py`. Report progress to the user as findings land (IOC verdict first, then exposure, then
detection coverage). **Behaviour hunts** (`references/behaviours.md`): when a chain from phase 4 has a stage a technique there covers, add the technique to `ioc.json` under `behaviours`, with its parameters from the archived sources, and run `hunt_behaviour.py`. A `STOP AND VERIFY` finding is a real indicator until a person rules it out: stop and tell the user, as the non-negotiables say, with the finding, its servers by id and its `rows_query`; the person reads the rows in the tenant and says which it is, and that answer (by role, with the date) is what confirms a server or rules the finding out. An `ASK THE OWNER` finding is one question for the application's owner the same day, top of the list first; until answered it is told as open, counts in nothing and is never told as clean, and the owner's "no" makes it a real indicator. `SEEN BEFORE` is not "the application's own". The threat's marker, credential dumping or a named file before `window_start` is a real indicator as well: tell the user, and a person reads the rows; when they are the attack, move `window_start` earlier than them and run the snapshot again, and when the person rules them out, record that and leave the window where it is. A clean result is never written as clean: the summary's `limits` say what the hunt cannot see, and a host with no worker telemetry is not assessed. Its derived indicators each name the findings they came from: the ones from a finding a person confirmed or an owner denied go into `ioc.json`, never one the owner called the application's own, and the whole snapshot is run again.

**5b — Finding chains.** Follow `references/finding-chains.md`: run `findings_sources.py`, then inventory every finding the run can read, whatever
its rating (low, informational and accepted risks included; a tool's or a dropped report's finding is a lead
until this run confirms it), work out which ones connect into a path from a real starting point to an incident,
and give each path its diagram, its "who can do this now" table, its cheapest break and its test plan. Every path
is "not exercised": this skill never runs one. In a threat-feed run, limit it to what this threat's chains touch.
Write `data/derived/paths.json`; `check_paths.py` must pass. In a `chains` run, and whenever the threat names an AI
system, agent, plugin, skill or MCP server, also follow `references/ai-systems.md`: inventory the organisation's AI
systems (`exposure.py` with `templates/presence-ai.json`), what each can reach, what it reads that outsiders can
write, and what it can do with nobody approving. Never prompt one, and never plant content for one to read.

**5c — Threat model.** Follow `references/threat-model.md`. When the subject is AI agents or includes agent identities, run `agent_origins.py` first (`references/ai-systems.md`, section 1a) and give every count of agents by origin, never as one number. In a `model <subject>` run this is the run: find the
subject's instances in the environment (a name match alone is not presence), list every threat in rounds until a
round adds none (every threat id is `TM` and a number), merge duplicates, verify each technique id with `attack_ids.py` and each real-world example
against an archived source (none → "no verified example"), then settle each card's dependencies read-only in the
tenant, the AWS account and the code. Verdicts are Susceptible, Not susceptible or Not assessed, from evidence
only. In a threat-feed run this phase runs unless `--no-model` was given, and a project holds one model. Without
`--model`, the subject is the product the feed is mainly about, modelled only when phase 5 confirmed it present;
not present, or presence not assessed, means not modelled, with why. With `--model <subject>` the model is of that
subject and no other: find its instances as in a `model` run, and a subject not found gets a generic model with no
verdict. Every other product the feed names gets a line in S12: "present, not modelled in this run" or "not
present, not modelled", with the command that models it (`/threats-it model <product>`).
Write `data/derived/model-head.json` and one small file per card in `data/derived/threats/`,
one card per answer, never the whole model at once; `model_build.py` then writes `model.json` and
`threat-model.md`, and `check_model.py` must pass. A model with an instance also gets its mitigation map
(`data/derived/mitigation-map/`, section 7 of that reference): every mitigation of every card mapped to a
deployable project, as resolves (naming the dependency it breaks), reduces or detects; the scripts then write
Where to start (in `threat-model.md`), Mitigation leverage (in `leverage-and-coverage.md`) and `leverage-appendix.md`, and no figure in them is typed. A run that
stopped goes on from the cards on disk. **Beliefs put to the test** (section 8 of that reference): at the start, with any
other question, ask once as a multi-select which beliefs about the subject the model should answer (three or four
that people commonly hold, their own always possible); after the cards are settled, write one small file per belief in
`data/derived/beliefs/` with the model's answer (supported, not supported, partly, cannot say) and the cards it rests
on, and `model_build.py` writes `what-the-model-revealed.md` for readers who are not technical. No pick means no such
document, said in one line. Never bend a card to fit a belief. Never test
a threat, and never publish the model anywhere without the ask in that reference.

**5d — Third-party risk assessment.** In every threat-feed run unless `--no-tpra` was given, of the vendor settled
at the start; in a `--tpra <vendor>` run with no feed it is the run. One vendor per project: every other vendor the
feed names is listed in S13 with `/threats-it --tpra <vendor>`. Follow `references/tpra.md`. Settle the vendor's domains; archive the owner's links as leads and search for more; look
for the vendor read-only in the tenant, the AWS account and the code (a name match alone is not presence); make
the passive lookups with `vendor_lookup.py` and nothing beyond them. Grade each incident Confirmed (a primary
source: the vendor, a regulator, a breach notice) or Reported, not confirmed. Rate the seven areas High, Medium,
Low or Not assessed, each on its findings, with the conditions that would lower it and the questions public
evidence could not settle. Unless `--no-ai` was given, settle whether the vendor's solution uses AI and, when it
does or `--ai` says so, answer every AI criterion from evidence or as a question for the vendor, in the eighth
area (`references/tpra-ai.md`). Write `data/derived/tpra-head.json` and one small file per incident and per area in
`data/derived/tpra/`, one item per answer, never the whole report at once; `tpra_build.py` then writes
`tpra.json`, `tpra.md`, `vendor-questions.md` and `conditions.md`, and `check_tpra.py` must pass (the AI answers
go one per criterion in `data/derived/tpra/ai/`). A run that
stopped goes on from the files on disk. Never scan or test anything of the vendor's, never send the questions to
the vendor, never say whether to use the vendor, and never publish without the ask in that reference.

**5e — Network detection (ExtraHop).** In every threat-feed run unless `--no-ndr` was given; in a `--ndr` run it is the run (the `ndr` step). Follow `references/ndr.md`: `extrahop.py data/raw/ndr-<date> access`, then `extrahop.py data/raw/ndr-<date> hunt ioc.json` over the hunt's window. Not set up (exit 2, "NOT SET UP"): say so in one line and go on; the table of what ran shows it as not assessed, and the documents say network detection was not searched. Then write `data/derived/ndr-head.json`; the build writes `ndr.md` and `ndr-brief.md` and `check_ndr.py` holds them to the evidence. What ExtraHop holds is a finding of this run like any other: an indicator it names is reported in `technical.md` and the incident-response answers, by detection and device id. With `--no-ndr`, every place its result would be says "skipped (`--no-ndr`)".

**5f — The in-scope gate.** In every run that counts an asset or indicator. Follow `references/in-scope.md`. For every host, server, device, account or indicator the run would count as affected, exposed, vulnerable, contacted or compromised, the project's assess script writes `data/derived/scope.json` from saved reads: the inventory that holds it, the version as read (never from its name), last seen, power, and the service running or listening within 7 days of the read; for an indicator, whether the connection completed and its state from our own DNS or proxy logs or the feed's own tag; for an identity, credential, grant or cloud object (`"kind": "identity"`), the directory read, the record that ties it to the threat (the vendor's own list or an id match, never a name, tag or role), and its state (enabled, or its credential valid), with `exposed_then` for what was exposed inside the window, stated and never counted as live. A check that could not be read says what closes it. Read-only: the reads in the reference's table, never a connection to an indicator or a lookup of it. The build runs `in_scope.py` (each item CONFIRMED, LISTED, NOT CONFIRMED, NOT IN SCOPE or NOT ASSESSED, and `scope.md`) and `check_scope.py`. Only CONFIRMED items are counted, and they are what VEX `affected` statements (`assets`), headline figures (`counts`), YES answers to gated questions (`assets`, `identities`, `indicators`; Q7 secrets exposed lists `exposed_then`) and messages list; every other item is told under its class. Tell the user the counts by class and what closes the NOT ASSESSED.

**5g — Clear-text credentials.** In every run that reads configuration or logs (a feed run, `model`, `refresh`, `--ir`), with no flag. Follow `references/clear-text.md`. Every read saved through `_common.save()` (a project collector saves through it, or calls `cleartext.Scan` first) is classified in memory as it is saved: a credential is replaced before the read reaches the disk, and only object id, element path, rule, length and entropy band are kept beside it. Never print, save, hash or keep a prefix of a value; never query a log for header values (logging is settled from the logging setting); never use, test or validate what is found. A finding needs a pattern and a place; a name hint alone, or bodies logged, needs owner confirmation, never critical; a reference to a vault is not clear text. The build puts the clear-text set into the ledger (`cleartext.py ledger`), the gate classifies it (CONFIRMED: a pattern at a place this run read, still there at a read within 7 days), `cleartext.py report` writes "Clear-text credentials found while hunting" into `technical.md`, the line in the briefing's "Should you be concerned?" and the places into `appendix.md`, and `cleartext.py check` fails the build on a value in any saved read, derived file or published document. Add the clear-text question to the incident-response answers (`extra`, `"gate": "clear-text"`, `clear_text`) and one precaution message per area of ownership (`clear_text`). The word is "readable in clear text", never exposed or compromised; it is never in the threat's VEX, answers or exposure counts. The organisation's own testing tools stay excluded as before (`data/curated/clear-text-own-tooling.json`). Finding one does not stop the run; a sign one was used is a real indicator, and stops it as the non-negotiables say. A project with reads saved before 1.21.0: `cleartext.py scrub <project>` first, and tell the user when a scrubbed read is in the project's git history. Tell the user the counts by class (readable in clear text, needs owner confirmation), never a value.

**6 — VEX.** One statement per product × item, following `references/vex.md`; write `data/derived/vex.json` from
the assess script; `openvex.py` renders and validates it.

**7 — Reports.** Write `briefing.md` and `technical.md` together from the derived JSON
(`references/report-standard.md`), generate `appendix.md` with `scripts/appendix.py`, generate
`data/derived/headline.json`, then `./scripts/build.sh` (OpenVEX → identifiers and frameworks → table of what ran →
pair check → `check_refs.py` → the IR answers → `check_local.py` → PDFs). Before the build, in every kind of run: `scripts/fetch_frameworks.sh`
archives the framework sources, and `data/derived/references-head.json` says how the report relates to each
(`references/frameworks.md`: the four relations, the wording rules, the usual rows per kind of run). `technical.md`
carries the two marker lines from that file under S0; the briefing carries the generated id and method lines. With
tenant evidence or an ATT&CK check in `data/`, put these two lines in `technical.md` under S0, with nothing between
them; `what_ran.py` writes the one table of what ran there on every build, and it is never typed or edited by hand:

    <!-- what ran: written by what_ran.py from the run's files, do not edit -->
    <!-- end of what ran -->

Read the PDFs back to check tables and diagrams render.

**7b — Incident-response answers.** In every threat-feed run unless `--no-ir` was given; in a `--ir <project>` run it is the run, on that project's evidence, after any read-only follow-up the answers need (a project `scripts/tenant/` script, and the behaviour hunts the project's chains call for when its newest tenant folder holds no `behaviour-summary.json`, `references/behaviours.md`; new figures go into `technical.md` first, and the pair is rebuilt). Follow `references/ir.md`. Answer every question in `references/ir-questions.json` from the derived data and saved reads, one small file per question in `data/derived/ir/`, with `data/derived/ir-head.json` (subject, as of, window, scope, whose names stay in the appendix, evidence clocks). YES and NO each carry proof that re-runs; a NO rests on a whole-scope search that came back empty or on a measured fact; anything else is NOT PROVEN with what it needs, who grants it, why and its value. Paste-ready queries are keyed on object ids, never names. Each answer also carries `means` and `matters` in plain English, and the head a `brief` cover (what happened, how our systems connect to it, words used) for `ir-brief.md`; a table the answers need (who, what access, on what, before and after) comes from a derived file, never typed. When Q16 lists alerts or incidents, write `data/derived/alert-groups-head.json` naming the reads behind them: `alert_groups.py` groups them by what they share and measures time to triage, and each group is one lead under Q16 (and one flag message in 7c, its `group`), never one per alert. Q15's act names the detection drafts when there are any. The build runs `alert_groups.py`, `detection_build.py`, `ir_build.py`, `check_ir.py` and `check_detections.py` and renders `dist/ir.pdf` and `dist/ir-brief.pdf`. Tell the user the answer line (YES, NO, NOT PROVEN counts) and the act-now items.

**7c — Messages for the CSIRT channel.** In every threat-feed run unless `--no-ir` or `--no-dm` was given, and in a `--ir <project>` run unless `--no-dm`. Follow `references/dm.md`. From the answers, pick the leads a team other than ours must act on (an open alert on the accounts involved, a change in the window nobody has explained, a credential to rotate, an exposure still open, post-incident hygiene) and write one small file per message in `data/derived/dm/`, with `data/derived/dm-head.json` (title, the subject as the lead-in says it, channel, as of). Each message: area, kind, the draft in the analyst's form, the answers it raises, the record behind it (every figure in `technical.md`), and a limit wherever its wording goes beyond the record. Never a message about evidence clocks. The build runs `dm_build.py` and `check_dm.py` and renders `dist/dm.pdf` (and `dist/CSIRT.pdf` once something is posted). Tell the user how many drafts, by area, and give the lead-in. Never post: when the analyst says what they posted, record it word for word in `data/curated/dm-sent.json` and rebuild.

**8 — Independent fact-check.** Fresh `general-purpose` agent with the prompt in `references/fact-check.md`. Tell
the user the severity counts and top issues; fix all of them (re-query for scope problems), rebuild, and run a second
pass if the first found high-severity scope errors.

**9 — Deliver.** Commit locally (baseline commit before any restructure; conventional message). Reply to the user:
IOC verdict, what must happen now, what changed after fact-check, file paths. With any workspace or part not
assessed, the verdict line is scoped ("in the workspaces searched") and names what was not assessed; it never reads as clean for the whole organisation. If asked, draft the covering email per
`references/email.md` with its factual pass. Update the organisation profile with anything newly learned about the
environment.

## Done means
- Raw evidence archived with hashes; every figure traceable; `check_pair.py` passes.
- Each attack has a diagram, a verified-ATT&CK stage table, organisation telemetry/result and rule state.
- IOC verdict states exactly which tables, windows and workspaces were searched, and what could not be.
- When a chain calls for a behaviour hunt: `hunt_behaviour.py` ran, each of its queries is in the table of what ran (one that failed or could not run is never "found nothing"), every `STOP AND VERIFY` finding was put to the user as a real indicator with its `rows_query`, every `ASK THE OWNER` finding is told as an open question with who can answer it, no server is called compromised without a person's recorded answer, and no document calls a server clean on an empty result or on an unanswered finding.
- The technical companion holds the one table of what ran, written by `what_ran.py`: every search with where it ran
  and its result, and nothing failed or not assessed reads as found nothing.
- The hunt ran on an account whose token held only read-only directory roles, or the analyst's go-ahead is stated
  in both documents.
- Every failed query and every workspace with no access (`failed_queries` in any script's output) is in both
  documents as "not assessed", with its workspace or service and status; nothing it covers is reported as none or
  clean, and no VEX statement resting on it is `not_affected`.
- Paths built from small findings pass `check_paths.py`; each is marked not exercised and has a break and a test plan.
- A threat model passes `check_model.py`: every verdict names its evidence, everything else reads not assessed, and
  its last round added nothing.
- A vendor assessment passes `check_tpra.py`: every rating rests on a finding in evidence, an unconfirmed incident
  keeps its label, and the three documents are the script's.
- `check_refs.py` passes: every id the run made up is defined where it appears, and every framework is named with
  its relation (used, same shape, comparable, not used), its archived source and its lines. Nothing is "based on" a
  framework that was only compared.
- VEX validates; OpenVEX written; briefing VEX table matches it.
- `check_scope.py` passes: every asset and indicator counted anywhere is CONFIRMED in the ledger, each with its saved
  evidence, and `scope.md` lists the rest under their class with what closes each NOT ASSESSED.
- `cleartext.py check` passes: no saved read, derived file or published document holds a credential value; every
  place readable in clear text is in "Clear-text credentials found while hunting" (CRITICAL only when CONFIRMED), the
  briefing's line, the clear-text answer and a precaution message, and in no count of the threat's.
- Unless `--no-ir`: `check_ir.py` passes; every YES and NO in `ir.md` has proof that re-runs, every NOT PROVEN names
  what it needs and who grants it, and its figures are the companion's.
- Every attack stage whose standing detection is blind, partial, disabled or none has a detection draft, and
  `check_detections.py` passes: each NOT TESTED, never deployed by the skill, keyed on behaviour, with the log source
  to turn on where its table is not collected; Q15's act names them.
- With related alerts open: `alert_groups.py` grouped them, each group is one lead under Q16 and one message, and time
  to triage is measured or says "not measured" with the access that closes it.
- Unless `--no-ir` or `--no-dm`: `check_dm.py` passes; every message raises an answer, carries its record and is in
  the analyst's form; no evidence clock is a message; nothing was posted by the run.
- Unless `--no-ndr`: ExtraHop was searched and `check_ndr.py` passes, or "not set up" is recorded and both documents say network detection was not searched.
- Markdown and PDFs for briefing, technical companion and appendix (and `ir.md`, `ir-brief.md`, `ndr.md`, `ndr-brief.md`) in `dist/`.
- Fact-check findings applied; commit made; the user told what is time-sensitive (retention clocks, KEV deadlines).
