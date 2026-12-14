# Behaviour hunts (`hunt_behaviour.py`)

An indicator hunt asks whether the attacker's address, hash or file name is in our logs. A behaviour hunt asks
whether something of ours did what the attack does. Indicators change by the hour and the published ones are always
somebody else's; what the attack has to do on the server changes far less. A behaviour hunt is one technique among
several a run uses to positively identify an attack (owner, 2026-12-13: "at least as one of many tactics and
techniques to be used to positively identify"), never the only one, and its empty result is never "clean" on its
own.

Read-only like every other hunt: Log Analytics queries, each saved with its status. "A failed query is not a result"
holds here as everywhere (exit 3 stops and asks, exit 4 names the workspaces with no access and goes on).

**The script never says compromised. A person does.** A program started under a web server looks the same in the
logs whether a release added it or an intruder did. Three designs that tried to tell them apart were built and
broken in review: a release's new helper read as a compromise, request text passed into an application's own
command read as the attack's marker, and a payload three levels under the application's own programs read as
nothing. So the hunt does what hunters do by hand: it stacks what ran under the web server, compares it with before
the attack began, ties it to the threat where the feed allows, and writes one sorted list of findings. The top of
the list is for a person to read in the tenant today; the rest are questions for the application's owner.

## When it runs

- **A threat-feed run**, in phase 5 after `hunt.py` and `hunt_web.py`, when a chain from phase 4 has a stage that a
  technique in the table below covers. The analyst adds the technique to `ioc.json` and runs
  `hunt_behaviour.py data/raw/tenant-<date> ioc.json`.
- **`/threats-it --ir <project>`**, before the answers are written, when the project's chains call for a technique
  and its newest tenant folder holds no `behaviour-summary.json`. It is one of the read-only follow-ups that close
  gaps: new figures go into `technical.md` first, and the pair is rebuilt.
- **`refresh <project>`**, with the rest of the snapshot.
- There is no flag. A run whose chains call for none does not run it and says nothing about it. A run whose chains
  call for one and that could not run it says so under what could not be checked.

## Techniques

| Id | Hunts for | Run it when a chain has | Tables |
|---|---|---|---|
| `web-server-shell` | A web server's worker process starts a shell | Exploit Public-Facing Application (T1190) against an application IIS serves, or Web Shell (T1505.003) | `DeviceProcessEvents`, `DeviceFileEvents`, `DeviceNetworkEvents`, `W3CIISLog` |

A new technique is a new entry in `hunt_behaviour.py`, a section here, and its cases in
`tests/test-threats-it-behaviours.sh`. An unknown technique or parameter is refused by name, never ignored.

## Asking for one: `ioc.json`

```json
"window_start": "2026-12-05",
"behaviours": {"web-server-shell": {
  "workers": ["w3wp.exe"],
  "request_regex": ["/windows/winsxs/[^?]*aspnet_webadmin"],
  "artefact_regex": ["\\\\windows\\\\temp\\\\o_[a-z0-9]{6}\\.txt$"],
  "command_markers": ["NEMESIIS", "echo RCE:"]}}
```

- The technique's name alone (`{}`) runs it on its defaults. Every parameter is optional and comes from the feed's
  archived sources, like every other value in `ioc.json`: never from memory, never from this page's example.
- `workers`: the file name of the web server's worker process. Never also a program the worker starts: that program
  is already followed, and naming it counts what it starts twice.
- `request_regex`: the request the attack sends, as the IIS log holds it. `artefact_regex`: files the sources say it
  writes. Both are RE2 (KQL `matches regex`), matched without regard to case. IIS logs the decoded path with spaces
  as `+`; non-ASCII characters can arrive decoded, percent-encoded or replaced, so key a pattern on its ASCII parts.
- `command_markers`: strings the sources saw in command lines.
- **All three put a finding at the top of the list, so each must be the threat's own.** A request pattern any
  scanner's request matches (dots in a path, a long URL), a file pattern a common tool writes, or a marker like
  `whoami` sends a person to read rows that are the application's own. When the sources give nothing that specific,
  leave the key out: the hunt still runs. A marker's absence proves nothing: tooling changes.
- `window_start` (the existing key): earlier than the earliest attack anyone has reported, not the day of the first
  report. It is what "before" means below, and attacks are often older than their first report. When unsure, go
  earlier: an earlier date only asks more questions, while a later one lets the attack's own first days count as
  "before". Without it nothing can be compared: every finding reads "not compared". The hunt looks back 90 days
  before it.

## `web-server-shell`: a web server's worker process starts a shell

The log shows they tried. What ran under the worker shows they got in. Each step is one or more saved reads
(`behaviour_<technique>_<workspace>_<read>.json`), and the findings are in `behaviour_<technique>_findings.json`.
Every read is a stack: a count per program, per file folder or per address, worked out inside the query. **No
process command line is read out of the tenant**: the kinds of command are counted where the logs are.

| Step | Question it answers | How | Reads |
|---|---|---|---|
| Tried | Did the attack's request reach a server of ours? | The feed's request shape in the IIS log, by server and site, with how many addresses sent it. The status code decides nothing: an error can mean the code ran, and a 200 can mean it did not | `request_shape` |
| Got in | Did a worker start something that is not a compile? | Every program with the worker as parent **or grandparent**, stacked by server, app pool and chain (grandparent, parent, program, and the folder the program ran from). Compilers and crash handlers are left out when they run from where Windows keeps them. A shell hanging off the compiler (`w3wp.exe` > `vbc.exe` > `cmd.exe`) is found. Two more levels are followed by process id **and** creation time, under any program the worker started inside the look-back, before the window or in it | `worker_chains`, `worker_deep` |
| Before | Did this site do that before the attack? | The same stack before the window, per server and app pool, with how often each chain ran and how often with each kind of command | `worker_baseline` |
| Earlier | Did it begin before the window we chose? | The threat's marker or credential dumping in a program the worker started directly or through one other program, or a file the feed names written by the worker or a program it started, **before** `window_start` | `worker_baseline`, `worker_files` |
| Which site | Which application was hit? | The app pool, from `-ap "<name>"` on the worker's own command line (taken inside the query). Workers of one app pool on one server are one site, across recycles | `worker_chains` |
| Which account | Whose rights did it run with? | The worker's account by SID, never by name: an app pool identity (`S-1-5-82-...`), a service account, SYSTEM, or a domain or local account. A program under the worker with a different SID means the identity changed | `worker_chains` |
| What next | What did they do after the first command? | Each command counted by kind: discovery, PowerShell with its policy bypassed or its window hidden, download, encoded or in-memory code, new account, credential dumping (a registry hive saved, LSASS dumped by name, a credential dumper), access to keys and configuration (ASP.NET machine keys, a configuration file read out), persistence (task, service, Run key), MSBuild, a web script written from a shell, cleared logs; and the first time each kind ran | `worker_chains`, `worker_deep` |
| Files | What was left behind? | Web scripts, `web.config`, programs and scripts, memory dumps, archives, and whatever the feed names, written by the worker or by a program up to three levels under it (the compile folder is left out only for the worker and the compilers), stacked by folder and writer, with the file names that are new. A web shell still works after the patch | `worker_files`, `tree_files` |
| Network | Where did it reach out to? | Public connections by programs up to three levels under the worker, each address set against the addresses that program reached before the window; and public addresses the worker itself first reached inside the window. The addresses, and the hosts of URLs in commands, of what is new or not compared are the derived indicators | `tree_network`, `worker_own_network` |
| Sender | Who sent it? | The requests in flight on that server **the first time each new thing ran** (a new program, or a kind of command that program never ran before). A request that takes seconds to compile has one logged time, to the second, so every request whose logged time is within its own duration (and 2 seconds of clock slack) of that moment is a candidate. A request of the threat's shape is listed; the others are only counted. The sender is the candidate of the threat's shape; failing that, the only candidate, told as probable and never as certain; otherwise it is not identified, and with no IIS log in the workspace it is not assessed. Then every IIS server that address reached. The log is in UTC | `request_origin`, `origin_elsewhere` |
| Script or person | Is someone at the keyboard? | Gaps between the first runs of each new thing on one site: all inside a second is automated; a gap of 1 to 30 minutes is hands-on. A lead, never proof | worked out from the above |

### The findings

One finding is one thing a person can decide: a program chain, a folder of written files, or a program's
connections, rolled up across every server where it looks the same (30 servers of a farm running the same new
program are one finding with 30 servers). Each has a `tier`, its `kinds` of evidence, `what` was seen, what it was
compared with, a `check` (what to read or whom to ask, and the innocent reading to rule out), and a `rows_query`:
the query that reads the rows, command lines included, in the tenant. That query puts the rows that made the
finding first, each with why (`Why`); every other row of the chain follows, none is hidden. For a request at first
run it reads the minute either side of that run, and its first line says so. Each server of a
finding carries the first time of each kind (`firsts`), and a finding says where the same chain is in another
finding (`elsewhere`): a program that is a `STOP AND VERIFY` on one server and a question for the owner on 29
others is probably a release. The list is sorted: the tier, then the most attacker-like kind, then the fewest
servers (what one server does and the farm does not comes first), then the earliest.

**Compared with before.** A program is compared when its server has a baseline and the worker is its parent or
grandparent. It is compared with its own site: the same app pool on the same server. What another app pool on
that server ran proves nothing about this one. It is *established* when the same chain, from the same folder, first
ran on that site at least 7 days before the window: a chain that first ran in the last days before `window_start`
may be the attack itself, on a window chosen too late. A server has a baseline when `window_start` is given, its worker logs start at least 7 days before it (a
weekly job shows in 7 days), and `tree_coverage` and `worker_baseline` answered in full. A program deeper than a
grandchild is never compared: nothing ties an earlier run of the same programs to the worker.

| Tier | A finding is here when | What a person does |
|---|---|---|
| `STOP AND VERIFY` | It holds evidence tied to the threat (below) | Reads the rows in the tenant now, and decides |
| `ASK THE OWNER` | It is new, or could not be compared: a program that is not established, a kind of command an established program never ran before, anything on a server with no baseline or deeper than a grandchild, files under names that writer never wrote into that folder before, connections by a program that is not established there, addresses an established program never reached before the window, public addresses the worker itself first reached in the window | Asks the application's owner the one question in `check` |
| `SEEN BEFORE` | An established program doing only what it did before the window; its connections to addresses it also reached before the window; files rewritten under names that writer wrote there before | Nothing today. It is not proof the program is the application's own, and the owner's answer is still needed before a server is called not compromised |

Evidence tied to the threat, and the innocent reading the person rules out:

| Kind | When | Rule out |
|---|---|---|
| `marker` | A command holds a string the feed says the threat's tooling writes | Request text passed into one of the application's own commands, such as a URL or a title in a helper's arguments. A scanner's request can put the string there |
| `named file` | A file the feed names was written in the window | An application or tool of ours that writes files of that name |
| `credential dumping` | A command saved the SAM, SYSTEM or SECURITY hive, dumped LSASS by name, or ran a credential dumper | A security or diagnostics tool the application runs itself; request text passed into one of the application's own commands, such as a title or a search word in a helper's arguments |
| `request at first run` | A request of the threat's shape was in flight the first time a compared program ran, or first ran a kind of command | A release, inside the window or in the days before it, whose program first ran as a scanner's request woke the site; request text passed into a helper's arguments |

- **`STOP AND VERIFY` is a real indicator until a person rules it out.** Stop and tell the user plainly, with the
  finding, its servers by id and its `rows_query`; preserve the rows; do not remediate (the skill's
  non-negotiables). The person reads the command or the file event and says which it is. Their "this is the attack"
  is what confirms a server; their "ruled out" is recorded with the role that answered (never a name), the date and
  the reason. When they report back, the record is their answer, never the command line they read. A hands-on
  pattern on the site raises the urgency; it is a lead, never proof of a person.
- **`ASK THE OWNER` is asked the same day, top of the list first**, one question per finding. The owner's "no" makes
  it a real indicator: stop, as above. Their "yes" is recorded the same way. Until answered it is told as open,
  counts in nothing, and is never told as clean.
- **`SEEN BEFORE` is not "the application's own".** An intruder who runs a program the application already ran,
  from the same folder, with the same kind of command, lands here. So does one who was there before the window.
- **The Earlier step finding something is a real indicator too**, and it can mean `window_start` is too late. Stop
  and tell the user; a person reads the rows. When they are the attack, move `window_start` earlier than them and
  run the whole snapshot again. When the person rules them out (a file pattern a tool of ours matches, request text
  in a helper's arguments), record that and leave the window where it is: a pattern that always matches would
  otherwise move it for ever.
- Compiles alone (`vbc.exe`, `csc.exe`, `cvtres.exe`, with their `conhost.exe`), run from where Windows keeps them,
  are what ASP.NET does when it first serves a page, after a deployment and after a recycle. They make no finding.
  A program with one of those names in any other folder is not a compile, and is in the list.
- **POST then GET** is what every web form does. It is context on an address already tied to the attack (the Sender
  step gives the methods that address used on each server), never a search of its own.

### What it cannot see

`behaviour-summary.json` carries the first four under `limits`, and both documents say the ones that apply:

- **A clean result does not clear a server.** A payload can run inside the worker and start nothing (reading the
  ASP.NET machine keys through reflection, loading an assembly in memory). The Tried step and the worker's own new
  connections are the only steps that touch it.
- **A device with no worker telemetry was not looked at.** `coverage` lists the devices whose worker process events
  the workspaces hold; an IIS host in the inventory and not in that list is NOT ASSESSED, with the onboarding that
  closes it.
- **A process started through WMI, a service or a scheduled task is not under the worker.** Persistence is found as
  the command that created it, not as what ran later.
- **Programs are followed four levels under the worker, files and connections three, and only the first two levels
  are compared with before.**
- **The kinds of command are patterns, and a command none of them knows has no kind** (`dir`, `copy`, `type`, a
  renamed tool). Under an established program such a command is `SEEN BEFORE`; under a new one the program itself
  is the finding.
- **The baseline is by program name and folder, never by hash.** A program replaced in place reads as the same
  program. Each finding lists the hashes seen, for the person who reads it.
- **The sender is the proxy's address** when the server sits behind a load balancer or WAF: an address that is not
  a public one is flagged, and the real sender is in the proxy's own log.
- **"Hands-on" is a lead to escalate, never proof of a person.** A timer leaves minute gaps too.
- **A new web script the worker itself writes, with no process started, is a file finding only**: nothing else ties
  it to a request. Under a new name it is a question for the owner; written over a file of the same name it is
  `SEEN BEFORE`, as a changed `web.config` is: the logs do not say what changed.
- **A connection to an address reached before the window does not stand out.** For a program under the worker it
  is `SEEN BEFORE`; for the worker itself it is not listed at all. An application that calls a cloud service
  reaches new addresses every week: that is one question for its owner, not one per address.
- **Only some kinds of file are read**: web scripts, `web.config`, programs and scripts, memory dumps, archives and
  what the feed names. A text file, a web shell under an extension mapped in `web.config`, and a deleted file are
  not. A content site that writes new pages asks one question per folder; those sort after every command finding.
- **Applications that share one app pool are one site**, and are compared with each other: the worker serves a
  pool, and the logs do not say which application in it started a program. On a server that runs everything in
  `DefaultAppPool`, one application's history still makes another's first command read `SEEN BEFORE`.
- **A site whose app pool could not be read** (blank) is compared with what ran on that server under a blank app
  pool, and with nothing else.
- **Only public addresses are read.** A connection to a private address, such as movement to another server inside
  the network, is not in this hunt.
- **An LSASS dump that names the process by its number** (`comsvcs.dll, MiniDump 664`, `procdump -ma 664`) is
  counted as access to secrets, a question for the owner, not as credential dumping.
- **The host of a URL is taken from the first URL in a command, and never from a URL that holds an `@`**: a URL can
  carry a user name and a password, and no part of one is kept.
- **A request in flight for more than half an hour is not matched to what it started**, and the app pool is blank
  when the worker's own start is older than the look-back.
- **A row is a chain on a site, not a process**, so an application that starts thousands of processes is one row.
  A read of chains returns at most 20,000 rows, those with the marker or credential dumping first and then the
  earliest; the files the worker wrote 20,000, programs and archives cut first; the baseline at most 50,000; every
  other read 5,000. Past that the read is partial and says so, and a
  cut baseline means no server is compared. The text of every first-phase query is kept (`query_text`): a person
  can run it in the tenant for one server at a time.
- **The sender is looked up for at most 5,000 first runs**, 500 to a query: one first run of every chain before a
  second of any, so a release spread over a farm does not crowd out one program on one server. Past that the Sender
  step is partial, and a finding whose first run was not looked up says so.

### Reading the results into the documents

- **Counts go through the in-scope gate** (`references/in-scope.md`). A server counts as exploited or compromised
  only when it is CONFIRMED in the ledger, and for this hunt that takes a person's recorded reading of a
  `STOP AND VERIFY` finding, or an owner's recorded "no". The finding is the evidence; the ledger is the count.
- **Incident-response answers** (`references/ir.md`):

| Result | Answer it supports | And never |
|---|---|---|
| Tried: found something, with a request pattern that is the threat's own | Q3, the attack was run against us: YES, with the read as proof | A YES from a pattern any scanner matches; a NO to Q4 because every status was an error |
| A `STOP AND VERIFY` finding a person read and confirmed, or an `ASK THE OWNER` finding its owner denied | Q4, compromised: YES, each server by id, with the evidence and who confirmed it by role | A YES on the script's word alone |
| A `STOP AND VERIFY` or `ASK THE OWNER` finding nobody has answered | Q4: NOT PROVEN, and what settles it is named: the rows to read, or the owner to ask | A YES; a NO; "nothing found" |
| Earlier: found something | Q4: NOT PROVEN until read, as above; and the window is moved earlier and the hunt run again | A date for when it began from this run |
| Credential dumping, or access to keys and configuration, on a confirmed server | Q7, secrets exposed: the ASP.NET machine keys of that server, its local accounts | "The keys are safe" on a confirmed server with no such command: the keys can be read with no process started |
| A new account, task, service, web script or `web.config` change on a confirmed server | Q11, a way back in: YES | A NO to Q11 while the machine keys of a compromised server are not replaced: a stolen key outlives the patch |
| The identity changed under the worker; a worker that runs as SYSTEM or a domain account | Q10, got further: evidence toward it, with what the account can reach | A YES to Q10 from discovery commands alone |
| Derived indicators | Q9, once added to `ioc.json` and hunted in every workspace | A count of them before the in-scope gate has their connection state |
| `coverage` against the inventory | Q15, would we see it again: NO for each host with no worker telemetry | |

- **A NO on absence needs the whole scope.** Q3 is NO only when the Tried step ran in every workspace that holds
  `W3CIISLog`, the IIS logs of every IIS host in the inventory are collected for the whole window, and nothing came
  back. Q4 is NO only when, on top of that, every IIS host is in `coverage` for the whole window, every
  `STOP AND VERIFY` finding was read and ruled out, and every `ASK THE OWNER` and `SEEN BEFORE` finding has its
  owner's recorded answer that it is the application's own; and when the sources say the attack can run inside the
  worker, Q4 cannot be NO unless Q3 is. Anything less is NOT PROVEN, with the log, the onboarding, the rows or the
  owner's answer that would settle it.
- **Derived indicators go back into the hunt.** They are in `behaviour_<technique>_indicators.json`: the public
  addresses reached, and the hosts of URLs in commands and connections (the host and port, never a path: a path can
  be a secret), from every finding that is not `SEEN BEFORE`, each with the findings it came from. A `SEEN BEFORE`
  finding lists its own addresses, for the owner's answer. An indicator is as good as its finding: add to
  `ioc.json` (`unconfirmed_ips`, `domains`) the ones from a finding a person confirmed or an owner denied, and those
  of a question nobody can answer soon; never one the owner called the application's own. Then run the whole
  snapshot again so every figure comes from one run. The script does not search for them itself, and nothing is
  ever connected to.
- **No command line is read, so none is in a file or a document.** A command line can carry a password in more
  forms than any rule knows. A document says the kind of command, the program and its folder, the server by id and
  the time, and gives the finding's `rows_query`: the person reads the command where it lives, in the tenant. If a
  follow-up read does bring command lines back, `cleartext.py` replaces each before the read is saved
  (`references/clear-text.md`). No script can tell a command line pasted into a document from prose: the person who
  read it writes down what it was, and the fact-check reads the documents for one. Device and account names stay in
  the appendix.
- **The table of what ran** lists every behaviour query by workspace. One that could not run (the workspace has no
  such table, or the step it follows failed) reads NOT ASSESSED with its reason; the text of every first-phase query
  is in `behaviour-summary.json` under `query_text`, for whoever can run it. A follow-up with nothing to follow,
  because the step before it answered in full and held nothing, reads "found nothing" with that reason.

### Example: CVE-2026-142748 (NemesIIS)

What the write-ups published between 2026-12-09 and 2026-12-12 agreed on, read 2026-12-13. A run takes its values
from its own archived sources: these will age, and the strings first.

| Parameter | Value | Seen by |
|---|---|---|
| `window_start` | Earlier than 2026-12-08, the patch day and the first recorded attempts: no source says when exploitation began | watchTowr, SRA (citing GreyNoise) |
| `request_regex` | `/windows/winsxs/[^?]*aspnet_webadmin` (the stock page the public exploit compiles). The paths also carried multi-dot segments (`/.../`) and the injected source `shared+sub+new`; on their own those match other scanners too, so they are context, not the pattern | watchTowr, Huntress, SRA, Field Effect |
| `artefact_regex` | `\\windows\\temp\\o_[a-z0-9]{6}\.txt$` (command output; lowercase `o_`) | Huntress, watchTowr, SRA |
| `command_markers` | `NEMESIIS`, `echo RCE:` | Huntress, SRA, Field Effect |

What those sources add that the hunt's reading must keep: the shell was seen as a child of `vbc.exe`, not only of
`w3wp.exe` (SRA); `MSBuild.exe` under the worker led to ransomware (Unit 42, Huntress); the machine keys were read
with no child process (watchTowr, Field Effect) and must be replaced on every server of a farm after a compromise;
request paths ran 250 to 298 characters, often with no user agent (Huntress); web shells were not only `.aspx` and
`.ashx` (a `.q7x` extension mapped in `web.config`, Field Effect citing SOCRadar).
