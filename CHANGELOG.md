# Changelog

## 1.24.2 -- 2026-12-15
A fault the Vite project's fact-check found after its rebuild on 1.24.1 (Rob: "Refresh it now").

- **An ExtraHop search from before 1.23.1 still names the kinds it did not search.** 1.23.1 had `extrahop.py`
  record the indicator kinds the search does not take (web request terms, network numbers) in its summary, and
  `ndr_build.py` read them only from there. A summary written before 1.23.1 has no such field, so a rebuild named
  none, and the documents read as if the feed's 5 request terms had been searched. `ndr_build.py` now takes them
  from the project's `data/derived/ioc.json` when that file holds exactly what the search counted, and stops the
  build when it is missing or does not match, rather than let a kind read as searched.

## 1.24.1 -- 2026-12-15
Two faults the Vite project's rebuild on 1.24.0 found in 1.23.1 and 1.24.0 (Rob: "go").

- **The Q1 to Q17 line is in every document that names one.** 1.23.1 made the incident-response questions an id
  scheme, and `check_refs.py` then wanted its line in `ir.md`, `ir-brief.md`, `dm.md` and `CSIRT.md`, which nothing
  wrote: a run that keeps references could not build. `ir_build.py` and `dm_build.py` now write it, from
  `refs_build.py`, so it is the same line.
- **Repositories where the classifier looked are not a clear-text count.** 1.24.0 made "repositories" a noun the
  sentence check counts, so "the files in 15 repositories: 0 readable in clear text" read as 15 credentials. A
  repository in a clear-text sentence is where it looked, and is not counted.

## 1.24.0 -- 2026-12-15
The Vite run's fact-check found the in-scope gate could never mark a repository's lockfile CONFIRMED: the 2026-12-10
rule wants an asset seen within 7 days with its service running or listening, and a lockfile has nothing that runs.
Rob chose a class of its own for it: "New 'code' class".

- **A repository can be affected in code.** An asset with `"component": "code"` is CONFIRMED when the repository was
  read and its lockfile at the default branch head (`"how": "lockfile"`), read within 7 days of the run's read time,
  holds an affected release. An archived repository is LISTED, NOT CONFIRMED; a fixed release is NOT IN SCOPE; no
  lockfile is NOT ASSESSED, closed by the owner reading the installed version or committing one.
- **It is counted apart, and never called exposed.** Its rows are kind `code`; a set that mixes code with other items
  is refused. `check_scope.py` holds a count of repositories or lockfiles to the code count, and refuses one called
  exposed, exploited, compromised, contacted or at risk: the words for it are affected, vulnerable, unfixed or
  unpatched. Whether the code runs is a separate asset, on the machine where it runs. `scope.md` lists code in its
  own table (`references/in-scope.md`).

## 1.23.1 -- 2026-12-15
Rob: "fix for 1.23.1". The faults the Vite run's fact-check (2026-12-14) and the Rancher Desktop model run
(2026-12-15) found in the skill itself.

- **ExtraHop: no figure adds the two consoles.** The appliance and RevealX 360 can report the same sensor's traffic,
  so a total of the two could count some detections twice. `ndr_build.py` now gives every figure per console (the
  verdict, the headings, "none of the N detections", the untriaged counts and what to do), and says none is added.
- **ExtraHop: terms it does not search are named as not searched.** `ioc.json` lists such as `web_terms` (request
  paths and user agents) and `asns` were counted in the feed line as if searched. `extrahop.py` records them
  (`terms_not_searched`), and both documents name them as not searched, in section 1 and section 3 of `ndr.md`.
- **Clear text: a password inside a URL.** `scheme://user:<password>@host` in a configuration value or a log is now a
  `connection-string` finding (on a command line it stays `command-line`). The logged-header rule now covers the
  `access_key` and `token_id` headers.
- **Incident response: why a NOT PROVEN was not settled.** A need can be `licence` (a product option not confirmed as
  held), and `elsewhere` covers another console's records. `check_ir.py` refuses `rights` for ExtraHop's 422 (records
  kept in RevealX 360) or Premium Investigation. A NO to "Is it contained on our side?", "Is it contained at the
  source?" or "Would we detect it if it happened again?" is the finding (`no_is_finding`), and the brief says so,
  never "we searched everywhere it could be and found nothing".
- **References.** A card that cites a CVE only in its text now counts as carrying it ("CVE: 1 id on 1 threat", not
  "1 ids on 0 threats"). The incident-response questions get the line that says Q1 to Q17 are the skill's own
  numbering. The NVD row of the Frameworks table no longer cites a Log4Shell sample: `fetch_frameworks.sh` asks the
  NVD API for one record and names no CVE.
- **OpenVEX author.** `build.sh` takes the author from `VEX_AUTHOR`, `THREATS_IT_ORG` or the profile's "Organisation
  name" line, and `openvex.py` refuses a placeholder ("Your Organisation Information Security", `<Org>`) instead of
  publishing it.
- **Threat model.** "Where to start" said "Removes, proven" for susceptible pairs, which are conditions in place, not
  proof. It now reads "Removes, of the susceptible pairs".

## 1.23.0 -- 2026-12-14
Rob, reviewing the "Plan for the hit that gets through" text (the self-sealing SOC: every alert investigated within
minutes, related alerts correlated, verdicts on evidence, containment within policy, each verdict tuning detection):
"Are you adding the 2 worth adding?" Two of its five points were already how the skill works (verdicts rest on
evidence; answers can be checked). Only the correlation and the detection feedback fit a read-only, evidence-first
skill. Containment (disabling accounts, revoking tokens, isolating hosts) and round-the-clock, alert-by-alert triage
were left out on purpose: the skill reads, never changes, and runs when asked.

- **Related alerts are one lead (Q16).** `alert_groups.py` groups the alerts and incidents already read (Sentinel
  `SecurityIncident` and `SecurityAlert`, or the Graph security API) by a shared account object id, device id or host,
  file hash, IP address or app id, so a spray, an odd app sign-in and a new process on one server read as one group.
  Each group is one numbered lead under Q16 in `ir.md` (with its query keyed on incident numbers and alert ids), one
  line in `ir-brief.md`, and one flag message in `dm.md` (`group`), never one per alert. It measures time to triage,
  from creation to the first owner or status change, where the records keep it (Sentinel), and says "not measured",
  with the access that closes it, where they do not (Graph keeps only the last update). `check_ir.py` refuses a
  hand-edited grouping and a Q16 that disagrees with it; `check_dm.py` refuses a Q16 flag with no group, two messages
  for one group and an untriaged group with none. `ir_build.py` gives Q16 its act when it has none.
- **Every blind stage gets a detection draft.** `detection_build.py` writes "Detection drafts for blind stages" in the
  technical companion: for each attack-chain stage whose standing detection is blind, partial, disabled or none, a
  KQL draft keyed on the behaviour, with its table, whether any workspace read collects it (and the log source to turn
  on first when not), its ATT&CK technique and the label "NOT TESTED; never deployed by the skill". Q15's act names
  them. `check_detections.py` fails the build on a stage with no draft, a draft without the label, one called live,
  deployed or tested, one keyed on an IP address, hash or indicator, and a table nobody collects with no log source
  named (`references/detections.md`). The skill never creates, enables or changes a rule.
- **Fix: "--" prints as typed in the PDFs.** `pdf_build.py` read Markdown with pandoc's smart typography on, so every
  `--` outside a code span printed as an en dash: a run's `technical.pdf` showed `example-app–0000006` for
  the revision `example-app--0000006`, and `--host` as `–host`, in ids and commands a reader copies. Smart
  typography is off (`-smart`); quotes and "..." print as typed too. The PDF test builds a page with both and reads
  them back.

## 1.22.0 -- 2026-12-13
Rob, with an incident responder's public checklist for CVE-2026-142748 (NemesIIS): "reverse engineer this to be added
to this skill to be able to the threat hunt at least as one of many tactics and techniques to be used to positively
identify". The hunt searched for an attacker's addresses, hashes and file names. Nothing looked for what the attack
has to do on the server, which changes far less than its indicators do.

- `hunt_behaviour.py` runs behaviour hunts, asked for in `ioc.json` under `behaviours` when an attack chain calls for
  one (`references/behaviours.md`). The first technique is `web-server-shell`, a web server's worker process starting
  a shell. It looks for the feed's request shape in the IIS log; what a worker (`w3wp.exe`) started as parent or
  grandparent and two levels further, compiles left out; the app pool and the account by SID; the kinds of command
  run; files written and public connections made under the worker; the requests in flight the first time each new
  thing ran, and every IIS server that sender reached; and whether the gaps between the first runs of each new
  thing look automated or hands-on.
- The checklist was a lead, checked against the published research before anything was built on it. Where the
  research went further, the research was followed. The shell was seen hanging off the compiler (`w3wp.exe` >
  `vbc.exe` > `cmd.exe`), so the worker is matched as parent or grandparent. A request that takes seconds to compile
  is not in the log at "the same second" as the shell, so every request in flight is a candidate and the sender is
  named only when one has the threat's shape or is the only one. "POST then GET" is what every web form does, so it
  is context on an address already tied to the attack and never a search of its own.
- The script never says compromised: a person does. It writes one sorted list of findings, rolled up across
  servers. `STOP AND VERIFY` holds evidence tied to the threat (a marker the feed names, a file the feed names,
  credential dumping, the threat's request in flight at a first run), each with the innocent reading to rule out and
  the query that reads its rows in the tenant. `ASK THE OWNER` holds what is new or could not be compared, as one
  question each. `SEEN BEFORE` holds what an established program did before the window too, and is never called
  the application's own. A site is compared with itself, the same app pool on the same server, never with another
  app pool on that server. Three designs that had the script decide came first, and review broke all three: a
  release's new helper read as a compromise, request text in an application's own command read as the attack's
  marker, and a payload three levels down read as nothing. Review of the fourth found evidence it still dropped or
  cleared on its own (an established program's connections, a new web script in a folder already written to, one
  application's history clearing another's); each is a finding now. What the hunt does not read at all is listed
  under "What it cannot see".
- It works the way hunters stack by hand, inside the query: a row is a chain of programs on a site with its counts,
  never a process, so an application that starts thousands of processes is one row. The first build read a row per
  process and stopped at "partial" on a simulated estate of 30 servers.
- A clean result is never called clean. Some of these attacks start no process at all (the machine keys were read
  from inside the worker), a server with no process logs was not looked at, and a step that could not run reads NOT
  ASSESSED with its query text kept for whoever can run it.
- No command line is read out of the tenant: the kinds of command are counted where the logs are. A command line can
  carry a password in more forms than any rule knows (review put 30 realistic ones through a pattern rule and 20
  reached the disk). For any other read that does bring one back, `cleartext.py` now replaces every string under a
  command-line column of a log read with `[command line: N chars; not saved]`, and `cleartext.py check` fails on a
  saved read or derived file that holds one. A password its `command-line` rule recognises there (`net user <name>
  <password>`, `sqlcmd -P`, `curl -u`, a password in a URL) is a clear-text finding of its own, told as typed on a
  command line, not stored; a switch only named for a credential (`-ClientSecret`, `--token`) is a name hint for
  its owner to confirm.
- `/threats-it --ir <project>` runs the hunt first for an earlier project whose chains call for it. There is no new
  flag.
- Every query was parsed and type-checked with Microsoft's Kusto parser against the Log Analytics table schemas as
  documented on 2026-12-13, and every regular expression in them compiled with an RE2 engine. None has run against
  a live tenant yet: the first live run is the proof.

## 1.21.3 -- 2026-12-11
Rob: "fix the clear-text briefing line still says idle gateways' logging settings \"send one into a log\"".

- The briefing's clear-text line said the logging settings "send one into a log as plain text", and the technical
  companion said such a setting "sends a credential-bearing header to a log". A setting only says what to record: it
  writes a credential when a call carries one, and a gateway that served no call wrote nothing. Both now say the
  setting is set to write one whenever a call carries one, and that no log was read, so whether one was written is
  not known. The first live run's 26 settings included 8 on two gateways that served no request in the week and
  whose logs held no gateway record in 90 days.
- A test holds both documents to "set to write" and fails on "sends one into a log".

## 1.21.2 -- 2026-12-11
Five faults the first live run of 1.21.1 met in its own build, and the installer's line, which did not say the version
it replaced. Rob picked "Publish, then fix": 1.21.0 and 1.21.1 went out first, these follow.

- An `api` proof whose saved read names no url (the read was a description, such as one Activity Log call per
  subscription) printed "GET None" in `ir.md` and `ir-brief.md`. `ir_build.py` now stops and says to give the proof
  its method and url, or to make it a query proof with its text.
- The in-scope gate refused a part of the clear-text set in a clear-text sentence ("6 are values stored in plain
  text, on 5 instances"), because only the whole set's count was allowed. A part the ledger gives is now allowed:
  the CONFIRMED places by rule, by kind of place and by direction (request, response), and how many resources and
  objects each part is on. A part the ledger does not give (an owner's share) still fails.
- Beside a first cell that counts ("Readable in clear text", "Affected hosts"), every number of the row was its
  count, so a messages table's record cell failed on "91 days" and "7 days". Only a value cell (six words or fewer,
  past any parenthesis) is the first cell's count now; a longer cell is prose and is read as prose.
- A row whose first cell is a threat title ("TM20 Misuse of a stolen key ...") made the row's numbers counts of
  stolen keys and called the row's instance names stolen. A cell that opens with one of the run's own labels (TM20,
  P1, CT-004) names an item: it counts nothing and calls nothing. A count's name that starts like a label ("V2
  instances exposed") is still a count.
- `refs_build.py` took an instance whose id is its resource's own name ("gwprdapi001") for a numbering of the run's,
  and wrote "Each instance has a label, gwprdapi001. 'gwprdapi' stands for None". An id the instance's name
  contains is the organisation's naming: no id line, no prefix to define.
- The installer's line now says the version before and after ("Installed /threats-it 1.21.1 -> 1.21.2"; "none"
  before a first install), as every install and update must. Installed from a clone with uncommitted changes, it
  says the copy is work in progress under that number, not the release: 1.21.1 was installed twice that way before
  it was committed, and the build named it 1.21.1 both times. `install.ps1` does the same.

## 1.21.1 -- 2026-12-11
The clear-text classifier, run on a real project's saved reads before its first live use, called two kinds of
non-credential a credential. Both are fixed, with tests that a real one is still found.

- A public certificate or public key is not a credential. Microsoft Graph returns a service principal's
  `keyCredentials[].key` (the public certificate, over 1,000 characters of base64), and it was counted as a
  high-entropy key. A base64 value is now decoded in memory and set aside when it has the shape of a certificate or a
  public key; a private key with no PEM armour (PKCS#1, PKCS#8, PKCS#12, EC, encrypted) is still found. Nothing decoded
  is kept.
- A query or script that names a password is not a connection string. A detection rule's
  `| extend password = extract(...)` was counted as a password in a connection string. A connection string's value is
  now one word: a value with whitespace or a call is code. `Server=...;Password=...;` is still found.
- A key that opens with a slash was taken for a path and never looked at (base64's alphabet has `/`, so about one key
  in 64 opens with one). A value of one base64-shaped token of 32 or more characters is now a key's shape; a URL, a
  resource id and a path are still not.
- A reference was read as a key. APIM names the named value it makes for a logger's or a backend's credential
  `{{Logger-Credentials--<24 hex>}}`, and the 44 characters inside the braces have a key's spread. A token inside a
  `{{...}}` or `@Microsoft.KeyVault(...)` reference is no longer looked at; the test now uses APIM's own shape.
- Logging is one place per direction, not one per header: a direction's header list is one setting, so a diagnostic
  that logs eleven credential headers both ways was eleven findings per direction and is now one. A response carries
  a credential only in `Set-Cookie`; another credential-named header logged on a response (`Authorization` going back
  to the caller) is the new owner rule `logged-response-header`, NOT ASSESSED until its owner confirms responses carry
  one, never critical without that proof.
- A scheme word before a reference (`Bearer {{token}}`, `Basic @(...)`) and references joined by punctuation
  (`{{user}}:{{password}}`) were read as literals under a credential header's name. They are references. A cache
  entry's key (`cache-store-value key=`) and a rate limit's `counter-key` are names, not credentials.
- A key in a URL's query string (`https://...azurewebsites.net/api/x?code=...`, `&key=`, `?access_token=`) was never
  looked at, because a URL is not a key's shape. A query parameter named for a credential whose value has a key's
  shape is now found as high-entropy, in a setting and in a policy (`set-backend-service base-url`, `set-url`).
- `references/clear-text.md` names a limit it did not: a random key with no digit (about one in 250 of 32
  characters) is not found by its shape. A digit stays required, so a long camelCase name is never called a key.
- A read saved under the kind `"resource graph"` (with a space, as `agent_origins.py` and many project scripts write
  it) or `"arm (reduced: ...)"` was classified as a log, so only the strong patterns applied. Kinds are now read as
  scripts write them: both are configuration.
- The briefing's line said "88 credentials are readable in clear text" as if each were a place, and called every one
  "stored". The independent fact-check of the first live run found two patterns matched in one element (88 items at
  87 places) and logging settings told as stored values. The line now reads "88 critical findings of passwords and
  keys readable in clear text", then how many are values stored as plain text and how many are logging settings that
  send one into a log ("the setting holds no value, and no log was read"), then the places they sit at; the technical
  section gives the same split. A logging item in the section's list reads "set to log ...: what it logs is readable
  in clear text where the log goes, and the setting holds no value itself", and the gate's reason for it says the
  same, never "whether it still works was not tested" (a setting has nothing to test). The ones that need their owner
  are "items", not "places": several can share one place. What closes a clear-text credential now says replace it at
  its issuer first, then put the new one in the vault. A ledger with no threat (only what a run found while reading)
  no longer prints an empty "Threat: ." in `scope.md`.
- An owner item said "message bodies logged" for a credential-named response header, and every logging item's
  closing line asked whether "it is a credential". Each owner rule now says what it is and what its owner settles:
  whether the bodies, or the responses' header, carry a credential, from the API's own design, never by querying the
  log for one.
- A match in a policy was named by the last tag written before it, so a key inside the default XML comment was
  `base[2]` and a header check's value `value[1]`. A match inside a comment is now named as in the comment
  (`comment[1] before <policies> > set-header[@name='Authorization']/value[1]`), and a `<value>` by the element that
  holds it (`check-header[@name='X-Partner']/value`).

## 1.21.0 -- 2026-12-11
Clear-text credentials are part of every run (owner, 2026-12-11). The rule, in the owner's words:

> A credential readable in clear text is a CRITICAL finding whether or not the threat being hunted calls it out. It
> is reported as its own finding, never folded into the threat's exposure counts, and never called critical without
> proof.

- `cleartext.py`, new: every read saved through `_common.save()` is classified in memory as it is saved. A credential
  is replaced by a marker before the read reaches the disk; beside the read (`clear-text/<name>.clear-text.json`) only
  its object id, element path, rule, length and entropy band are kept. Never the value, a prefix, a suffix or a hash
  of it, and nothing of it is printed (a save line says how many). Graph's password-credential `hint` (its first
  characters) is replaced too.
- A finding needs a pattern and a place. Pattern rules: connection strings (`AccountKey=`, `SharedAccessKey=`,
  `Password=`), SAS (`sig=`), JWT, private-key PEM blocks, known key prefixes, Basic and Bearer literals, and
  high-entropy base64 or hex of 32 or more characters where credentials are kept; in a log row, the strong patterns
  only. A name hint alone (key, secret, password, token) is NEEDS OWNER CONFIRMATION, never critical. A reference to a
  vault or secret store (`{{named-value}}`, `@Microsoft.KeyVault(...)`) is not clear text.
- Logging of credentials (an Authorization or API-key header logged unmasked, bodies logged) is settled from the
  logging setting; no log is queried for header values. Nothing found is used, tested or validated: each finding says
  "readable in clear text at <place>; whether it still works was not tested".
- The in-scope gate has a `clear-text` set with its own checks: found (its place read in this run and a pattern rule
  matched) and still there (a read within 7 days). CONFIRMED is both; gone at a later read is NOT IN SCOPE, only in an
  older read LISTED, NOT CONFIRMED, a name hint or bodies logged NOT ASSESSED (needs owner confirmation). An item
  holding a value, a hash, or an object id where `scope.md` would publish it is refused.
- `check_scope.py` accepts the set and refuses it in a VEX statement, in the threat's answers and exposure counts and
  in a message's assets. The word is "readable in clear text": a sentence that calls one exposed or compromised fails,
  and a count of the set is never an identity's exposed count. A run with incident-response answers answers the
  clear-text question (`"gate": "clear-text"`, `clear_text`); every CONFIRMED one is in a precaution message.
- The build: `cleartext.py ledger` before the gate; `cleartext.py report` writes "Clear-text credentials found while
  hunting" into `technical.md`, the line in the briefing's "Should you be concerned?" and the places by object id into
  `appendix.md`; `cleartext.py check` fails the build on a value in any saved read, derived file or published
  document, before anything goes to `dist/`. `cleartext.py scrub` mends reads saved before 1.21.0 and says when one is
  in the project's git history.
- Finding one does not stop the run; a sign one was used does, as any real indicator. The organisation's own testing
  tools stay excluded as before (`data/curated/clear-text-own-tooling.json`, counted as NOT IN SCOPE).
- `references/clear-text.md`, new; the command (phase 5g, the tool table, a non-negotiable, Done means), the in-scope,
  incident-response, messages, report-standard, tenant-assessment and fact-check references, the help, the README and
  the overview say so; `test-threats-it-clear-text.sh` tests the never-save rule and the gate set.

## 1.20.0 -- 2026-12-11
Every run opens with its version, and what a build writes records it (owner, 2026-12-11: every skill keeps its
version and informs of it: help, README, the first line of each run, an update before and after, and what it builds).
- The command: the first line of every run starts with `/threats-it X.Y.Z`, read from the installed `VERSION`
  (`version unknown` when it cannot be read, never a guess); a feed run's line of what was chosen names it first.
- `update` says the version before and after.
- `templates/build.sh` prints the version on its first line. A project made earlier prints it once its
  `scripts/build.sh` is copied from the template; the PDFs and `dist/openvex.json` below need no copy, because the
  build runs those scripts from the installed folder.
- `openvex.py` writes `"tooling": "threats-it X.Y.Z"` (an OpenVEX v0.2.0 document field) into `dist/openvex.json`;
  `--tooling` names another tool for a skill that borrows the script, so its file does not claim to be threats-it's.
- `pdf_build.py` sets each PDF's Creator to `threats-it X.Y.Z`. The portrait-only fallback (no weasyprint module,
  or `THREATS_IT_PDF=portrait`) is pandoc's own engine and does not.
- The help, the README and the overview say so; `test-threats-it-help.sh` checks the command, the build line, the
  OpenVEX `tooling` and, when weasyprint is there, a PDF's Creator.

## 1.19.1 -- 2026-12-11
The help, the README and the overview give the version and say what 1.15.1 to 1.19.0 changed (owner, 2026-12-11: "Add
the current version number into the help, update the help with all of the changes, and the README.md too").
- `/threats-it help` opens with the version, that `/threats-it update` checks for a newer one, and where each
  release's changes are listed. The README and the overview give the same line at the top.
- The in-scope bullet adds the kernel rule (a listening port read on that machine) and the client rule (the program
  started). New bullets: accounts and credentials count the same way (a directory read and a record tying them to
  the threat, never a name, tag or role; enabled or holding a valid credential; exposed then stated, never counted),
  and what the build refuses, with `dist/openvex.json` written only once every check has passed, the sentence check
  a backstop, and that a project made before 1.19.0 is held to it once its `scripts/build.sh` is copied from the
  template.
- New bullet: every document is also a PDF, portrait where its tables fit, Letter landscape or 11x17 landscape where
  one does not, never a cut-off column; Windows paths print as written (1.15.1, 1.15.2, 1.18.1).
- "What it chose" names the CSIRT messages, as the command does; the ExtraHop bullet says RevealX 360 opens its
  connection records only with Premium Investigation (1.18.0).
- README and overview: `scope.md` lists identities, `dist/openvex.json` is written last, the README's opening says
  only what is live and in scope is counted, and the overview's "What it will not do" names accounts and
  credentials.
- New `test-threats-it-help.sh`: the help, the README and the overview carry the version in `VERSION` and the same
  table and bullets, and the newest CHANGELOG entry is that version.
- Fixed: `test-install.sh` (and the folder and model tests) read a script's output with a here-string, not
  `printf | grep -q`. Under `pipefail`, `grep -q` stops at its first match and `printf` died of SIGPIPE (exit 141)
  on Linux, failing a check whose output was right, more often the longer the CHANGELOG the installer prints (in a
  Linux container, 142 of 1000 runs with 1.19.0's CHANGELOG, 494 of 1000 with this one's; none with a here-string).

## 1.19.0 -- 2026-12-11

The in-scope gate (owner, 2026-12-10: "/threats-it has reported assets and indicators that are not alive: hosts not
running the service, names that are parked. Reporting what does not exist makes the analyst stop trusting the tool.").
No asset or indicator counts in a finding, a headline, a VEX statement, an incident-response answer or a message
unless it passed both checks, with the evidence saved.

- **The two checks** (`references/in-scope.md`). In scope: in an inventory the run read (Defender devices, Resource
  Graph, Arc, vCenter, the directory, the vendor's own record) and on the product and version the threat names, with
  the version read, never inferred from a name, an OS label or an image. Tested live: last seen within 7 days of the
  read (owner's pick), not powered off or decommissioned, and the service running or listening within those 7 days;
  for a kernel or OS flaw reached over the network, a listening port read per machine (owner's pick), not the running
  kernel alone. An indicator: the connection completed, not only attempted, inside the window, and the destination's
  state from passive sources only (our DNS logs, our proxy logs, the feed's own tag). Nothing of an indicator's is
  contacted or resolved.
- **Four classes**, worked out from the evidence and never typed: CONFIRMED (the only ones counted), LISTED, NOT
  CONFIRMED (in an inventory, but stale, the service not shown running, or a connection only attempted or failed),
  NOT IN SCOPE (powered off, decommissioned, a version that is not affected, a destination parked, sinkholed or
  expired), NOT ASSESSED (a check not read, with what closes it).
- **`data/derived/scope.json`**, the ledger the project's assess script writes from saved reads: each item with its
  inventory, version, last seen, power and service (or connection and destination), each check naming its source,
  saved read and read time, or what closes it.
- **New `in_scope.py`** classifies the ledger offline and writes `data/derived/scope-classified.json` and `scope.md`
  (each row with its source, read time, last seen and service state; counts by set and class; what closes each NOT
  ASSESSED). It refuses a ledger with a check whose saved read is not on disk, a destination state from anything but
  `dns`, `proxy` or `feed`, a last-seen window other than 7 days without its reason, or a check not read with
  nothing to close it.
- **New `check_scope.py`**, run by every build: fails when a VEX `affected` statement lists an asset that is not
  CONFIRMED (or lists none), a headline figure that counts assets or indicators is not the ledger's count (`counts`),
  a YES to a gated question lists none or one that is not CONFIRMED, a message lists one that is not CONFIRMED, or a
  sentence counts hosts, servers, devices, addresses or indicators as affected, exposed, vulnerable, unfixed,
  contacted or compromised with a number the ledger does not confirm and no class named; also when the classified
  ledger or `scope.md` was edited by hand, and when a count has no ledger behind it.
- **Identities, credentials, grants and cloud objects** (owner, 2026-12-11), `"kind": "identity"`: in scope when
  the directory object was read and a record ties it to the threat (the vendor's own list, or an app, credential or
  resource id match; never a name, tag or role); live when enabled, or holding a valid credential for something that
  signs in with its own secret, at a read within 7 days. Disabled is LISTED, NOT CONFIRMED; expired, revoked, no
  credential, deleted or never created is NOT IN SCOPE. **Exposed then** (`exposed_then`, inside the window) is
  stated and never counted as live.
- `status` on a check is the gate's marker only (`not read`, `absent`, and on the inventory `decommissioned` or
  `deleted`, which now carry their evidence); a system's own status stored there is refused by name.
- `ir-questions.json`: Q2 exposed, Q3 exploited, Q4 compromised, Q10 spread and Q11 persistence are gated on assets
  (and identities), Q9 on indicators, and Q7 secrets exposed and Q8 secrets used on what was exposed then.
- **After an independent review** (2026-12-11), the classifier refuses: a `component` or `reach` not written exactly
  so, an item that widens what counts as running (a `local` item under a `network` kernel threat), a service shown
  running with no time it ran, a time after its own read or a read after `as_of`, a window of dates alone, a last-seen
  window longer than 7 days, and an identity with no `type`. Client software counts only once its program started.
- `check_scope.py` reads counts in bold, code, with a plus, as number words, after their noun, in tables and across
  hard-wrapped lines; holds each count to the kind its noun names (hosts to assets, accounts to identities), clause by
  clause; reads exploited, impacted, leaked, breached and stolen; allows "of N" only with a CONFIRMED numerator and
  the exposed-then count only for identities called exposed alone; refuses a label of an item not CONFIRMED called
  affected; reads every published document but the vendor assessment's, the VEX `hosts` beside `assets` and each
  statement's text, gates the head's `extra` questions, checks every list a YES carries and an item listed twice; no
  longer refuses "Windows 11 devices", "Of the 7 hosts we read, 1 is affected" or "aren't affected".
- The build writes `dist/openvex.json` only after every check has passed.
- The build classifies the ledger after the project's own steps, runs `check_scope.py` before `check_local.py`, and
  renders `dist/scope.pdf`. Phase 5f in the command; fact-check item 17; the VEX, IR, DM, NDR and report-standard
  references say only CONFIRMED items count.
- New `test-threats-it-in-scope.sh`: a dead host, a stale host, an installed-not-running service, a version from a
  name, a host in no inventory, a fixed version, a network kernel flaw with only the running kernel, a failed
  connection, an attempted connection, a parked indicator, a destination not read, a revoked credential, a service
  principal with no credential, a disabled account, a stale state read, an identity tied only by a tag and one a record
  shows is not the threat's: none is counted, and each place that tries to count one fails the build. A system's own
  status in a check's `status`, a decommissioned record with no evidence, and exposed then outside the window are
  refused. The README, overview and command say so.

## 1.18.1 -- 2026-12-10

Windows paths print as written in the PDFs.

- `pdf_build.py` reads Markdown with pandoc's `raw_tex` extension off. With it on, a backslash word such as `\inetpub`
  was taken for a LaTeX command and dropped, so `C:\inetpub\wwwroot\web.config` lost two folders in the PDF while the
  Markdown was right (seen in an IIS assessment, 2026-12-10). The PDF is built from HTML, where raw LaTeX never
  printed, so nothing else changes.
- `test-threats-it-pdf-landscape.sh` checks the setting always, and renders two Windows paths when pandoc is
  installed; the layout check now reads the input format from `pdf_build.py` instead of repeating it.

## 1.18.0 -- 2026-12-10

RevealX 360, ExtraHop's cloud console, searched beside the appliance (owner, 2026-12-10: "Noted that the /threats-it
needs RevealX360 API access. Added the credential information", then "Search both consoles").

- **Two consoles.** `extrahop.py` searches each ExtraHop console that is set up: the appliance (`extrahop_*` reads,
  `extrahop-access.json`, `extrahop-summary.json`, unchanged) and RevealX 360 (`revealx360_*`, `revealx360-access.json`,
  `revealx360-summary.json`). Each numbers its own detections, so each is searched and reported on its own. A console
  with none of its settings is not mentioned; one with some is "not set up" with what is missing, and the other runs.
- **RevealX 360 settings:** `REVEALX360_API_ENDPOINT` (the tenant's API host or its `/oauth2/token` URL),
  `REVEALX360_ID` and `REVEALX360_SECRET`, from the environment or the key file `extrahop.json` names
  (`revealx360_url`, `revealx360_ca_file` may be in `extrahop.json`). The credential is exchanged for a bearer token
  (OAuth client credentials), kept in memory only and renewed before it lapses; no saved read carries the ID, the
  secret, the Basic header or the token. A refused credential (400, 401, 403 at the token) leaves RevealX 360 not
  searched (exit 4); a token request that fails otherwise is FAILED (exit 3).
- **Records.** RevealX 360 opens its records resource only with Premium Investigation (ExtraHop, RevealX 360 REST API
  Guide, Records) and answers 403 "The specified path is invalid." otherwise. That, and the appliance's 422, are NOT
  ASSESSED, and now close with Premium Investigation or a person searching Records in the RevealX 360 console. 1.17.0
  said they closed with RevealX 360 API access; a real RevealX 360 credential showed that is not enough.
- **TLS inspection.** Where a TLS-inspecting proxy re-signs the RevealX 360 API with a root certificate that has no
  key usage extension, Python 3.13+ refuses it under its strict X.509 profile. Then, and only then, and only for
  RevealX 360, the connection is made again with the strict profile off: the chain and the name are still checked,
  any other fault still refuses, and every saved read says so. `test-threats-it-tls.sh` allows that one line.
- `ndr_build.py` reports each console: its reads, each detection and device with its console, records per console,
  the rest of the window per console and both together (not de-duplicated); the verdict and the brief give the count
  per console. With one console the documents read as before. `check_ndr.py` checks names from both consoles'
  reads; `what_ran.py` gives RevealX 360 its own rows.
- New `test-threats-it-revealx360.sh` (38 checks; the stand-in answers as RevealX 360 too). The README, help,
  overview, `references/ndr.md`, the profile template, `tenant-assessment.md`, `fact-check.md` (item 16) and
  `report-standard.md` describe it.

## 1.17.0 -- 2026-12-10

`--ndr` and `--no-ndr` (owner, 2026-12-10: "is there a flag --ndr / --no-ndr to run just the only the ExtraHop part,
not the whole run (--ndr). But run ExtraHop as default with the rest of the threat hunt. And --no-ndr to not run it at
all").

- **By default** a threat-feed run searches ExtraHop (phase 5e) whenever it is set up: `~/.claude/threats-it/extrahop.json`,
  or `EXTRAHOP_URL` and a key. In 1.16.0 it ran only when the profile named an appliance. Not set up: one line says
  so, `extrahop.py` records `{"set_up": false}` (no path in it), and the table of what ran and the documents say
  network detection was not searched, never that nothing was found.
- **`--no-ndr`** leaves it out; every place its result would be says it was skipped.
- **`<feed> --ndr`** runs only the ExtraHop search for the feed's indicators (scaffold, archive, extract, search,
  write); **`--ndr <project>`** does it for an earlier project's indicators. `--ndr` goes with a feed or a project and
  nothing else; never with `--no-ndr`.
- New `ndr_build.py` writes `ndr.md` (every detection and device naming an indicator by id, every read with its
  status, what was not assessed and what closes it, how many detections in the window are assigned to no one) and
  `ndr-brief.md` (the same in plain English, every figure from `ndr.md`). No user or device name is printed.
- New `check_ndr.py`: the two documents are exactly what the script writes, one set of figures, the brief names its
  companion, no names, no local references. `build.sh` runs both, renders `dist/ndr.pdf` and `dist/ndr-brief.pdf`, and
  in a `--ndr` project skips the report-pair and references checks (there is no pair, and the pair makes up no ids).
- `what_ran.py`: the table of what ran carries the ExtraHop rows (detections, devices, records), "not set up" included.
- New `references/ndr.md`; the skill, help, README, overview, `tenant-assessment.md`, `report-standard.md` and
  `fact-check.md` (item 16) describe it. The help's first row and "what it chose" line name ExtraHop; the README's
  Install section says how to set it up (`extrahop.json`, its four settings, the environment names), and its
  read-only, data and tests sections cover the appliance. The ExtraHop stand-in moved to `tests/stand-in/extrahop_standin.py`, shared
  by `test-threats-it-extrahop.sh` and the new `test-threats-it-ndr.sh`.

## 1.16.0 -- 2026-12-10

Network detection and response: ExtraHop (owner, 2026-12-10: "let's add that to our ability from an NDR perspective").

- New `extrahop.py`, read-only by construction: GET, and POST only to the ExtraHop REST API's search endpoints
  (detections, devices, records, metrics, activity maps); anything else is refused before a connection is opened.
  `access` reads the appliance's version, networks, threat collections and what the key can search; `hunt ioc.json`
  reads every detection in the window (paged), keeps those naming an IOC (an address matches whole, a domain in any
  case), finds devices with an IOC address, and searches flow, DNS and HTTP records when the appliance holds them.
- Records kept in RevealX 360 (HTTP 422 "query for records from RevealX Cloud Control Plane") and parts the key may
  not read (401, 403) are NOT ASSESSED with what closes each, exit 4; any other failure is FAILED, exit 3, and the
  detections are marked not complete, never "none".
- The key goes in the Authorization header only: no saved read, printed line or error text carries it, even when the
  service repeats it back. Settings come from `EXTRAHOP_*` or `~/.claude/threats-it/extrahop.json` (local only).
- TLS: the certificate is checked against the CA file given (or this Python's list). One exception, for an appliance
  whose certificate has expired: when expiry is the only fault and the certificate is exactly the pinned one
  (`EXTRAHOP_PIN_SHA256`), the connection is used, and the key is sent only after that check. Every saved read says
  how TLS was checked. `test-threats-it-tls.sh` allows this one line and no other.
- New test `test-threats-it-extrahop.sh` (47 checks, against a stand-in on 127.0.0.1, with stand-in certificates for
  the TLS cases). The skill, `tenant-assessment.md`, the profile template and the README describe it.

## 1.15.2 -- 2026-12-10

A table too wide for a Letter landscape page goes to an 11x17 landscape page (17 inches wide) instead of being set
smaller with breaks inside words (owner, 2026-12-10: "What about expanding the page size like to 11x17 when
necessary?").

- `pdf_build.py` tries portrait, then Letter landscape, then 11x17 landscape. Only a table too wide even for 11x17 is
  set in a smaller font and breaks inside long words. The build still stops if any table is cut off.
- The build line names the 11x17 pages apart from the Letter landscape ones. Printed on Letter paper, an 11x17 page
  is scaled down to fit.
- `test-threats-it-pdf-landscape.sh` checks the page sizes run portrait, Letter landscape, portrait, 11x17, portrait,
  11x17.

## 1.15.1 -- 2026-12-10

PDFs are portrait where a table fits and landscape where it does not (owner, 2026-12-10: "the documents only do
portrait, and there are quite a few tables that need to be landscape as the columns are cut off").

- New `pdf_build.py` and `landscape.lua`, used by `templates/build.sh` for every document. Each document is laid out
  once with tables wrapping between words only; a table wider than the portrait page goes to a landscape page, with
  the heading and lead-in before it, and the next page turns back to portrait.
- A table still too wide on a landscape page is set in a smaller font and may break inside long words (ids, URLs).
  If any table is still wider than its page, the build stops and names it; a cut-off column is never published.
- Each document's build line says how many tables went landscape and which pages are landscape.
- Without a Python that has the weasyprint module, or with `THREATS_IT_PDF=portrait`, the PDF is built as before,
  portrait only, and the build line says so.
- New test `test-threats-it-pdf-landscape.sh`; the tests that replace pandoc with a stub build the old way.

## 1.15.0 -- 2026-12-09

A run now drafts the messages for the CSIRT channel from its incident-response answers (owner, 2026-12-09, asking
whether there was a `--csirt` or `--dm` flag or it was automatic; chosen: automatic, `--no-dm` skips).

- New `dm.md` (and its PDF): one lead per message, for the team that owns it, as a flag ("Should be triaged to
  answer ...") or a precaution ("... should be ... as a precaution, in case ..."), plain text in the analyst's voice.
  A lead-in goes first and counts the messages by area: could tell us more about the attack, post-incident hygiene,
  still leaves us open. Without it, a list reads as too much, or as the team's job done for them.
- Evidence clocks and preservation are never a message: they are the security operations team's to raise. `dm.md`
  lists them, and the decisions no message raises, for the analyst's visibility only.
- The skill never posts. When the analyst says what was posted, it is recorded word for word, and the build writes
  `CSIRT.md` (and its PDF) for the CSIRT team: for each posted part, the record behind it, where to look in our own
  systems and what to expect there, by label and object id, and the evidence clocks with what to preserve.
- `technical.md` gets the section "Behind each message": each message's area, kind, record, the answers it raises
  and when it was posted.
- New `dm_build.py` and `check_dm.py`. The check refuses:
  - a message that raises no answer;
  - a flag or precaution not in its form;
  - an evidence clock as a message;
  - markdown, a label ("user B"), a name or an email address in a message;
  - a grey word in a record;
  - a posted lead-in whose counts are not its parts';
  - a figure not in `technical.md` outside the generated section;
  - a local reference;
  - a document changed by hand.
- On by default in every feed run and every `--ir <project>` run. `--no-dm` leaves the messages out, and `--no-ir`
  leaves them out too. The help, the README and the overview list `--no-dm`.
- The fact-check reads the messages: a word that goes beyond its record with no limit saying so is high.
- A project made with an earlier version gets the messages only after `dm-head.json` and the message files are
  written and its `scripts/build.sh` has the two new steps and `dm CSIRT` in its PDF list (copy them from
  `templates/build.sh`).

## 1.14.1 -- 2026-12-09

The help, the README and the overview now say what 1.14.0 changed.

- `/threats-it help`, the README and `docs/overview.md` carry the same bullets: `ir-brief.md` (the incident-response
  answers in plain English), the briefing as the CEO page with the detail in the technical companion, and that no
  published document names a file, folder, drive or hash of the run. Before the run starts, you are also told
  whether the AI part of the vendor assessment runs and whether the incident-response answers are written.
- The help now shows the same examples as the README, with `--ai` and `--no-ir` added.
- The README gains the AI and incident-response bullets the help already had, a "What you get" table, and that a
  threat model or vendor assessment also reads your AWS account and code, read-only.
- The overview's briefing row described the briefing before 1.14.0 (verdict, behaviours, status table, six
  questions); it now describes the CEO page, and the technical companion's row its Part 0.
- Fixed: the command's argument hint offered `--ir` after a feed. A feed run writes the answers by default; `--ir`
  takes a project and goes with nothing else. The hint now reads `[--no-ir]` after a feed.
- A test holds the help, the README and the overview to the same bullets.

## 1.14.0 -- 2026-12-09

A feed run now answers the incident-response questions in black and white, for the security operations analyst.

- New document `ir.md` (and its PDF): sixteen questions in a fixed order (is it real, do we use what was attacked,
  have we been exploited, were we compromised, was data taken, is personal data in it, were secrets exposed and
  used, are the indicators in our logs, did it spread, did it leave a way back in, is it contained on our side and
  at the source, is evidence about to expire, would we see it again, are related alerts untriaged).
- Each is answered YES, NO or NOT PROVEN. YES and NO carry proof the analyst can re-run or open: a saved read
  with its status and row count, a file with its SHA-256, an incident number, an object id, a paste-ready query
  keyed on ids. NO is given only when a search of the whole scope came back empty, or a measured fact rules YES out.
- NOT PROVEN says why, the exact right or log that would settle it, who grants it, what it would prove, and when the
  evidence it needs expires. Each need also says why the run did not settle it itself (owner, 2026-12-09: "why
  didn't we run the same queries to prove it ourselves?"): the reader lacks the rights, a rule of the run stops it,
  the record is not in our systems, or a query of ours failed and can be run again. Both documents print it; the
  check refuses a need without it.
- It opens with what to act on now. People are named by object id; names stay in the appendix.
- With it, `ir-brief.md` (and its PDF): the same answers in plain English, from the same files, for readers with
  no technical background. A cover page says what happened and how our systems connect to it, with how we know;
  each answer then says what it means and why it matters, ahead of the proof; a table (who, what access, on what,
  before and after) shows labels where `ir.md` shows object ids. The check refuses an answer without either line,
  a brief with no cover, and holds the brief to the same rules on figures, grey words and names as `ir.md`.
- **No local references** (owner, 2026-12-09): no published document names a file, folder, drive or hash of the
  run, the project, the repository or the skill. Each says where a reader looks instead: the system and the call or
  query keyed on ids, the console path, or a public source's URL and the day it was read. New `where.py` writes
  that place from each saved read (the builders of the threat model, the vendor assessment, the frameworks table
  and the IR answers use it; `data/derived/places.json` describes what it cannot); new `check_local.py`, run by the
  build, refuses a document that names one. In `ir.md` the proof becomes "Where to look" with what to expect;
  evidence the organisation holds is named by what it is and who holds it. The markers of generated sections no
  longer name a script or a file; old markers are taken and replaced.
- Fixes found on the first project to use it:
  - `what_ran.py` writes the table when the only change is the old marker, so the pair check finds it.
  - `where.py` describes archived pages from the folder's own fetch log, and pages kept only as `.raw`.
  - A Graph or Azure call that answers 401 gets a fresh sign-in and is tried once more, so a long read
    no longer fails part-way when the token expires.
- **The briefing is the CEO page** (owner, 2026-12-09): should you be concerned, what this is about, impact and
  blast radius, resolved or still under investigation and why, whether outside help is needed, what was considered
  and found, and what is not claimed, one or two lines each, agreeing with `ir.md`. The behaviour-first detail and
  the VEX table move to Part 0 of the technical companion.
- On by default in a feed run. `--no-ir` leaves it out. `/threats-it --ir <project>` writes it for an earlier
  project from its evidence, after closing the gaps it can read-only.
- New scripts `ir_build.py` and `check_ir.py`. The check refuses a YES or NO without proof, a NO on part of the
  scope, a NOT PROVEN without what it needs, a grey word (likely, appears, may), an email address or a person's
  name, a figure that is not in `technical.md`, and a document changed by hand.
- A project made with an earlier version gets `ir.md` only after `ir-head.json` and the answer files are written
  and its `scripts/build.sh` has the two new steps (copy them from `templates/build.sh`).

## 1.13.0 -- 2026-12-08

A vendor assessment now checks whether the vendor's solution uses AI, and if it does, asks what that means for your data.

- Every vendor assessment first settles, from the vendor's own material and your environment, whether its
  solution uses AI. A product name alone never counts.
- When it does, thirty criteria in six groups are answered, each from evidence or as a question for the vendor:
  the data it needs and at which of your classification levels; who starts each exchange and how data is sent
  (API, webhook, SFTP, managed file transfer, plain FTP, email); whose secrets, how they were exchanged, where each
  side keeps them and how often they are rotated; whether the AI is the vendor's, a provider's or yours; which
  models (built by the vendor, open-weight, or closed such as Claude or GPT); whether your data trains them and
  whether a model trained for you is part of the deliverable; who else gets your data; how wrong answers and drift
  are caught and escalated; and assurance, rights, incident notice, AI laws and exit.
- The answers go into an eighth area, AI in the solution, rated like the other seven. A settled concern keeps it
  off Low. The open questions go to `vendor-questions.md`, grouped.
- `--ai` asks every question even when public material does not show AI. `--no-ai` leaves the AI part out, and the
  report says so.
- `check_tpra.py` refuses an AI answer with no evidence, an owner's word used for a fact about the vendor, and "no
  AI" where the material was not read.
- The profile can now record your data classification levels.
- A vendor assessment built with an earlier version needs `ai` in `tpra-head.json` before it builds again.

## 1.12.1 -- 2026-12-08

- Fixed: on a Mac with Python from python.org, run as `python3 -I`, every lookup over HTTPS failed its certificate
  check, because that Python has no certificate authorities of its own. The CISA KEV, MSRC and ATT&CK lookups
  stopped, and every tenant read came back as "no answer". Only the vendor lookup worked.
- Every script now uses the one way the vendor lookup already had: when Python has no authorities, it loads the
  operating system's list. Certificate checking stays on. With no list on the machine, the request still fails, and
  the script now says why and what to install.
- Checked on macOS. Not checked on Windows.

## 1.12.0 -- 2026-12-05

It can now say where each AI agent identity came from.

- New script `agent_origins.py`: every Microsoft Entra agent identity is sorted as made by a person, come with
  a product, made by a platform with nobody on record, or unknown. The answer rests on a record (the Copilot
  Studio inventory, the directory audit log, the blueprint), never on the identity's name.
- Identities it cannot place say which read would settle them, so you know what access to ask for.
- How many identities share a name is reported as a pattern, never as proof.
- A person's name appears in `appendix.md` only. Every other document gives counts, and the build fails if a
  name turns up elsewhere.
- A threat model of AI agents gives its counts by origin, not as one number.
- Not yet run against a real tenant: the reads follow Microsoft's documentation as of 2026-12-05.

## 1.11.0 -- 2026-12-05

A threat model can now say what it revealed, for readers who are not technical.

- At the start of a model it asks which beliefs about the subject to test: a few that people commonly hold, and
  your own. After the threats are settled it answers each one from the threat cards: supported, not supported,
  partly, or the model cannot say.
- The answers go in a fourth document, `what-the-model-revealed.md`, with its PDF. Each answer names the threats
  it rests on. `/story-it` can tell it as a story.
- `check_model.py` refuses an answer with no threat behind it, and a document changed by hand.
- With no belief picked, nothing changes: the model is the same three documents.

## 1.10.1 -- 2026-12-05

- Fixed: "Where to start" said the full funding order "is under Mitigation leverage", a section that moved to
  `leverage-and-coverage.md` in 1.10.0. It now names that document.

## 1.10.0 -- 2026-12-05

A threat model is now three documents, and its threats are always labelled TM.

- `threat-model.md` keeps the header, Where to start and every card. Each card now opens with its verdict.
- New `threats-and-verdicts.md` (and PDF): the one table of every threat with its verdict.
- New `leverage-and-coverage.md` (and PDF): Mitigation leverage, coverage, and what the model does not show.
- `check_model.py` holds the verdict table to the model, row for row.
- **Changed:** every threat id is `TM` and a number. `id_prefix` in `model-head.json` is gone, and a model with
  another prefix (`AGT-01`) fails `check_refs.py` until its ids are renamed.

## 1.9.0 -- 2026-12-04

How to run it is now written down in one list, in three places.

- New `/threats-it help` (also `--help`, `-h`): shows every way to run the skill and does nothing else.
- README and `docs/overview.md` gain the same list, with examples and what a default run decides for you.
- The command now shows its arguments as a hint in Claude Code.
- README and overview corrected: a vendor assessment reads the vendor's public pages, DNS records and
  certificate, so "contacts no vendor" now says what is and is not done.

## 1.8.0 -- 2026-12-04

A threat-feed run now does all three parts by default: the analysis, a threat model and a vendor assessment.

- The model is of the product the feed is mainly about; the assessment is of that product's vendor. Other
  products and vendors the feed names are listed with the command that covers each.
- When the feed does not make the subject or the vendor clear, the run asks once before it starts.
- The run says which vendor will get the passive lookups before it starts.
- New `--no-model` and `--no-tpra` skip a part. `--model <subject>` and `--tpra <vendor>` still name the target,
  and now work together, with or without a feed.
- **Changed:** a feed run used to write no vendor assessment, and used to model every present product the feed
  names. It now writes one assessment, and one model.

## 1.7.0 -- 2026-12-04

One run can now do the full threat analysis and a threat model of a subject you choose.

- New `--model <subject>` after a threat feed (`/threats-it <feed> --model <subject>`): every phase of the
  threat-feed run, with the model made of the subject named, whether or not the feed names it.
- A project holds one model. A product the feed names that is present but is not the subject is listed as
  "present, not modelled in this run", with the command that models it.
- `--model` with no feed is `model <subject>`; it does not go with `chains`, `--tpra`, `refresh` or `update`.

## 1.6.0 -- 2026-12-04

Every report now defines the identifiers it makes up and says exactly how it relates to each published framework.

- New `references/frameworks.md`: four relations (used, same shape, comparable, not used), the words each allows,
  the prefix rule for a run's own ids, and the usual rows per kind of run.
- New `refs_build.py`: finds the run's own ids and counts the published ids in the derived data, and writes
  `data/derived/references.json`, the Identifiers paragraph and the Frameworks table into `technical.md`,
  `threat-model.md` and `tpra.md`. No count is typed.
- New `check_refs.py`, run by `build.sh`: fails on an undefined id, a prefix a published scheme uses, a relation
  outside the four, a source that is missing or outside `data/raw/` and `data/curated/`, a quote that is not on
  the cited lines word for word, or "based on" (and the like) for a framework that was not used.
- New `scripts/fetch_frameworks.sh` in every project: archives the framework sources with a log line per fetch;
  a source that fails keeps its row as "not assessed".
- A threat model's ids take a prefix of 2 to 4 capital letters (`id_prefix` in `model-head.json`, default `TM`).
- Fact-check item 13; an optional profile line for the organization's own method pages; the appendix manifest
  covers `data/curated/` too.
- **Existing projects:** a build now fails until the project has `data/derived/references-head.json`.
  `check_refs.py` says what to add. A threat model whose ids start with a published prefix (`T1`…) must rename
  them.

## 1.5.0 -- 2026-12-04

A threat model now says which few mitigations remove the most threats, and in what order to fund them.

- New mitigation map next to the cards (`data/derived/mitigation-map/`): every mitigation of every card is mapped
  to a deployable project as resolves (naming the dependency it breaks), reduces or detects.
- New `model_leverage.py`, used by `model_build.py`: per project, the threat and instance pairs it resolves, split
  by verdict; a greedy funding order with cumulative figures; overlaps; and the pairs no project resolves.
- `threat-model.md` gains "Where to start" at the top and "Mitigation leverage" lower down, and the run writes
  `leverage-appendix.md`. Every figure comes from `data/derived/leverage.json`; none is typed.
- `check_model.py` Rule 8 fails the build on a mitigation missing from the map, an id that does not exist, a
  `resolves` with no dependency, a project with no owner role, or a document that differs from the derived data.
- A model written from `model-head.json` that has an instance must now have a map. A model with no instance, and
  a 1.1.x project with a hand-written `model.json`, build as before.

## 1.4.0 -- 2026-12-04

`/threats-it --tpra <vendor>` writes a third-party risk assessment of one vendor.

- It takes a vendor and, optionally, links or notes as leads, then searches for more. It looks for the vendor
  read-only in the tenant, the AWS account and the code: found means an existing-vendor report that can show the
  organisation's own exposure, not found means a pre-contract report.
- Seven areas (incident history, data handling, access and integration, fourth parties, platform exposure,
  resilience, compliance claims), each rated High, Medium, Low or Not assessed on its findings, with the
  conditions that would lower it.
- An incident is Confirmed only with a primary source (the vendor, a regulator, a breach notice). Otherwise it is
  "Reported, not confirmed", stays in the report, and never makes an area high by itself.
- Three documents and PDFs: `tpra.md`, `vendor-questions.md` (what public evidence could not settle) and
  `conditions.md` (contract terms to ask for, settings to change). A re-check date. Confluence is offered after
  the fact-check, asked every time.
- New `vendor_lookup.py`: the only lookups made against a vendor's own domain (DNS, TLS certificate, home page
  headers, `security.txt`), once each, no redirect followed. Nothing of the vendor's is scanned or tested.
- Written in small files, one per incident and per area; new `tpra_build.py` assembles them and writes the
  documents, and new `check_tpra.py` refuses an assessment that claims more than its evidence. `build.sh` runs both.

## 1.3.1 -- 2026-12-04

- `install.sh` and `install.ps1` refuse an argument they do not know (exit 1, the argument named, nothing changed).
  Before, it was ignored and the install went ahead: an installer from before `--check` existed, asked only to
  check, installed.

## 1.3.0 -- 2026-12-04

`/threats-it update` updates the skill from inside Claude Code.

- New `update` input: it checks first, shows the installed and latest versions with what is new, installs with the
  same installer, checks again, and stops. It never goes on into a threat run.
- New `--check` for `install.sh` and `install.ps1`: it changes nothing and compares every installed file with the
  latest by content. Exit 0 is up to date, 2 an update is there, 1 the check could not be made.
- The update never replaces a file you changed by hand without asking: the installer names it and you pick.

## 1.2.0 -- 2026-12-04

A threat model is written one card at a time, so a long answer that gets cut off no longer loses it.

- A real `/threats-it model` run stopped with "The response stopped arriving": the skill had the model write every
  card in one answer, twice (once as data, once as the document). Each card is now its own small file in
  `data/derived/threats/`, with a small `data/derived/model-head.json` beside them.
- New `model_build.py` puts `model.json` together from those files and writes `threat-model.md` from it, in the
  fixed card layout. Nobody types the document any more, so it cannot disagree with the data. `build.sh` runs it.
- A run that stopped goes on from the cards already on disk. A card file that was cut off mid-write is named, and
  no model or document from an earlier run is left looking like the new one.
- `check_model.py` is unchanged. A model project made with 1.1.x (a hand-written `model.json`, no
  `model-head.json`) still builds as it did.

## 1.1.1 -- 2026-12-03

The checks stop where the skill says they do, and the technical report lists what ran.

- The technical companion now holds one table of what ran: every search, where it ran, and whether it found
  something, found nothing, FAILED or was NOT ASSESSED, with the reason. New `what_ran.py` writes it from the files
  the run already left; nothing is searched again and nothing is typed. Put its two marker lines under S0 of
  `technical.md`; `build.sh` fills the table in and `check_pair.py` refuses a companion whose table is missing or
  differs from those files. A project started before this version needs the two lines and the new
  `scripts/build.sh` before it builds again with tenant evidence.
- Before it reads anything, `tenant_access.py` compares the signed-in account's directory roles with the read-only
  ones. An administrator role, or any role it does not know as read-only, stops the run before the first hunt. You
  pick "use a read-only account" or "go ahead, recorded in the report"; a go-ahead is kept in `access.json` and
  stated in both documents. Every request is still a read.
- `openvex.py` refuses a `fixed` statement with no evidence, a `not_affected` whose impact statement carries no
  date, and an `under_investigation` with no next check or owner. When a set is refused, no `openvex.json` from
  an earlier run is left behind.
- `attack_ids.py` fails when an id is missing, and when the site forwards an id to a different technique: that one
  is listed as renumbered, with a warning. Before, a missing id passed, and a renumbered one was reported only as
  a page that could not be read.
- `build.sh` treats a PDF that comes out empty, or not at all, as a failure, and clears an earlier run's
  `openvex.json` along with its PDFs before it starts.
- A project with only a threat model (`/threats-it model`, no briefing or technical companion) builds. In 1.1.0 its
  build stopped looking for the report pair.

## 1.1.0 -- 2026-12-03

/threats-it builds threat models.

- `/threats-it model <subject>` lists every threat a subject could face, one card each, and every threat-feed run
  now models each named product the organisation runs. The subject is one of your own systems or a technology by
  name; a technology is looked for in your environment first, and a name match alone is not presence.
- Each card ends with a Susceptibility table: Susceptible, Not susceptible or Not assessed per instance, decided
  only by a read-only check of the card's dependencies in the Microsoft tenant, the AWS account (Describe, Get and
  List calls) or a local checkout of the code. No check, no verdict.
- The list is built in rounds until a round adds nothing, duplicates are merged, and twelve categories each get a
  card or a line saying why none applies.
- ATT&CK ids are verified with `attack_ids.py`; a real-world example needs an archived source or the card reads
  "no verified example".
- New `check_model.py`, run by `build.sh`, refuses a model that claims more than its evidence. The fact-check
  reads the model too.
- Publishing a model to Confluence is offered after the fact-check and asked every time.

## 1.0.0 -- 2026-11-27

/threats-it moves out of make-it into its own repository and works with no make-it installed.

- Installs to `~/.claude/commands/threats-it.md`, with its support files in `~/.claude/threats-it-support/`
  (it was `~/.claude/make-it/threats-it/`). The organisation profile stays at `~/.claude/threats-it/environment.md`
  and the installer never touches it.
- Its own installers, `install.sh` (macOS, Linux) and `install.ps1` (Windows). A file you changed after installing is
  named and left alone unless you pass `--overwrite`; make-it's old unchanged copy of the command is replaced.
- Its own copy of the asking and reporting rules it used from make-it: `support/references/asking.md`.
- Its own tests and CI, against the stand-in tenant on 127.0.0.1.
- The skill's earlier history (make-it v1.47.0 to v1.71.29) is kept in this repository's git log.
