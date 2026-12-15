# Incident-response answers (`ir.md` and `ir-brief.md`) — `--ir` / `--no-ir`

`ir.md` is written for a security operations analyst doing incident response, who finds the briefing too long and
the technical companion too wide. It answers a fixed list of questions (`ir-questions.json`) in order, each with
**YES**, **NO** or **NOT PROVEN**, and nothing in between. It is background and hints for the analyst's own
investigation, not our evidence handed over: every answer says **where to look** in the organisation's own systems
(the system, the query or call keyed on ids, the console path) and **what they should find there**; every NOT
PROVEN says exactly what access or log would settle it and what that would prove. It never points at this run's
files, folders, drive or repository (`report-standard.md`, "No local references").

`ir-brief.md` gives the same answers in plain English, for the people who fund, decide and are asked about the
work and have no technical background. It opens with a cover page: what happened, what normally happens, and how
our systems connect to the subject (each connection with how we know: a record, or the owner's word, dated). Then
for each answer, ahead of the proof: **What this means** (one or two sentences, no jargon) and **Why it matters**
(what it changes for the organisation). Both documents are written by `ir_build.py` from the same files, so their
figures cannot drift; the brief's figures, like `ir.md`'s, are all in `technical.md`.

The reader is a sceptic and the one who acts. Write so they can confirm each answer themselves and take it from
there: every answer ends with how to validate it, and the leads they can act on come first.

## When it runs

- **Every threat-feed run** writes `ir.md` in phase 7b, from the same derived data as the pair. `--no-ir` skips it;
  the briefing's "what we are not claiming" then says it was skipped, with the flag.
- **`/threats-it --ir <project>`** writes `ir.md` for an earlier project from its evidence. Before answering, it
  closes the gaps it can with read-only follow-ups (a project `scripts/tenant/` script, saved with its status like
  every other read) and archives any new public source. A figure it adds to `ir.md` goes into `technical.md` first.
- Not with `model <subject>` or `--tpra <vendor>` alone (no incident), `chains`, `update` or `help`, and `--ir`
  does not go with `--no-ir`. Say so and stop, nothing started.

## The three answers

| Answer | Said only when | Carries |
|---|---|---|
| **YES** | A record shows it: a primary source, a tenant object, a log row, an archived file | `proof` (one or more), `validate` |
| **NO** | `basis: "absence"`: a search covering the whole scope answered and came back empty (`scope.complete: true`, and each proof marked `empty` has zero rows); or `basis: "fact"`: a measured fact rules YES out (a secret's end date in the future proves "not contained") | `proof`, `scope` (for absence), `validate` |
| **NOT PROVEN** | Anything else: the search was not run, did not answer, covered part of the scope, or the record does not exist | `why`, `needs`, `value`, and `clock` when the evidence it needs expires |

- **"No evidence of X" is not "NO".** A search that covered part of the scope, a workspace with no access, a
  failed or partial query, or a log that is not collected makes the answer NOT PROVEN, never NO.
- **NOT PROVEN is a finding, not a shrug.** `why` says what blocked it (no right, no log, retention passed, the
  vendor holds it). `needs` names each exact right, role, log or record (`"Storage Blob Data Reader on
  prodexport01"`, `"StorageRead diagnostic setting to the Sentinel workspace"`, `"the vendor's audit log export"`)
  and who grants it. `value` says what it would prove or rule out. A log that is not collected today cannot be
  read back: say "not retroactive" where that is so.
- **A NO is not always the all-clear.** Questions marked `no_is_finding` in `ir-questions.json` (is it contained on
  our side, at the source, would we detect it again) are answered NO on a record of the problem; the brief says so
  under each one and in "How to read the answers", never "we searched everywhere and found nothing".
- **Say why the run did not settle it itself.** The first thing a reader asks of a NOT PROVEN is "why didn't you
  just run the query?" Each need carries `blocked`, one of `rights` (the run's reader lacks the role or consent:
  say which it has), `rule` (a rule of the run stops it: read-only, values never read, no contact with the vendor
  without approval), `elsewhere` (the record is the vendor's, another system's or another console's, not one this
  run reads: ExtraHop's 422 for records kept in RevealX 360), `licence` (a product option not confirmed as held:
  RevealX 360's 403 on records, which open only with Premium Investigation) or `fault` (a query of ours failed or was
  throttled: run it again before the report goes out), and `why_not_us`, one plain sentence. Two causes are two needs,
  never one under the first that fits; `check_ir.py` refuses `rights` for ExtraHop's 422 or Premium Investigation.
  Both documents print it with the need.
- **No grey words** in a finding, `why`, `value`, `shows` or `act`: likely, unlikely, appears, probably, possibly,
  perhaps, seems, suggests, apparently, may, might. `check_ir.py` refuses them. If the honest word is "appears",
  the answer is NOT PROVEN.
- **The finding line is the answer in one sentence**, with the figures that prove it. Every figure and date in it is
  in `technical.md` (one set of figures). Names of people never: object ids only.
- **`means` and `matters` are for a reader with no technical background.** A technical word only when nothing
  else carries it, and then it goes in `brief.terms`. `means` says what the answer is in everyday words; `matters`
  says what it changes: a cost, a decision, a deadline, a duty. Neither softens the answer: a NOT PROVEN is still
  "we cannot say yet", never "probably not". No grey words in either.

- **A YES counts only CONFIRMED items** (owner, 2026-12-10; `references/in-scope.md`). A YES to a question with a
  `gate` in `ir-questions.json`, or in the head's `questions` or `extra` (exposed, exploited, compromised,
  indicators, spread, persistence), lists its `assets` (and `identities`) or `indicators` by ledger id, and every
  item a YES lists in those fields is CONFIRMED by `in_scope.py`. A YES to Q7, secrets exposed, or Q8, secrets used,
  lists `exposed_then`: each with its exposure inside the window in the ledger, stated and never counted as live (a
  credential revoked since is NOT IN SCOPE now). A host that was not seen live with the
  service running, or an indicator whose connection was only attempted, failed, or whose destination is parked,
  does not make a YES: the answer is NOT PROVEN, with what would confirm it. `check_scope.py` fails the build
  otherwise.

## Where to look

Each item under an answer (`proof` in the answer file) is one of the kinds below. The run keeps the saved read or
file behind each one, and `check_ir.py` holds the answer to it; the document shows only where the analyst looks
and what they should find (`expect`, optional: the figure or row they should see, which must be in `technical.md`).

| `kind` | Fields | The document shows |
|---|---|---|
| `file` | `path` (under `data/`, ours), `shows`, `url` when the file is a public page | the public URL and the day it was read (from `url`, or from the fetch log by `where.py`) |
| `query` | `result` (a saved read under `data/raw/`, ours), `where` (workspace or service), `shows`; `text` when the paste-ready query differs from the one saved (keyed on an object id instead of a name); `empty: true` when the answer is that nothing came back | where to run it and the query |
| `api` | `result`, `method` and `url` (or taken from the saved read), `shows`; `empty` as above. With no `url` and a saved read whose request names none (a description, such as one call per subscription), the build stops (1.21.2; it printed "GET None") | where, and the call |
| `evidence` | `label` (what it is), `holder` (who keeps the original: a role, never a drive or folder), `shows`; `sha256` optional, kept in the file and never printed | what it is and who holds it |
| `portal` | `where` (the console path), `id` (incident number, object id, resource id), `shows` | the path and the id; the id must be in `technical.md` or the appendix |

- A `query` or `api` item whose saved read did not answer (`http_status` not 200, or `partial`) does not back an
  answer. Move the answer to NOT PROVEN with that read under `why`.
- Paste-ready queries are keyed on object ids, resource ids, incident numbers, addresses and app ids, never on a
  user principal name or display name. The names are in `appendix.md`.
- `validate` lists the steps the analyst runs to confirm the answer in our systems: the query to paste and where,
  the portal path to open. Never a file of this run, a hash of our copy or "see the report".

## Act now

An answer with `act` puts one line at the top of `ir.md` under "Act now", in question order. Use it for what
the analyst can confirm and escalate today: an exposed credential still valid, an untriaged incident on an
account in scope, evidence that expires soon, a lead nobody has followed, a NOT PROVEN that one request would settle.
Each line names the id to open, or the access to ask for. An `act` on a YES or NO with no proof is refused.

## Related alerts, grouped (Q16), and Q15's act from the detection drafts

- **Related alerts are one lead, not many** (owner, 2026-12-14). When Q16 lists alerts or incidents, `alert_groups.py`
  groups them by what they share: an account object id, a device id or host name, a file hash, an IP address or an app
  id, directly or through another item; an alert inside an incident counts with its incident, which is what a person
  triages. A password spray, an odd app sign-in and a new process on the same server read as one group. Each group is
  one numbered lead under Q16 in `ir.md` (with the query keyed on its incident numbers and alert ids), one line in
  `ir-brief.md`, and one flag message in `dm.md` (`references/dm.md`, `group`), never one per alert.
- **How long each waited for a person.** From the records already read, never a new read: Sentinel's
  `SecurityIncident` keeps a row for every change, so time to triage runs from `CreatedTime` to the first row with an
  owner (`Owner.objectId`) or a status other than New; an alert outside any incident, to its first status other than
  New. The Graph security API keeps only the last update, so an item read only there is "not measured", with the
  access that closes it (Microsoft Sentinel Reader on the workspace). The reads to save, keyed on nothing but time
  (a project `scripts/tenant/` script, through `_common.save()`, or `findings_sources.py` for the Graph API):

  ```kql
  SecurityIncident
  | where CreatedTime >= datetime(<window start>)
  | project TimeGenerated, IncidentNumber, Title, Severity, Status, Owner, CreatedTime, AlertIds

  SecurityAlert
  | where TimeGenerated >= datetime(<window start>)
  | project TimeGenerated, SystemAlertId, AlertName, AlertSeverity, Status, Entities
  ```

- `data/derived/alert-groups-head.json`: `reads` (those saved reads), `in_scope` (optional: the ids in scope by type,
  `account`, `device`, `host`, `hash`, `ip`, `app`; an item sharing none of them is left out and counted), and
  `not_measured` (optional: `access` and `grants` when another access closes it). `alert_groups.py <project>` writes
  `data/derived/alert-groups.json` and the section "Related alerts, grouped by what they share" in `technical.md`,
  where every figure the leads give is. Owners by object id only; never a name or address.
- When Q16 has groups with untriaged items and no `act`, `ir_build.py` writes one: triage each such group as one
  incident. `check_ir.py` refuses a hand-edited `alert-groups.json`, a Q16 NO while an item is open and untriaged or
  while a read behind the groups did not answer, and a Q16 YES with nothing open and untriaged.
- **Q15's act from the drafts.** When the run wrote detection drafts (`references/detections.md`) and Q15 has no
  `act`, `ir_build.py` writes one: the SOC reviews the drafts in `technical.md`, "Detection drafts for blind stages",
  and turns on the log sources they need first. Nothing is ever deployed by the skill.
- Neither does any containment or triage itself: no account disabled, no token revoked, no host isolated, no alert
  closed or assigned. The leads go to the people who own them.

## Files

- `data/derived/ir-head.json`: `subject`, `as_of` (the report date), `window` (`[from, to]`, the attack window
  searched), `companion` (`technical.md`), `appendix` (`appendix.md`), `scope` (one line: what was searched, where),
  `people` (each `{"file": <saved read>, "keys": ["userPrincipalName", "displayName"]}`: whose names must stay in
  the appendix), `extra` (optional: run-specific questions, each `{"id": "Q17", "text": ..., "yes_means": ...,
  "no_means": ..., "gate"?}`, numbered after the last standard one; `gate` is `asset`, `indicator` or `exposed` when
  its YES counts items, held by `check_scope.py` to that question's own id), `clocks` (each `{"evidence": ..., "leaves": <date>,
  "source": <saved read or file>}`).
  `brief` (for `ir-brief.md`: `cover`, a list of plain-English paragraphs; `connections`, each `{"system", "how",
  "source"}`, how a system of ours connects to the subject and how we know, a record or "the owner, <date>";
  `terms`, each `{"term", "plain"}`; `title` and `limits` optional), `tables` (optional: each `{"id", "title",
  "file", "after", "note"?, "columns"}`, rows from `file`, a JSON list or a saved read whose result is a list,
  written by a project script and never typed; placed after question `after`; each column `{"header", "ir"?,
  "brief"?}` names the row key shown in each document, so `ir.md` shows object ids and the brief shows labels).
- `data/derived/ir/<id>.json`: one file per question, `{"id", "answer", "finding", "means", "matters", "basis"?,
  "proof"?, "scope"?, "validate"?, "why"?, "needs"?, "value"?, "clock"?, "act"?, "act_plain"?, "assets"?,
  "identities"?, "indicators"?, "exposed_then"?}`; the last four list ledger ids or labels (`references/in-scope.md`):
  every item a YES lists is CONFIRMED, and `exposed_then` items carry their exposure in the ledger; `needs` items are
  `{"access", "grants", "blocked", "why_not_us"}`; `clear_text` lists, on the clear-text question only (an `extra`
  question with `"gate": "clear-text"`, asked in every run that classified its reads, `references/clear-text.md`), the
  label of every place readable in clear text that is CONFIRMED in the ledger, and its answer is YES whenever the ledger
  holds one; no other answer lists `clear_text`, and the clear-text question lists nothing as the threat's; `act_plain` is the act in plain English for the brief's "What to do now". One file per
  answer, never the whole report at once.
- `ir_build.py <project>` writes `data/derived/ir.json`, `ir.md` and `ir-brief.md`; `check_ir.py <project>` must
  pass; the build renders `dist/ir.pdf` and `dist/ir-brief.pdf`.

## What `check_ir.py` refuses

1. A standard question with no answer, an answer twice, an id that is not in the list or `extra`, or an answer that
   is not YES, NO or NOT PROVEN.
2. A YES or NO with no proof; a proof whose file is missing or outside the project; a saved read that did not
   answer; an `evidence` item with no `holder`; a `portal` id that neither `technical.md` nor the appendix holds.
3. A NO on absence without `scope.complete` and at least one `empty` proof with zero rows; a NO with no `basis`.
4. A NOT PROVEN without `why`, `needs` (each with `access`, `grants`, `blocked` and `why_not_us`) and `value`; a
   need marked `rights` for ExtraHop's 422 or Premium Investigation (`elsewhere` and `licence`).
5. A grey word in a finding, `why`, `value`, `shows` or `act`.
6. A figure or date in `ir.md` or `ir-brief.md` (outside code, hashes, ids, addresses, the as-of date and the
   window) that `technical.md` does not hold (it runs `check_pair.py` on each); a brief that does not name `ir.md`
   and `technical.md`.
7. An email address anywhere in either document, or a name from `people`; a name from `people` missing from the
   appendix.
8. An `ir.md` or `ir-brief.md` that differs from what `ir_build.py` writes from the files: never edit either by hand.
9. An answer without `means` or `matters`; a brief with no `cover`; a grey word in `means`, `matters`, `act_plain`
   or the cover; a table whose file is missing or whose column names a key no row has. Rules 6 and 7 hold for
   `ir-brief.md` as they do for `ir.md`.
10. A local reference in either document (`check_local.py`): a file, folder or drive of this run, the skill's
   files, or a hash of our copy of anything.
11. With alert groups: an `alert-groups.json` that is not what `alert_groups.py` computes from its reads; a Q16 NO
   while a related alert or incident is open and untriaged, or while a read behind the groups did not answer; a Q16
   YES with none open and untriaged.

## What it does not do

It never remediates, never contacts the vendor or anyone outside the team, and never decides on notification:
whether personal data in Q6 triggers a duty to notify is Legal's call, and the answer says so. It reads nothing
the pair did not already have the right to read; a gap it cannot close is a NOT PROVEN with its `needs`.
