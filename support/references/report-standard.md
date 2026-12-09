# Report standard (the report-pair standard, applied to threat work)

Every run ships a **pair**, written together from the same derived data, plus a generated appendix and PDFs.

## Rules binding both documents
- **One set of figures, same denominators.** Every figure in the briefing is derivable from the companion.
  `check_pair.py` enforces it (numbers, dates, CVEs) and a `data/derived/headline.json` (generated from the
  derived data, not typed) pins the headline values in both.
- **The briefing names the companion file** (`technical.md`) and the appendix.
- **Coverage limits appear in the briefing**, in plain words. "No evidence of X" is not "X did not happen".
- **Prove it or do not report it.** Each claim traces to an archived raw file, a transcribed source with provenance
  in `data/curated/`, or a query result in `data/raw/tenant-*/`. Every gap names the exact access that closes it.
- **Write them together, not in sequence.** Derive figures once (scripts), then write both documents from the
  derived JSON. Never write the briefing from memory of the companion.
- **Names go in a generated appendix** (servers, apps, repositories, accounts, IOCs, rule names). Generate it with a
  script; state what it deliberately omits.
- **Publish the formats the audience opens.** Markdown is the source of truth; PDFs are build products from the
  committed `scripts/build.sh` (pandoc + WeasyPrint), committed alongside. Read the PDFs back to check rendering.
- Scope words are evidence-bound: never "every", "all", "daily", "in use", "people" unless the query measured exactly
  that. Say "accounts" (not people), "about N" for dcount estimates, "N days in <workspace>" for coverage.

## Leadership briefing (`briefing.md`) — short, behaviour-first
It must not read like a newspaper. Order:
1. **Header**: internal/confidential marking, snapshot date, read-only, names `technical.md`, `appendix.md`, OpenVEX file.
2. **Bottom line** (5–6 bullets): IOC verdict for the organisation; what could not be checked; the detection-gap
   headline; "we do need to act — N items now" with sub-bullets; VEX status count.
   With any workspace or part not assessed (a failed query, a workspace with no access, a partial answer),
   the verdict line is scoped ("in the workspaces searched") and names what was not assessed; it never reads as clean for the whole organisation.
3. **What the attackers did, and where <Org> stands** — one row per attacker *behaviour* (not product):
   `Attacker behaviour | Seen at <Org>? | Would we be alerted? | Our exposure`. Then one paragraph "Indicators checked"
   and one line on workspace-wide detection coverage. Then **Who could do this now**, one line per chain, from
   the chain's section 5 table: who it took before AI help (skill, time), who it takes with it, how fast an AI acting on its own could run
   it against how fast <Org> would notice, and what still
   stands in the way. Marked as an assessment. Leadership should not read "needs a skilled attacker" as "unlikely".
   Then **What the small findings add up to** (`finding-chains.md`): the paths table with each path's status, and
   one line on leads. No steps. In a `chains` run this section leads the briefing. With it, the AI systems table
   (`ai-systems.md`).
4. **Status of each item (VEX)** — `Status | Item | <Org> evidence | Action · owner · when`, Affected rows bold, "now"
   rows first. One-sentence VEX definition above the table.
5. **The six questions, briefly** (required by the standard, 1–4 lines each): what is this; what is the problem;
   what if we don't act (specific clean-up cost); benefits beyond; what is involved (effort, sequence, purchases —
   list every possible cost, never "nothing to buy" unless proven); what we are not claiming (our own security
   testing left out of the hunt, by tool and count; coverage limits,
   inference vs evidence, staleness, retention clocks, read-only, and the account: its token held no directory
   role beyond read-only ones, or, when `access.json` has `identity.privileged_go_ahead` true, it held the roles
   in `identity.roles_not_read_only` and the analyst gave the go-ahead).
Any id of the run's own that the briefing names (a threat, a VEX statement, an incident) is defined by its
generated line, on a line of its own, with no verdict on it. Under "what we are not claiming" goes the one
generated line that says the method is the skill's own, names only the frameworks that were **used**, and points
to `technical.md`, under Frameworks (`frameworks.md`, section 7). Neither is reworded.
Minimum jargon; define any term in place. No product deep-dives — those live in the companion.

## Technical companion (`technical.md`)
**Part A — <Org>** (when tenant evidence was collected):
- S0 Method, identity and access (collector, snapshot, token claims, probe results with error text, workspaces with
  retention and Sentinel onboarding, licences). Then **Identifiers** and **Frameworks**: what each of
  the run's own ids means, the published ids cited with their version and counts, and the table `Framework |
  Relation | In this report | Source and lines`, written by `refs_build.py` between its two marker lines and never
  typed (`frameworks.md`). Then **What ran**: the one table of every search, where it ran
  and its result (found something / found nothing / FAILED / NOT ASSESSED with the reason), written by
  `what_ran.py` from the run's files between its two marker lines. It is in the companion, not the briefing, and
  carries no time, account or version. Never typed or edited: `check_pair.py` fails a table that is missing or
  differs from the files.
- S1 Attack chains, behaviours and <Org> visibility (references/attack-chains.md: diagram + stage table per chain,
  rule-state method, workspace-wide rule counts, "what the chains have in common").
- S2 IOC verdict (table: indicator | query name | scope (tables, window, workspace) | result; then notes on any hits,
  the audit sweep, privileged app writes; verdict paragraph with limits).
- S3 VEX statements (summary table; full statements in appendix and OpenVEX; VEX semantics paragraph).
- S4 Patch state (machines vs MSRC fixed builds; caveats).
- S5 Presence of products the generic analysis treated as out of scope (resources, apps, sign-ins).
- S6 Code inventory (if relevant).
- S7 The threat's pattern inside <Org> (exposure, hardening — not IOC), with actions and owners.
- S8 Other observations. S9 Access gaps and who closes them.
- S10 Paths built from small findings (`finding-chains.md`): inventory counts by source rating, each path in full
  with its status, then the leads.
- S11 AI systems as a target (`ai-systems.md`): inventory, findings, chains, and what could not be seen.
- S13 Vendor assessment (`tpra.md`): the vendor assessed and why that one, every other vendor the feed names with
  `/threats-it --tpra <vendor>`, or that it was skipped with `--no-tpra`.
- S12 Threat models (`threat-model.md`): one line per product the feed names, modelled or not modelled and why, and
  where each model is. In a `--model <subject>` run, first the subject and that the user chose it.
**Part B — Generic** (any Microsoft 365 tenant): B0 method and sources table; B1 triage of the source (sections, CVE
count, product count); B2 corrections and additions to the source (table: brief says | verified position | evidence);
B3 findings summary (grouped, separately counted when fixes differ); B4… findings with What / Where / How and
commands marked "NOT TESTED" unless run; licensing and cost; coverage limits with closers; reproduction; sources.

## Test plan (`test-plan.md`) — when there are paths
`finding-chains.md`, section 4. Its own file and PDF, never attached to the briefing: it is a how-to for attacking
the organisation. Each path with its status, what must be in place before anyone starts, the steps, and the undo.

## Vendor assessment (`tpra.md`, `vendor-questions.md`, `conditions.md`) — every threat-feed run, and a `--tpra` run
`references/tpra.md`. Its own three files and PDFs, written by `tpra_build.py` from the assessment's small files
and never by hand: the Identifiers paragraph and the Frameworks table, the ratings for the seven areas and, unless `--no-ai`, the AI area with its thirty criteria (`tpra-ai.md`), the incidents with their status, each area with its findings,
conditions and open questions, the re-check date, and what it does not show. No briefing, technical companion or
VEX is written in a `--tpra` run with no feed. In a threat-feed run the three files sit beside the report pair.

## Threat model (`threat-model.md`) — when a subject was modelled
`references/threat-model.md`. Three files, each with its PDF, written by `model_build.py` from the model's small
files and never by hand. `threat-model.md`: header, the Identifiers paragraph and the Frameworks table
(`frameworks.md`), Where to start (the projects to fund first, `references/threat-model.md` section 7), then every
card with its verdict and its Susceptibility table. `threats-and-verdicts.md`: the one table of every threat with
its verdict. `leverage-and-coverage.md`: Mitigation leverage, coverage, and what the model does not show. In a `model` run it is the main document, and the briefing and companion are written
only if the user asks for them (then `check_pair.py` applies as usual). In a threat-feed run the briefing carries
one table, `Threat | Instance | Verdict | Decided by | Cheapest fix`, and never the cards. Every mention of a
threat carries its verdict.

## Appendix (`appendix.md`) — generated only
CVE table with applicability; IOC tables; MSRC batch tables and fixed builds; KEV context; org sections (full VEX
statements, machines below fix, repositories, directory exposure tables, audit sweep, rule states by chain,
product presence); a SHA-256 manifest of every file under `data/raw/` and `data/curated/` (a transcription is
evidence too, and a framework row may rest on one); a "deliberately omitted" list.

## Identifiers and frameworks (`data/derived/references.json`) — every run
Written by `refs_build.py` from the derived data and `data/derived/references-head.json` (`frameworks.md`); every
count in it is computed, none is typed. `check_refs.py` fails the build when it is missing, stale or wrong.
- `method`: the skill's reference file the run followed.
- `identifiers`: one entry per id scheme the run made up: `prefix`, `stands_for`, `kind` (threat, dependency,
  instance, project, incident, VEX statement, finding, path), `first`, `last`, `count`, `own` (always true).
- `published_ids`: one entry per published scheme the derived data cites: `scheme`, `version`, `ids` (distinct
  ids), `items_carrying` (threats that carry one; null when the run has no threat model).
- `frameworks`: one row per framework: `name`, `version`, `relation` (`used`, `same_shape`, `comparable` or
  `not_used`), `in_this_report`, `limits` (required for same shape and comparable), `source` (a file under
  `data/raw/` or `data/curated/`), `lines`, `quote`; or, with no source, `not_assessed` and the reason.

## Build and checks
`scripts/build.sh`: project derivation scripts → OpenVEX → `refs_build.py` → `what_ran.py` → `check_pair.py` → `check_refs.py` → pandoc/WeasyPrint PDFs into `dist/`.
A step that fails stops the build; no PDF or OpenVEX file from an earlier run is left, and an empty PDF is a failure.
Tune pipe-table column widths with dash counts in the separator row; continued numbered lists need the
`ol[start]` CSS already in `templates/pdf.css`.
