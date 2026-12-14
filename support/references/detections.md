# Detection drafts for blind stages (`detection_build.py`, `check_detections.py`)

A chain's stage table gives each stage its standing detection, from `sentinel_coverage.py`: live, partial, blind,
disabled or none (`references/attack-chains.md`). Q15 ("Would we detect it if it happened again?") is NO wherever one
is not live. Saying so is half the work. The other half is giving the security operations team something to start from:
for every stage no live rule covers, a draft rule keyed on what the attacker has to do there, so the next variant of the
attack is caught by its behaviour rather than by a name that has already changed (owner, 2026-12-14).

A draft is a proposal, never a rule. Every draft is **NOT TESTED; never deployed by the skill**, word for word. The
skill never creates, enables or changes a rule, in Sentinel, Defender or anywhere else, and never runs a draft against
the tenant to see what it would find: whether it fires, how often and on what is the security operations team's to
find out, before anything is turned on.

## When it runs

In every threat-feed run whose chains have a stage table, after `sentinel_coverage.py` (phase 5) and before the
incident-response answers (phase 7b). In a `--ir <project>` run, when the project has a stage table and no drafts yet.
Not in a `model`, `--tpra`, `chains` or `--ndr` run on its own.

## What a draft is

- **One stage, one behaviour.** A draft names the chain and stage it covers, the behaviour in plain words, the ATT&CK
  technique (verified with `attack_ids.py`, like every id in the stage table), the table it reads and the query.
- **Keyed on behaviour, never on an indicator alone.** The query looks for what the stage has to do: a web server's
  worker starting a shell, a new credential on an app, a dev server's process listening beyond localhost, a mass
  read of one store. No IP address, file hash or indicator of the run's is in a draft; the indicator hunt is
  `hunt.py`'s, and an attacker changes indicators first. `check_detections.py` refuses one.
- **Where its data is.** `detection_build.py` works out from `sentinel-coverage.json` whether the table the draft reads
  is collected in any workspace the run read: yes (with the workspaces), no, or not known (the workspaces whose
  ingestion could not be read). When it is not collected, or not known to be, the draft names the log source to turn
  on first (`log_source`): a draft over a table nobody collects detects nothing.
- **Written like the rest of the run.** No grey words in the behaviour; nothing in it calls the draft live, deployed,
  enabled, tested or validated.

## Files

- `data/derived/detections-head.json`: `coverage` (the run's `sentinel-coverage.json` under `data/`), `stages` (every
  stage of every chain: `{"chain", "stage", "behaviour", "technique", "state"}`, the state as the stage table gives it),
  and `indicators` (optional: the run's indicators, which no draft may name).
- `data/derived/detections/<id>.json`: one file per draft, `{"id", "chain", "stage", "technique", "behaviour", "table",
  "query", "log_source"?, "label": "NOT TESTED; never deployed by the skill"}`. One file per draft, never all at once.
- `detection_build.py <project>` writes `data/derived/detections.json` and the section **Detection drafts for blind
  stages** in `technical.md`, between `<!-- detection drafts: written from the run's records, do not edit -->` and
  `<!-- end of detection drafts -->`: the stages with their state and drafts, then each draft with its label, behaviour,
  technique, table, whether it is collected, and the query.
- **Q15 is fed by it.** When there are drafts and Q15's answer file has no `act`, `ir_build.py` writes one: the SOC
  reviews the drafts in that section, and turns on the log sources they need first. An `act` the analyst writes must
  name the section.

## What `check_detections.py` refuses

1. A stage whose standing detection is blind, partial, disabled or none with no draft; a stage with no chain, stage,
   technique or state.
2. A draft without the label `NOT TESTED; never deployed by the skill`, word for word.
3. A draft whose behaviour, title or notes call it live, deployed, enabled, switched on, in production, tested or
   validated; a line elsewhere in `technical.md` that does.
4. A draft for a stage the head does not list; one with no behaviour, table, query or technique; a technique that is
   not an ATT&CK id; a query that does not read its own table.
5. A query keyed on an indicator: an IP address, a file hash, or one of the head's `indicators`.
6. A table not collected, or not known to be, in any workspace read, with no `log_source`.
7. A section in `technical.md` that is not what `detection_build.py` writes.
8. A Q15 `act` that does not name the section, when there are drafts.

## What it does not do

It reads nothing from the tenant: it works from the coverage the run already saved. It deploys nothing, tests nothing
and tunes nothing; a draft that turns out noisy or blind is the security operations team's to change. Containment
(disabling an account, revoking a token, isolating a host) is never the skill's, here or anywhere.
