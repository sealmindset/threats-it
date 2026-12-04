---
id: E01-S5
title: "Write threat cards one file at a time and assemble model.json and threat-model.md with a script"
type: breakfix
status: done
stage: Fix ready
category: threats-it
priority: P1
size: L
mode: solo
parent: E01
created: 2026-12-04
updated: 2026-12-04
pr: [3]
signal: a real /threats-it model run finishes, with one file per card in data/derived/threats/ and threat-model.md written by model_build.py
files: [support/scripts/model_build.py, support/templates/build.sh, support/references/threat-model.md, commands/threats-it.md]
closed_as: shipped-tests-pass
---

## Goal
A threat model run never has to write every card in one response: each card is its own small file, and a script builds `model.json` and `threat-model.md` from them.

## Who it's for / the pain
Anyone running `/threats-it model`: a real run stopped with "The response stopped arriving", and a stopped run loses the whole model.

## Constraints
- `check_model.py` is unchanged and runs on the assembled file.
- The rendered document uses the fixed card layout; the model does not type the cards a second time.

## Definition of done
- The model step writes each settled threat to its own data/derived/threats/<id>.json, plus data/derived/model-head.json holding subject, kind, parts, instances, attack_ids, rounds and categories; no single write contains every threat card.
- A new script builds data/derived/model.json from model-head.json and threats/*.json, and the result passes the unchanged check_model.py.
- The same script renders threat-model.md from model.json in the fixed card layout, and the skill no longer tells the model to type the cards out in prose.
- build.sh runs the new script before check_model.py, and the build stops if either one fails.
- On a run that stopped partway, with some threats/<id>.json files already on disk, a resumed run keeps those cards, writes only the missing ones, and assembles a model.json with no duplicate ids.
- A test in tests/test-threats-it-model.sh covers assembly, rendering and resume using fixture card files.
- A real /threats-it model run on Claude Opus 5.5 finishes without the 'The response stopped arriving' error, and its threat-model.md matches model.json.

## Open questions
- No log confirms that output length caused the error, because the run was on another computer. Should someone get the transcript or log from that machine before the fix, or after it, to confirm the cause?
- What should happen to a threat file that is half-written or doesn't parse when a run resumes: skip it, rewrite it, or stop the run?
- Is the threat id stable from one round to the next? If a later round refines a threat, should it overwrite <id>.json, or should only settled threats be written?
- Does this replace E01-S4 'Run the first real threat model', or should S4 stay open and be re-run after this fix ships?

## Captured
> A real /threats-it model run on Claude Opus 5.5 stopped with "API Error: The response stopped arriving. The response above may be incomplete." The skill asks the model to write every threat card twice in single large writes: once into data/derived/model.json and again as prose in threat-model.md. Change it so (1) each threat is written to its own small file data/derived/threats/<id>.json as soon as it is settled, with a small data/derived/model-head.json for subject, kind, parts, instances, attack_ids, rounds and categories; (2) a new script assembles data/derived/model.json from those files; (3) the same script renders threat-model.md from model.json in the fixed card layout, so the model never types the cards a second time; (4) a run that stopped can resume from the cards already on disk. check_model.py stays as it is and runs on the assembled file. build.sh runs the new script before check_model.py. Owner's go, 2026-12-04. Not confirmed from a log that output length caused the error; the run was on another computer.
_via /backlog-it capture · 2026-12-04_

## Scrum Master triage
- type: breakfix · size: L · placement: E01 (confidence 0.9)
- reasoning: A real /threats-it model run failed, so this is a defect, and defects always go under Bugs.

## Shipped means done (2026-12-04)
- closed on the rule "shipped means done": a fix counts as fixed unless a test proves otherwise
- evidence: pull request #3 merged 2026-12-04; the merge is the release (the repo has no release tag); all 1 of the merge's checks passed
- not confirmed by a real run. If use shows it is not fixed: `/backlog-it reopen E01-S5 <what you saw>`
