---
id: E01-S11
title: "A threat model says which few mitigations remove the most threats, and in what order to fund them"
type: story
status: in-progress
category: threats-it
priority: P2
size: L
mode: solo
parent: E01
created: 2026-12-04
updated: 2026-12-04
pr: [7]
signal: a real model with instances builds with its mitigation map and passes check_model.py and the fact-check
---

## Goal
Every `/threats-it model` run with an instance ends with mitigation leverage: the projects that resolve the most threat and instance pairs, in funding order.

## Constraints (the owner's definitions, 2026-12-04; do not change)
- Unit: the threat and instance pair; denominator every pair; figures as n/d and a percentage to one decimal, split by verdict.
- Resolves only when a dependency is made false on that instance; reduces and detects never count.
- Grouped by deployable project (one owner, one budget line), tagged Technology, Process or People.
- Credit only where it applies; a not-susceptible pair gains nothing; not-assessed pairs always reported apart.
- Owner's picks on the brief's mismatches: the text goes inside the generated threat-model.md plus a generated leverage-appendix.md (a model run still writes no report pair); built against the shipped layout with a synthetic test; the skill moves to American English as its own change.

## Definition of done
- `tests/test-threats-it-leverage.sh`: a 4 by 3 synthetic model with hand-computed answers, and each check's failure case.
- A real model run (the 31-threat, 6-instance run is on another computer, in an older layout) rebuilds with the step.

## Open questions
- The worked run named in the brief was not on this Mac and uses `model/cards/` and report templates; converting it to the shipped layout is not done.

## Captured
> Owner's brief, pasted 2026-12-04: add a "mitigation leverage" step to threat-model mode, so every model run tells its readers which few mitigations remove the most threats and in what order to fund them.
_via /backlog-it · 2026-12-04_
