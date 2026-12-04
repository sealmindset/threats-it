---
id: E01-S4
title: "Run the first real threat model with /threats-it model <subject> (v1.1.0…"
type: breakfix
status: backlog
stage: Reported
priority: P2
parent: E01
created: 2026-12-03
updated: 2026-12-03
---

## Captured
> Run the first real threat model with /threats-it model <subject> (v1.1.0, merged as ad436ca on 2026-12-03). The new mode and its checker check_model.py have only been run against test fixtures in tests/test-threats-it-model.sh; no real model has been built. Suggested first subject: one of the organisation's own systems that the local profile already holds AWS leads for. What to look for in the run: (1) whether the rounds-until-nothing-new stop rule ends in a sensible number of rounds; (2) whether each card's dependencies can really be settled read-only from AWS Describe/Get/List calls and a code checkout; (3) whether check_model.py passes on a real model.json and whether its document rule (every mention of a threat id carries its verdict) is workable in threat-model.md; (4) whether dist/threat-model.pdf renders the cards and the Susceptibility tables; (5) whether a shipped AWS or code collector script is needed -- none ships today, each project writes its own. Fix what the run shows on a new branch off main.
_via /backlog-it capture · 2026-12-03_

## Scrum Master triage
- not sorted yet -- triage failed: no triage output
- filed under Bugs as a bug so the report is kept; type, size and where it belongs are still to be decided
