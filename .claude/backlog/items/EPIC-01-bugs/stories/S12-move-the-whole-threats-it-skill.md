---
id: E01-S12
title: "Move the whole /threats-it skill to American English"
type: task
status: backlog
category: threats-it
priority: P3
size: M
parent: E01
created: 2026-12-04
updated: 2026-12-04
---

## Goal
The skill's own text, references, templates and generated report wording use American spelling throughout (organization, modeled, and so on).

## Constraints
- Its own pull request. File names, JSON keys, environment variable names (`THREATS_IT_ORG`) and anything a project on disk already depends on do not change.
- Tests that grep for British spellings change with the text they check; say which in the pull request.

## Definition of done
- No British spelling left in `commands/`, `support/`, `README.md`, `docs/`; all tests pass.

## Captured
> Owner, 2026-12-04, asked which spelling the new step should use: "American everywhere".
_via /backlog-it · 2026-12-04_
