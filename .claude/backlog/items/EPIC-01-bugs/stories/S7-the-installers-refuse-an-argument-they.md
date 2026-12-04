---
id: E01-S7
title: "The installers refuse an argument they do not know instead of installing"
type: breakfix
status: done
stage: Fix ready
category: threats-it
priority: P2
size: XS
mode: solo
parent: E01
created: 2026-12-04
updated: 2026-12-04
pr: [5]
closed_as: shipped-tests-pass
---

## Goal
`install.sh` and `install.ps1` stop with exit 1, naming the argument, when given one they do not know. Nothing is installed.

## Who it's for / the pain
Anyone running the installer with a flag: on 2026-12-04 an installer from before `--check` existed was served from the raw-file cache, ignored `--check`, and installed when only a check was asked for.

## Definition of done
- An unknown argument to either installer exits 1, names the argument and the known ones, and changes nothing.
- `--overwrite` and `--check` work as before.
- tests/test-install.sh proves it for both installers.

## Open questions
None.

## Captured
> Owner, 2026-12-04: asked to bring threats-it in line with the new rule "Unknown installer arguments are refused, never ignored" -- "yes, build it".
_via /backlog-it · 2026-12-04_

## Shipped means done (2026-12-04)
- closed on the rule "shipped means done": a fix counts as fixed unless a test proves otherwise
- evidence: pull request #5 merged 2026-12-04; the merge is the release (the repo has no release tag); all 1 of the merge's checks passed
- not confirmed by a real run. If use shows it is not fixed: `/backlog-it reopen E01-S7 <what you saw>`
