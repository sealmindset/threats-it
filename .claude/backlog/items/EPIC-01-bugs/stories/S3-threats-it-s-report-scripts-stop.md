---
id: E01-S3
title: "/threats-it's report scripts stop where they say they do, and the technical report lists what ran"
type: breakfix
status: done
stage: Fix ready
category: threats-it
priority: P1
size: L
ground: same file
parent: E01
created: 2026-11-25
updated: 2026-12-04
bundles: [E01-S1, E01-S2]
pr: [2]
signal: A real run with an administrator account stops at tenant_access.py with a STOP line before any hunt, and technical.md holds one table with a row for every search and FAILED or NOT ASSESSED where a search did not answer
files: [commands/threats-it.md, support/scripts/what_ran.py, support/scripts/check_pair.py, support/scripts/exposure.py, support/scripts/openvex.py, support/scripts/attack_ids.py, support/scripts/tenant_access.py, support/templates/build.sh, support/references/report-standard.md, support/references/tenant-assessment.md, support/references/fact-check.md, support/references/vex.md, tests/stand-in/az, tests/stand-in/server.py, tests/test-threats-it-failed-queries.sh, tests/test-threats-it-stops.sh, tests/test-threats-it-what-ran.sh, CHANGELOG.md, VERSION]
closed_as: shipped-tests-pass
---

## Goal
One piece of work -- one lane, one pull request -- that does these 2 cards together, without watering any of them down:
each keeps its own check below and closes only when that check passes.

## Why together
- ground: same file
- both change /threats-it's report build and its pair check. Owner's pick, 2026-11-25.

## Parts
- [ ] /threats-it's PDF build, VEX check and ATT&CK check let through what their rows say they stop, and its 'no administrator role' safeguard is never checked (E01-S1, was E02-S93) -- check: a failing PDF build leaves no PDF; a VEX statement without its evidence is refused; a redirecting ATT&CK id fails; a hunt with an account that can change the tenant waits for the analyst's pick
- [ ] /threats-it's technical report carries one table of what ran (E01-S2, was E02-S115) -- check: a run on stand-in data puts one table of what ran in the technical report, one row per search with a true status; a contract test fails on a missing search or a failed one shown as found nothing

## Definition of done
Every part's own check has passed, each recorded with `part-done`; then the bundle closes like any card
(released, tests pass). `unbundle` puts the parts back in line as they were.

## Moved
Moved from make-it's board on 2026-11-27, where it was E02-S119, when /threats-it got its own repository (make-it E05-S35). Its words are kept; its parts are E01-S1 (was E02-S93) and E01-S2 (was E02-S115).

## Dispatch (2026-12-03)
- auto-dispatched by /backlog-it dispatch
- verdict at dispatch: not reconciled; findings date from 2026-11-21 and are re-checked against main first

## Shipped means done (2026-12-04)
- closed on the rule "shipped means done": a fix counts as fixed unless a test proves otherwise
- evidence: pull request #2 merged 2026-12-04; the merge is the release (the repo has no release tag); all 1 of the merge's checks passed
- not confirmed by a real run. If use shows it is not fixed: `/backlog-it reopen E01-S3 <what you saw>`
