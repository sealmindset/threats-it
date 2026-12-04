---
id: E01-S2
title: /threats-it's technical report carries one table of what ran
type: story
status: done
category: threats-it
priority: P2
size: S
created: 2026-11-25
parent: E01
updated: 2026-12-03
bundledIn: E01-S3
---
## Goal
The technical companion holds ONE table of what ran: one row per search, saying what ran, where (the workspace or service), and its result status (found something / found nothing / FAILED / NOT ASSESSED, with the reason). A reader sees in one place what the assessment covers.

## Captured
Owner, 2026-11-25, after comparing /threats-it with his "Proof of Run" page: "Don't need - Timestamp and who ran it, Tool version and configuration, and Which version of the inputs. And this should be in the technical report - One table of what ran".

## Found
The facts already exist but are spread across the run's files (`hunt-summary.json`, `exposure.json`, the `failed_queries` lists, the tenant-access output). No single table lists every search with its status.

## Decisions (owner)
- In the TECHNICAL report, not the leadership briefing and not only the appendix.
- NOT wanted: timestamp and who ran it; tool version and configuration; which version of the inputs.

## Notes
- Built by a script from the files the run already writes: no new searches, no AI judgement. The pair check (`check_pair.py`) should fail a report whose table is missing or disagrees with those files.
- Statuses use the words the skill already uses (FAILED, NOT ASSESSED (no access)); "found nothing" is never shown as clean for a part that was not assessed.
- Proven against stand-in data only: never a real tenant, never `az`.

## Definition of done
- A run on stand-in data produces the table in the technical companion, Markdown and PDF, with one row per search and a true status for each (including a failed one and a no-access workspace).
- A contract test fails if a search that ran is missing from the table, or a failed search shows as found nothing.

## Moved
Moved from make-it's board on 2026-11-27, where it was E02-S115, when /threats-it got its own repository (make-it E05-S35). Its words are kept.

## Check passed (2026-12-03)
- its own check, as part of /threats-it's report scripts stop where they say they do, and the technical report lists what ran (E01-S3): not written on the bundle
- what showed it:
  > tests/test-threats-it-what-ran.sh, 52 checks pass (stand-in on 127.0.0.1): build.sh writes one table into technical.md with one row per search and its true result, including audit_sweep in ws-a FAILED (HTTP 500) and ws-b NOT ASSESSED (no access); check_pair.py fails when a search that ran is missing from the table and when a failed search is shown as found nothing.
