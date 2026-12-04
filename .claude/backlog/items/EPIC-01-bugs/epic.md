---
id: E01
title: Bugs
type: epic
status: backlog
category: bugs
priority: P2
created: 2026-11-27
updated: 2026-12-03
---

## Goal
Every /threats-it defect gets a card and goes through Reported → Cause found → Fix ready → Live → Checked.

## Running list: threats-it
- build.sh stops with a Python traceback from check_pair.py when a project has no briefing.md or technical.md, which is what a `model` run with only threat-model.md has (support/templates/build.sh) · found 2026-12-03 in "/threats-it's report scripts stop where they say they do, and the technical report lists what ran (E01-S3)"
- fixed 2026-12-03: "build.sh stops with a Python traceback from check_pair.py" · pull request #2
