---
id: E01-S7
title: "The installers refuse an argument they do not know instead of installing"
type: breakfix
status: in-progress
stage: Cause found
category: threats-it
priority: P2
size: XS
mode: solo
parent: E01
created: 2026-12-04
updated: 2026-12-04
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
