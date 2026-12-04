---
id: E01-S6
title: "/threats-it update checks for a newer version, shows what is new, and installs it"
type: story
status: done
category: threats-it
priority: P2
size: S
mode: solo
parent: E01
created: 2026-12-04
updated: 2026-12-04
pr: [4]
signal: /threats-it update on a computer with an older version ends on the new version, with what is new shown first
---

## Goal
Typing `/threats-it update` updates the skill the way `/make-it update` updates make-it: it checks, says what is new, installs, and stops.

## Who it's for / the pain
Anyone with /threats-it installed: today the only way to update is to know and run the installer's curl line again.

## Constraints
- One code path: the update runs the same installer. The check is `install.sh --check` (`install.ps1 --check` on Windows) and compares file content, not only the version number.
- It shows the changelog entries newer than the installed version before it installs.
- It never passes `--overwrite` by itself: a file changed by hand is named and the owner picks.
- `update` never continues into a threat run.

## Definition of done
- `install.sh --check` and `install.ps1 --check` change nothing and exit 0 when every installed file matches the latest, 2 when an update is available (with the installed and latest versions and what is new), 1 when the check could not be made.
- `/threats-it update` is caught before any phase and follows check, show, install, re-check, stop.
- tests/test-install.sh proves the three exit codes for both installers.

## Open questions
None.

## Captured
> Owner, 2026-12-04: "Can I update /threats-it the same way as we can with /make-it update" ... "yes, build it".
_via /backlog-it · 2026-12-04_

## Answers
Seen on 2026-12-04: a real update on this Mac from 1.3.0 to 1.3.1 through the public installer. The check exited 2 and showed both versions and the 1.3.1 changelog entry; the install ran; the second check exited 0.
