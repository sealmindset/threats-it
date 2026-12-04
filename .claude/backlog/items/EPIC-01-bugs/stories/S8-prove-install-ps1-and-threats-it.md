---
id: E01-S8
title: "Prove install.ps1 and /threats-it update on a real Windows computer"
type: task
status: backlog
category: threats-it
priority: P2
size: M
parent: E01
created: 2026-12-04
updated: 2026-12-04
---

## Goal
The install, the update check and the unknown-argument refusal are seen working on a real Windows computer.

## Definition of done
- On Windows, `irm https://raw.githubusercontent.com/sealmindset/threats-it/main/install.ps1 | iex` installs the skill on a first install, and the installed files match main.
- On Windows, the update check the skill runs (`$env:THREATS_IT_CHECK = 1; irm .../install.ps1 | iex`) exits 0 when the install is current and 2 when it is older. Both results are seen from Git Bash and from PowerShell.
- On Windows, `.\install.ps1 --chek` exits 1, and the installed files and install record are unchanged afterward.
- On Windows, a failed download exits 1 and leaves the existing install unchanged. A repo test covers this for install.ps1, matching what tests/test-install.sh covers for install.sh.
- Typing `/threats-it update` in Claude Code on Windows ends on the latest version, and the check passes again afterward.
- Every failure found is fixed on its own branch off main, and the exit codes and Windows version tested are recorded on the card.

## Open questions
- Is a Windows computer available? If none is, should this run on a GitHub Actions windows-latest runner or a cloud VM?
- Which shells count as covered: Windows PowerShell 5.1, pwsh 7, Git Bash, or all three?
- Should the failed-download test for install.ps1 run in CI on Windows, or only as a manual step?

## Captured
> Prove /threats-it on a real Windows computer. Nothing in install.ps1 or the skill's Windows path has run on Windows: every check ran under pwsh on macOS. To prove, on Windows: (1) a first install with `irm https://raw.githubusercontent.com/sealmindset/threats-it/main/install.ps1 | iex`; (2) the update check as the skill runs it, `powershell -NoProfile -Command '$env:THREATS_IT_CHECK = 1; irm https://raw.githubusercontent.com/sealmindset/threats-it/main/install.ps1 | iex'`, exit code 0 when current and 2 when older, from both Git Bash and PowerShell; (3) an unknown argument to `.\install.ps1 --chek` exits 1 and changes nothing; (4) a failed download exits 1 (tested for install.sh only, tests/test-install.sh); (5) `/threats-it update` typed in Claude Code on Windows ends on the latest version. Fix what it shows on a branch off main. Needs a Windows computer; the owner has not said one is available.
_via /clear-it · 2026-12-04_

## Scrum Master triage
- type: task · size: M · placement: E01 (confidence 0.8)
- reasoning: This follows up the shipped installer and update fixes (1.3.0 and 1.3.1), which were only checked under pwsh on macOS. That fits E01's defects and follow-up work.
