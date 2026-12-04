---
id: E01-S1
title: "/threats-it's PDF build, VEX check and ATT&CK check let through what their rows say they stop, and its 'no administrator role' safeguard is never checked"
type: breakfix
status: done
stage: Reported
category: threats-it
priority: P1
size: S
maturity: mandate
parent: E01
created: 2026-11-21
mode: solo
updated: 2026-12-03
bundledIn: E01-S3
---

## Goal
Each of the three scripts stops where its row says it does, and a hunt with an account that can change the tenant waits for the analyst's pick.

## Who it's for / the pain
Anyone handed a /threats-it briefing: an old PDF can be shipped as the current one; a VEX set missing evidence passes; a renumbered ATT&CK ID is reported as fine. The analyst is told the account has no admin role, which nothing checks.

## Found (2026-11-21, review of the Confluence space against main v1.71.12; read, not run)
- The page says: TI-28 "Deletes each PDF before rebuilding it and stops the build if any PDF fails or comes out empty"; TI-24 refuses the set when a status lacks its text; TI-12 "an ID ... that now forwards to a different (renumbered) technique, is listed separately with a warning and the script reports failure" (/threats-it: every check)
- The page says: "refused as a set if one is blank where its status needs text ..." and "What limits it: ... every request is a read, the account has no administrator role" (/threats-it: how a threat assessment is done)
- What main does (verified): `make-it/threats-it/templates/build.sh:27-31` no `rm`, pandoc piped to `grep -v '^WARNING' || true`, then `echo "built ..."`; `scripts/openvex.py:27-35` four checks, nothing for `fixed`, no dated impact statement, no next check for under_investigation, an earlier `openvex.json` left in place; `scripts/attack_ids.py:18-35` follows redirects silently, exits 0 with missing IDs; `scripts/tenant_access.py:75` records `roles_wids`, compares nothing.

## Constraints
- Read-only in the tenant stays absolute.
- The admin-role stop is a select ("use a read-only account" / "go ahead, recorded in the report").

## Definition of done
Self-tests: a failing pandoc stops the build and leaves no PDF; a `fixed` without evidence and a `not_affected` without a dated impact statement are refused and no `openvex.json` remains; a redirecting ID fails the check; a token carrying a privileged role ID stops before the first hunt.

## Open questions
None.

## Links
Waits on E02-S110 ("/threats-it can still read 'nothing found' when a query fails: the web hunt's other queries, and the exposure, tenant-access and technique scripts") -- same three scripts and build.sh; the ok/failed rule comes first · via groom 2026-11-24

## Moved
Moved from make-it's board on 2026-11-27, where it was E02-S93, when /threats-it got its own repository (make-it E05-S35). Its words are kept. Paths: make-it's `make-it/threats-it/` is `support/` here. It waited on make-it's E02-S110, which is done (make-it v1.71.27), so it waits on nothing here. The two Confluence page ids in Found are left on make-it's board, because this repository is public.

## Check passed (2026-12-03)
- its own check, as part of /threats-it's report scripts stop where they say they do, and the technical report lists what ran (E01-S3): not written on the bundle
- what showed it:
  > tests/test-threats-it-stops.sh, 52 checks pass (stand-in on 127.0.0.1, stub pandoc): a failing pandoc and an empty PDF stop the build and leave no PDF; a fixed with no evidence and a not_affected with no dated impact statement are refused and no openvex.json remains; a renumbered ATT&CK id (T1086 forwarding to T1059.001) and a missing one fail the check with exit 1; a token carrying the Global Administrator role id stops tenant_access.py with exit 3 before anything is read, and the go-ahead is recorded in access.json.
