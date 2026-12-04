---
id: E01-S10
title: "Make every /threats-it HTTPS script work on a Python with no certificate authorities"
type: breakfix
status: backlog
stage: Reported
category: threats-it
priority: P2
size: S
parent: E01
created: 2026-12-04
updated: 2026-12-04
---

## Definition of done
- On this Mac, each script's simplest read-only HTTPS request (_common.py and its importers, attack_ids.py, kev.py, msrc.py, hunt_web.py, findings_sources.py) was run with python.org Python 3.13.2 using `python3 -I`, and the pass or fail result for each is recorded on the card
- If any script fails with CERTIFICATE_VERIFY_FAILED, tls() moves into _common.py, every urllib HTTPS call (vendor_lookup.py included) uses it, and no script keeps its own copy
- After the change, every script listed above completes its read-only request under `python3 -I` on this Mac
- A test simulates a default SSL context with x509_ca 0 and checks that tls() loads the first system bundle that exists from /etc/ssl/cert.pem, /etc/ssl/certs/ca-certificates.crt or /etc/pki/tls/certs/ca-bundle.crt
- A test checks that the context tls() returns has verify_mode CERT_REQUIRED and check_hostname True, and a grep finds no CERT_NONE, check_hostname=False or _create_unverified_context anywhere in support/scripts
- When no default authorities and no system bundle are found, the request fails with a clear error and certificate checking stays on

## Open questions
- Should the card stay open as a closed-with-evidence check if every script already passes under `python3 -I`, or close immediately with the results recorded?
- Does this ship as its own patch release (1.4.1), or go in with the next change to E01-S9?
- Should Windows, where /etc/ssl paths do not exist, be checked here or added to E01-S8?

## Captured
> Check whether /threats-it's other scripts that fetch over HTTPS fail on a Python that has no certificate authorities of its own. Seen 2026-12-04 on the owner's Mac: python.org Python 3.13.2 run with `python3 -I` loads no authorities (`ssl.create_default_context().cert_store_stats()` gives x509_ca 0; -I also ignores SSL_CERT_FILE), so vendor_lookup.py's HTTPS requests failed with CERTIFICATE_VERIFY_FAILED until it was given a fallback (its tls() function: when the default context holds no authorities, load the system list from /etc/ssl/cert.pem, /etc/ssl/certs/ca-certificates.crt or /etc/pki/tls/certs/ca-bundle.crt; certificate checking stays on). The other scripts that use urllib (_common.py and whatever imports it, attack_ids.py, kev.py, msrc.py, hunt_web.py, findings_sources.py) were not checked. To do: run each one's simplest read-only request on this Mac with `python3 -I`; if any fails the same way, move tls() into _common.py and use it everywhere, with a test. Never turn certificate checking off.
_via /clear-it · 2026-12-04_

## Scrum Master triage
- type: breakfix · size: S · placement: E01 (confidence 0.9)
- reasoning: Follow-up to a confirmed CERTIFICATE_VERIFY_FAILED defect fixed only in vendor_lookup.py; the Bugs epic covers defects and their follow-up work
