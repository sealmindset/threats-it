---
id: E01-S9
title: "/threats-it --tpra <vendor> writes a third-party risk assessment of one vendor"
type: story
status: in-progress
category: threats-it
priority: P2
size: L
mode: solo
parent: E01
created: 2026-12-04
updated: 2026-12-04
pr: [6]
signal: a real --tpra run on a vendor finishes, and its report passes check_tpra.py and the fact-check
---

## Goal
`/threats-it --tpra <vendor> [links or notes]` produces a report for third-party risk management: what is known about a vendor, rated by area on evidence, with questions for the vendor and conditions for using it.

## Who it's for / the pain
The owner, deciding whether to take on or keep a vendor. The example given was an e-commerce platform whose customers' shopper data was exposed through third-party apps, with a script manager and payment page exposure.

## Constraints (the owner's picks, 2026-12-04)
- Scope: the vendor from public sources, the organisation's own use of it (tenant, AWS, code), the vendor's own third parties, and platform features that expose customers.
- Both vendors being evaluated and vendors in use: the run looks for the vendor in the environment first.
- Reach: public documents plus passive lookups (DNS, TLS certificate, security.txt, headers of one page request). Never a scan or a test.
- Links given are leads; the run also searches.
- Incidents: Confirmed needs a primary source; otherwise "Reported, not confirmed", kept, and never enough alone for a High.
- Seven fixed areas, rated High / Medium / Low / Not assessed, each with the conditions that would lower it. No proceed-or-not verdict.
- Outputs: the report, questions for the vendor, contract and setting conditions, a re-check date; Confluence offered after the fact-check, asked every time.

## Definition of done
- `check_tpra.py` refuses an assessment that breaks any rule above; `tests/test-threats-it-tpra.sh` proves each.
- The report is written in small files and assembled by `tpra_build.py`; a stopped run resumes.
- `build.sh` makes the three PDFs for a project that holds only a vendor assessment.
- A real `--tpra` run on a vendor finishes and its report passes the check and the fact-check.

## Open questions
None.

## Captured
> Owner, 2026-12-04: "Let's add an --tpra argument that generates a report specific to the needs of understanding the risk associated with vendor partnership ... This report is specific to third party risks assessment/management."
_via /backlog-it · 2026-12-04_
