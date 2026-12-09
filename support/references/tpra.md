# Third-party risk assessment (`--tpra <vendor>`)

One vendor, assessed for the risk of depending on it: what has happened to it, how it handles data, what it is
given access to, who it depends on in turn, and what its product lets happen on the customer's side. Every claim
rests on an archived source or a read-only query. Nothing of the vendor's is scanned or tested, ever.

It runs two ways, and writes `tpra.md`, `vendor-questions.md` and `conditions.md` in both:
- **`/threats-it --tpra <vendor>`** (no threat feed): its own run, like `model`, with no report pair.
- **Inside every threat-feed run** (phase 5d), unless `--no-tpra` was given: of the vendor of the product the
  feed is mainly about, or of the vendor named with `--tpra`. One vendor per project; every other vendor the
  feed names is listed with `/threats-it --tpra <vendor>`. Before the run starts the user is told which vendor
  and domains will get the passive lookups of section 3, and whether the AI part runs. The briefing carries one
  line: the vendor, how many of its areas are rated high, and where the assessment is. It never carries the
  ratings table.
- **The AI part** (`references/tpra-ai.md`) runs in both, unless `--no-ai` was given: it settles whether the
  vendor's solution uses AI and, when it does (or the owner says so with `--ai`), answers thirty criteria from
  evidence or as questions for the vendor, in an eighth area, AI in the solution.

 The decision to use, keep or drop the vendor is the owner's; this report never makes it.

## 1. The vendor and the leads

- Input: `--tpra <vendor>` and, optionally, links or notes. The vendor is a company name or its domain; settle
  the company's own domains first (the product, the admin console, the status page) and list them.
- Links and notes the owner gives are leads, not facts. Archive each with `fetch_source.sh`; a link that cannot
  be fetched is listed as failed with its status, never dropped.
- Then search for more: incidents and breaches, the vendor's own statements, regulator filings and breach
  notices, advisories and CVEs in the vendor's product, its security, trust, status and subprocessor pages, its
  documentation for the features that touch the customer's side, its app or plugin marketplace. Archive what is
  used (`references/sources.md`).

## 2. Is the vendor in the environment?

Look for the vendor read-only in the Microsoft tenant (enterprise apps and their permissions, sign-ins), the AWS
account and the code (scripts loaded from its domains, API keys by name, webhooks, SDKs). As everywhere in this skill, a name match alone is not presence: an app registration with no sign-ins, or a dependency nobody imports, is a lead.
- **found**: list each place it is used, with the evidence file. This is an existing-vendor assessment, and
  findings may be about the organisation's own exposure.
- **not found**: the searches answered and found nothing; they are in evidence. A pre-contract assessment.
- **not checked**: a search failed or there was no access. Say why. A failed query is not "not found".
Unless it is found, no exposure of the organisation's own is claimed anywhere in the report.

## 3. What may be asked of the vendor's own systems

Public documents, and the passive lookups in `vendor_lookup.py <domain> <outdir>`, once per domain: DNS records,
the TLS certificate, the response headers of one request for the home page, and `security.txt`. Write them to
`data/raw/vendor/<domain>/`. No redirect is followed, nothing is retried, no other path, port or host is asked.
Never sign in, never submit a form, never run a scanner, never fetch a customer's storefront or tenant to look
for the vendor's flaws. A lookup that did not answer is named as failed (exit 3) and what rests on it reads not
assessed.

## 4. Incidents

One entry per incident, with its date, what happened, and whose data.
- **Confirmed** needs a primary source in evidence: the vendor's own statement, a regulator filing, or a breach
  notice. The news reports go beside it as sources.
- **Reported, not confirmed** is everything else: published by others only, each source archived. It stays in
  the report with its label, and it never makes an area high by itself.
Every incident found is listed under Incident history. None is left out because it is unconfirmed, old or
disputed; say which it is.

## 5. The seven areas, the AI area, and their ratings

| Key | Area | What it covers |
|---|---|---|
| `incident-history` | Incident history | Breaches and incidents, how the vendor disclosed and handled them |
| `data-handling` | Data handling | What data it gets, where it is kept, retention, encryption, its data processing terms |
| `access-integration` | Access and integration | What the vendor is given: sign-in, API keys, permissions, scripts it runs on our pages |
| `fourth-parties` | Fourth parties | Its subprocessors, and the apps, plugins and partners on its platform that reach customer data |
| `platform-exposure` | Platform exposure | Features of its product that let something happen on the customer's side (a script manager, app permissions, a payment page that loads third-party code), from its own documentation |
| `resilience` | Resilience | Availability history, status page, recovery commitments |
| `compliance-claims` | Compliance claims | Certifications and attestations it claims, and whether the claim can be seen (a report, a registry entry) |
| `ai-use` | AI in the solution | Whether the solution uses AI, and the thirty AI criteria (`references/tpra-ai.md`); left out only with `--no-ai` |

Each area is rated, and the rating is held to its findings:
- **High**: a confirmed incident in this area, or an exposure of the organisation's own shown in tenant, AWS or
  code evidence.
- **Medium**: at least one finding in evidence that raises the risk, short of the above. Reported-only incidents
  top out here.
- **Low**: at least one finding in evidence, and nothing found that raises the risk.
- **Not assessed**: public evidence does not reach it. Say why, who closes it, and put the question to the
  vendor.
A finding is one of: `incident` (names the incident), `exposure` (the organisation's own, with tenant, AWS or
code evidence), `document` (an archived page) or `lookup` (a `vendor_lookup.py` result). High and Medium each
carry at least one condition that would lower the rating: a `contract` term to ask the vendor for, or a
`setting` the organisation can change itself. A vendor's page shows what the vendor claims; word it that way.

## 6. Where it goes: small files, then the script

**Write it in small files, one item per answer.** A whole report in one answer is long enough to be cut off.
- `data/derived/tpra-head.json`: `vendor`, `domains`, `snapshot` (the date of the evidence), `environment`
  (`{status, evidence, reason}`), `instances` (each `{id, name, evidence}`, only when found), `leads` (each
  `{url, archived}` or `{url, failed}`), `recheck` (`{date, triggers}`) and `ai` (whether the solution uses AI,
  `references/tpra-ai.md`, section 2). Write it when the vendor is settled.
- `data/derived/tpra/incidents/<id>.json`: one small file per incident, named by its id (`I1.json`): `id`,
  `title`, `date`, `summary`, `status` (`confirmed` or `reported`), `primary` (an evidence file or null) and
  `sources`.
- `data/derived/tpra/areas/<key>.json`: one small file per area, named by its key: `area`, `rating`, `basis`
  (one or two sentences), `findings` (each `{kind, text, evidence}` or `{kind: "incident", incident, text}`),
  `conditions` (each `{kind, text}`), `questions`, and for not assessed `reason` and `closes`.
- `data/derived/tpra/ai/<key>.json`: one small file per AI criterion, named by its key, when the solution uses AI
  or the owner said so with `--ai` (`references/tpra-ai.md`, section 4).
- `scripts/tpra_build.py <project>` puts `data/derived/tpra.json` together and writes `tpra.md`,
  `vendor-questions.md` and `conditions.md`. They are never typed by hand and never edited: change the small
  file and run it again. `scripts/check_tpra.py <project>` then refuses an assessment that claims more than its
  evidence. `build.sh` runs both and makes the three PDFs.
- **A run that stopped** picks up from what is on disk: run `tpra_build.py` to see what is there (it names a
  file that was cut off: write that one again), and go on with the areas not yet written.

- `data/derived/references-head.json`: the method (`references/tpra.md`, with `references/tpra-ai.md` when the AI
  part ran) and one row per published framework the assessment really cites, each with its archived source
  (`frameworks.md`). The areas and the AI criteria are the skill's own lists, not a published standard's, and the
  report says so. `tpra_build.py` puts the Identifiers paragraph (the
  incident ids `I1`… are this run's own numbering) and the Frameworks table in the header of `tpra.md`;
  `check_refs.py` fails the build without them.

## 7. The re-check, and publishing

- The report names a re-check date (a year at most; sooner for a High area) and what would bring it forward: a
  new incident, a change of ownership, a new subprocessor, a renewal.
- The independent fact-check (`references/fact-check.md`) runs before anything leaves the machine.
- Then offer Confluence, asked every time with a select, never assumed from an earlier run: the space, the
  parent page, and which of the three documents. `vendor-questions.md` is written to be sent to the vendor;
  sending it is the owner's act, never the skill's.

## 8. What this does not show

Only what is public and what the organisation's own read-only evidence shows, on the snapshot date. A vendor's
controls behind its login, its unpublished incidents and the truth of its claims are not visible from here; they
are what the questions are for.
