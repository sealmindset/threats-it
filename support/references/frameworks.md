# Identifiers and frameworks: what a report may say about them

Two things went wrong in a real report. A reader took the run's own threat labels for a published standard's ids.
And the text said the method was "based on" frameworks it had only been compared with afterward. So every report
now defines the identifiers it makes up, and says, per framework, exactly how it relates to it, with the archived
source and lines. `refs_build.py` writes the text from data; `check_refs.py` fails the build when it is missing
or wrong. None of it is typed into a report.

## 1. The method is the skill's own

The method of a run is the skill's reference file it followed, or each of them when one run has several parts (`threat-model.md`, `tpra.md`, `attack-chains.md`,
`finding-chains.md`). It was not built from a published framework, and no report says it was. Published
frameworks enter a report in one of four ways.

| Relation | Meaning | Words the report may use |
|---|---|---|
| **Used** (`used`) | Ids or a list are taken from it, and its archived copy is in the run | used, taken from, cited from |
| **Same shape** (`same_shape`) | A step works the way the framework describes, but the framework was not used to build the report | works like, has the same shape as; always with the limits |
| **Comparable** (`comparable`) | It lines up only by the analyst's reading; the source does not show the match word for word | lines up with, can be read next to; always with the limits |
| **Not used** (`not_used`) | Named only because a reader may expect it | not used |

Wording rules, which `check_refs.py` holds every document to:
- Only a **used** framework may be described as used, followed, applied or drawn on.
- A same shape or comparable framework "works like" or "lines up with" a step, and the sentence states the limit.
- Never "based on", "complies with", "follows" or "aligned to" for anything that is not used. A report claims
  no compliance with any framework: it is not an audit.
- A framework row never rests on memory. Its source is a file under `data/raw/` or `data/curated/`, its lines
  exist, and its quote is on those lines word for word. Copy the quote out of the archived file, never retype it:
  a straight apostrophe where the source has a curly one fails the check.
- A source that could not be archived keeps its row, reading "not assessed" with the reason. A row is never
  dropped to hide a failed fetch.
- The briefing never says "three angles" for a model that listed threats in more than three rounds. Say how
  many rounds there were, or do not count them.

## 2. Identifiers the run makes up

- **Every threat id is `TM` and a number** (`TM1`, or `TM-01`). TM stands for threat model, whatever the
  subject: a prefix named after the subject reads as someone else's scheme. `check_refs.py` fails any other.
- **Never a prefix a published scheme uses**: `T`, `TA`, `M`, `S`, `G`, `C`, `DS` (MITRE ATT&CK), `AML` (MITRE
  ATLAS), `CVE`, `GHSA`, `CWE`, `CAPEC`, `ASI`, `LLM` (OWASP lists), `D3` (MITRE D3FEND), `RHSA`, `OSV`, `KEV`.
  A threat labelled `T12` reads as an ATT&CK technique to anyone who knows ATT&CK.
- **The skill's other ids** keep their letters, and are defined the same way wherever they appear: `D` for a
  dependency of a threat, `P` for a project in the mitigation map, `I` for an incident in a vendor assessment,
  `V` for a VEX statement. Instance, finding and path ids are the analyst's choice: give the meaning of any
  other prefix under `prefixes` in `references-head.json`. An instance whose id is its own resource name (an id
  that its `name` contains, as `gwprdapi001` in "gwprdapi001: Classic Basic") is the organisation's naming,
  not a numbering of the run's: it gets no id line and needs no prefix (1.21.2; it was given "'gwprdapi' stands
  for None").
- Every document that names one of these ids carries the line that defines it, on a line of its own, before or
  near the first use: "Each threat has a label, TM-01 to TM-31. 'TM' stands for threat model; the labels are this
  run's own numbering, not a published standard's." The line ends with the marker `<!-- id definition -->`,
  which is why `check_model.py` does not ask it for a verdict. `model_build.py` and `tpra_build.py` write it
  into their documents. In `briefing.md` paste it from the build's output, unchanged.
- **Published ids** (ATT&CK, ATLAS, CVE, GHSA, CWE, OWASP list items) are counted from the derived data, never
  typed: how many distinct ids, on how many threats, from which version. ATT&CK ids are matched whole
  (`T1190`, `T1059.001`), so `AML.T0051` is counted as ATLAS and never as ATT&CK.

## 3. What the analyst writes: `data/derived/references-head.json`

```json
{
 "method": "references/threat-model.md",
 "prefixes": {"X": "example system"},
 "published_versions": {"MITRE ATT&CK": "v20.1", "MITRE ATLAS": "5.6.0"},
 "frameworks": [
  {"name": "MITRE ATT&CK", "version": "v20.1", "relation": "used",
   "in_this_report": "Technique ids and names on each threat are taken from it.",
   "source": "data/raw/frameworks-2026-12-04/attack-versions.txt", "lines": [125], "quote": "ATT&CK v20.1"},
  {"name": "Attack trees (Schneier, 1999)", "version": null, "relation": "same_shape",
   "in_this_report": "A verdict works like an AND node: a threat applies only when every dependency holds.",
   "limits": "No tree was drawn and no cost or probability was assigned to a node.",
   "source": "data/raw/frameworks-2026-12-04/schneier-attack-trees.txt", "lines": [70],
   "quote": "The value of an AND node is possible only if all children are possible"},
  {"name": "STRIDE", "version": null, "relation": "not_used",
   "in_this_report": "Not used. Threats were listed in rounds by software, asset and attacker.",
   "source": null, "not_assessed": "no source was archived for it in this run"}
 ]
}
```

`published_versions` gives the version of every versioned scheme the run cites (ATT&CK, ATLAS, CWE, an OWASP
list). Take the ATT&CK version from the `attack_ids.py` output, never from memory.

From this and the derived data, `refs_build.py` writes `data/derived/references.json` (its schema is in
`report-standard.md`), the Identifiers paragraph and the Frameworks table. `build.sh` runs it, then
`check_refs.py`.

## 4. Archiving the sources: `scripts/fetch_frameworks.sh`

Run it in the project before writing a row. It archives each source into `data/raw/frameworks-<date>/`: an HTML
page through `fetch_source.sh` (`.html` and `.txt`), a PDF raw plus `pdftotext -layout` text, an API or raw-file
read as `.raw` with a `.request.txt` holding the request, the status and the time. Every fetch has a line in
`FETCH-LOG.tsv`. It exits 3 when anything failed and names it: that framework's row reads "not assessed".

Cite lines from the `.txt` (or the `.raw`), and **find the lines again in this run's copy**. The numbers below
were read on 2026-12-04; a page that changes moves them, and a version that changes makes the quote wrong.

| Name in the archive | What it shows | Where it was on 2026-12-04 |
|---|---|---|
| `attack-versions.txt` | The current MITRE ATT&CK version | line 125: "ATT&CK v20.1" |
| `atlas-data.raw` | The MITRE ATLAS data and its version | line 6: "version: 5.6.0" |
| `owasp-agentic-top10.txt` | The name of the OWASP list for agentic applications | line 139. The page does not print the item ids (`ASI01`…): cite an item id only from a source that shows it |
| `cisa-kev.txt` | The CISA Known Exploited Vulnerabilities catalog | line 239 |
| `nvd-api.raw` | The NVD CVE API answering, and its format version | line 1: `"format":"NVD_CVE","version":"2.0"` |
| `msrc-api.raw` | The MSRC update API answering | line 1 |
| `openvex-spec.raw` | The OpenVEX specification and its version | line 1: "# OpenVEX Specification v0.2.0" |
| `schneier-attack-trees.txt` | AND and OR nodes | lines 68 and 70 |
| `fips-199.txt` | The definitions of a loss of confidentiality, integrity and availability | lines 162, 167 and 171 |
| `cvss-v3.1.txt` | The names of the exploitability metrics | lines 440, 477, 509 and 534 |
| `nist-sp-800-30r1.txt` | The five-level likelihood scale | line 4542 (Table G-5) and the rows under it |
| `shostack-contents.raw` | The Library of Congress record for *Threat Modeling: Designing for Security* | line 107, the contents note |

**Books.** A book is cited only from a legitimate copy: one the organization holds, or a library catalog's
record of it, and never a pirated copy or a summary site.
The catalog record above lists only the five part titles ("Part II. Finding threats" among them), not chapters. So a row for the book can say no more than
that, unless the run has a legitimate copy to quote from.

## 5. The usual rows, by kind of run

Start from these, then add whatever else the run really cites. Every row still needs this run's archive.

**A threat-feed run.** Used: MITRE ATT&CK (technique ids, verified by `attack_ids.py`), the CISA KEV catalog
(`kev.py`), the MSRC API (`msrc.py`), NVD and the CVE record (CVE details), OpenVEX v0.2.0 (the format
`openvex.py` writes). These are data sources and one file format. None of them is a method.

**Attack chains and finding chains.** Used: MITRE ATT&CK, for the stage ids. The chain itself is the skill's
(`attack-chains.md`, `finding-chains.md`).

**A threat model.** Used: MITRE ATT&CK for technique ids; MITRE ATLAS as well when the subject is an AI system
and a card cites an ATLAS id (`ai-systems.md`). The OWASP list for agentic applications is **not used** unless
a card cites one of its items from an archived source: the skill does not list threats from it. For the method
itself:

| Framework | Relation | What works like it | Limits to state |
|---|---|---|---|
| Attack trees (Schneier, 1999) | Same shape | The verdict rule: a threat applies only when every dependency holds, as an AND node is possible only if all its children are | No tree is drawn; no OR alternatives, costs or probabilities are worked out |
| FIPS 199 | Same shape | Round 2 asks what can be read, changed, destroyed or withheld, the same three losses FIPS 199 defines | The model assigns no low, moderate or high impact level and categorizes no system |
| CVSS v3.1 | Same shape | The card records attack vector, attack complexity, privileges required and user interaction, under the names CVSS uses | No score or vector string is calculated, and the other metrics are not recorded |
| NIST SP 800-30 Rev. 1 | Comparable | The card gives a likelihood | Three levels here against five there; here it is the analyst's assessment of the unprotected case, not the standard's combination of initiation and impact likelihood; no risk level is derived |
| *Threat Modeling* (Shostack, 2014) | Comparable | Threats are listed in rounds by software, asset and attacker | Only the catalog's part titles were read; no chapter is cited and STRIDE is not applied |

**A vendor assessment.** The seven areas are the skill's own list (`tpra.md`, section 5). They were not taken
from a published questionnaire or standard, and the report says so. A row is added only for what the run
really cites: a standard the vendor claims a certificate for is a claim of the vendor's, reported as such, and
its relation is "not used".

## 6. The organization's own method pages

When the profile names the organization's own threat-modeling method pages ("Own threat-modeling method pages"
in `environment.md`), read them read-only and transcribe what the row needs into `data/curated/<name>.json`
with provenance (the page's title, its address, the date read, and the text copied word for word). Add a row
for each. The relation is usually "not used": the run followed the skill's method, not the organization's.
Say "same shape" only for a step that really works the same way, with its limits. `data/curated/` is listed
in the appendix's manifest with `data/raw/`, so the transcription is fingerprinted too.

## 7. In the documents

- `technical.md`, under S0: these two lines, with nothing between them. `refs_build.py` writes the Identifiers
  paragraph and the Frameworks table there on every build.

      <!-- identifiers and frameworks: generated from the run's references, do not edit by hand -->
      <!-- end of identifiers and frameworks -->

- `threat-model.md` and `tpra.md`: the same text, in the header, written by their builders.
- `briefing.md`: the definition line for each id it names, and under "What we are not claiming" the one
  generated line that says the method is the skill's own, names only the **used** frameworks, and points to
  `technical.md`, under Frameworks. Paste both from `check_refs.py`'s message; do not
  reword them. A count of ids or frameworks in the briefing must also be in the companion (`check_pair.py`).
- An older project with no `references-head.json` fails `check_refs.py`, which says what to add.
