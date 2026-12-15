# Threat model: every threat a subject could face, and which ones it does

An advisory says what one attack did. A threat model says what could be done to a subject at all, and then, from
evidence, which of those threats this organisation's copy of it is open to. The first half is reasoning and is
marked as such. The second half is measured, or it reads "not assessed".

It runs three ways:
- **`/threats-it model <subject>`** (no threat feed): one subject. Phases 0, 5, 5c, 7, 8, 9; project slug
  `model-<subject>`. Phases 1–3 run only to archive the sources a card cites.
- **Inside every threat-feed run** (phase 5c, after phase 5 has settled presence), unless `--no-model` was given.
  A project holds one model. Its subject is the product the feed is mainly about, and it is modelled only when
  confirmed present in the environment: otherwise it is listed as "not present, not modelled", or "presence not
  assessed, not modelled" when the presence check itself failed, with the evidence for that line. A product is
  never modelled because of its name alone.
- **`/threats-it <feed> --model <subject>`**: the same run, and the model is of the subject named.
  The subject is the user's choice: the feed need not name it. Treat it as section 1 says (an own system, or a
  technology looked for in the environment first; not found means a generic model with no verdict).
- In both, every other product the feed names is listed as "present, not modelled in this run" or "not present,
  not modelled", with `/threats-it model <product>` as the way to model it. With `--no-model`, S12 says the model
  was skipped and by which flag.

## 1. The subject

Two kinds, recorded as `kind` in `data/derived/model.json`:
- **`own system`**: something the organisation runs and this run can read (an application, an API, an account, a
  repository, the tenant). Its instances are the deployed copies this run found, each with presence evidence.
- **`technology`**: a product or pattern by name ("an object store behind a CDN"). Look for it in the
  environment first: the profile (leads, not facts), then the tenant, the AWS account and the code. A name match is
  a name hint, the weakest rung of the presence ladder (`tenant-assessment.md`): confirm each instance from a
  resource, a permission, a sign-in or the code before it becomes an instance. Found: assess each instance.
  Not found: the model is a **generic model, not assessed against any system**. It carries no verdict at all,
  every card says so, and the header says where this run looked.

Break the subject into its parts before listing threats (entry points, identities, data stores, the flows between
them, what it depends on). Keep the list in the model's header: it is what the threats are checked against.

## 2. Listing the threats

- **Start from the worst case.** List threats as if the subject were reachable by anyone, on default settings,
  with no safeguard. A safeguard is never a reason to leave a threat out: it is what the verdict measures
  (section 4). Otherwise a threat disappears because someone assumed a control that is not there.
- **Work in rounds, until a round adds no new threat.** Round 1: what can be done to the software (its inputs,
  its logic, its dependencies). Round 2: what can be done to each asset it holds (read, changed, destroyed,
  withheld). Round 3: what each kind of attacker would try (anyone on the internet, a signed-in user, an insider,
  a supplier). Then one round per category below that still has no card. Record each round and how many new
  threats it added in `rounds`; the model is finished when the last one added 0. There is no target count.
- **Every threat id is `TM` and a number** (`TM1`, or `TM-01`): TM stands for threat model, whatever the subject.
  Never a prefix named after the subject, and never one a published scheme uses (`T`, `TA`, `M`, `AML`, `CVE`,
  `CWE`, `ASI` and the rest of the list in `frameworks.md`, section 2): a threat labelled `T12` reads as an
  ATT&CK technique.
- **Merge duplicates.** Two cards are one threat when they describe one weakness and one fix. "Interception",
  "man-in-the-middle" and "eavesdropping" on the same unencrypted link are one card. A merged card does not
  count as new.
- **Categories** (each one gets a card, or one line saying why none applies to this subject): Authentication,
  Authorization, Input Validation, Data Exposure, Encryption, Session Management, Network Security,
  Configuration, API Security, Dependency Security, Logging/Monitoring, Error Handling. An AI system as the
  subject also follows `ai-systems.md`.
- The organisation's own security testing is never a threat (`tenant-assessment.md`).

## 3. The card

One per threat, in this order. Every `<...>` is filled in for this subject; nothing is left as a placeholder.

```
## Threat: <id> <Title>

**Description:** <why this is a threat to this subject and how it shows up>

**Tactics, Techniques, and Procedures (TTPs):**
- **Tactic(s):** <ATT&CK tactic, as named on the technique's page>
- **Technique(s):** <verified id and name>
- **Procedure(s):** <what the attacker does, in plain words>

**Risk:**
- **Attack Vector:** Network | Adjacent | Local | Physical
- **Attack Complexity:** Low | High
- **Privileges Required:** None | Low | High
- **User Interaction:** None | Required
- **Ease of exploitation:** Low | Moderate | High (real-world | PoC | theoretical)

**Real-World Example:** <incident, with its archived source> | no verified example

**Impact if Exploited:** <confidentiality, integrity, availability, the business>

**Threat Actor:** Cybercriminal | Insider | Nation-state | Hacktivist

**Attack Vector:** <where the attack starts: an endpoint, a token, a setting>

**Detection and Response:** <the signal, and the first response step>

**Likelihood:** High | Medium | Low (an assessment, for the unprotected case)

**Dependencies:**
- D1: <a condition that must hold for the attack to work>
- D2: <...>

**Mitigation(s):**
- <one action per line, using controls that exist in the subject's own platform>

**Log & Monitor:**
- <log source, rule or query in the subject's own platform>

**Susceptibility:**
| Instance | Verdict | Decided by | Evidence | Checked |
|---|---|---|---|---|
| <name> | Susceptible / Not susceptible / Not assessed | <D1 present; D2 present> | <file under data/raw/> | <date> |
```

Rules for the fields:
- **Techniques are verified, never cited from memory.** Every ATT&CK id goes through `attack_ids.py` and the
  card uses the name it returned; the tactic is the one on that page. An ATLAS id needs its page archived
  (`ai-systems.md`). An id that is missing or failed is not on the card.
- **Real-World Example** is a real incident that used this technique against this kind of subject, with a
  source archived in this project (`sources.md`) that says so. The incident's date and what happened are quoted
  from that source. No such source: the field reads "no verified example". "real-world" ease of exploitation needs
  one too; without it the basis is PoC or theoretical.
- **Mitigations and Log & Monitor** name controls in the subject's own platform (the cloud provider's services,
  the operating system's features). A control from outside it is marked "(external)". One action per line.
- **Dependencies** are written so each can be checked: "the listener accepts plain HTTP", not "weak transport
  security". They are what section 4 measures.
- No working exploit code, payloads or credentials, on a card or anywhere else. Name the weakness and the fix.
- The app's "Social trends" field is left out: nothing this skill can archive measures it.

## 4. Susceptibility

Only a read-only check decides a verdict: never the worst-case assumption the list started from, never what
such systems are usually like, and never from what the owner says about the system. One verdict per card per instance.

| Verdict | When | Must carry |
|---|---|---|
| **Susceptible** | Every dependency on the card was checked and found present | each check's evidence file |
| **Not susceptible** | At least one dependency was checked and found absent, and the check covered the place that dependency would live | that check's evidence file |
| **Not assessed** | Anything else: a dependency not checked, a query that failed, a place this run cannot read | why, and who or what check closes it |

- "Probably", "likely" and "partially" are not verdicts. A card with one dependency present and one unread is
  not assessed, and its row says which dependency is open.
- Susceptible means the conditions are in place. It never means exploited, and nobody has tried it: this skill
  never tests a threat. A real indicator found on the way stops the run like any other.
- A failed query is not a result (the skill's own rule): whatever rested on it is not assessed.
- A safeguard found in place makes a dependency absent only when the evidence shows it applies to this
  instance (the rule is attached, the policy is enforced), not that it merely exists in the account.

Where the checks come from (`source` on each check):
- **`tenant`**: the Microsoft tenant, with the scripts and rules of `tenant-assessment.md`.
- **`aws`**: the organisation's AWS accounts, with Describe, Get and List calls only. No call that changes
  anything, no reading of secret values, no connection to a database or a host. Save every response raw with its
  request, status and time under `data/raw/aws-<date>/`; a call that was refused or cut off is not assessed. The
  profile says which accounts and regions exist and how they are read.
- **`code`**: a local checkout of the subject's repository. Read it, never run it or its build. Record the
  remote, the commit and, for each check, the file, the lines and the quoted text under `data/raw/code-<repo>/`.
  A manifest is not a deployment: a verdict that rests on code alone is worded "in the code at `<commit>`", and when
  the deployed version is known to differ or is not known, the header says so.

## 5. Where it goes

**Write it in small files, one card per answer.** A whole model in one answer is long enough for the answer to
be cut off, and then all of it is lost. So the model is kept as:
- `data/derived/model-head.json`: `subject`, `kind`, `parts`, `snapshot` (the date of the evidence), `instances`
  (each `{id, name, presence_evidence}`), `attack_ids` (the `attack_ids.py` output), `rounds` (each
  `{round, lens, new}`) and `categories` (each `{category, threats}` or `{category, none_because}`). Write it
  when the subject is settled, and again after each round.
- `data/derived/threats/<id>.json`: one small file per threat, named by its id (`TM1.json`), written as soon as
  that card is settled and never together with another card. It holds the card's fields (`id`, `title`,
  `description`, `tactics`, `techniques` of `{id, evidence?}`, `procedure`, `risk` with `ease_basis`, `example`
  of `{text, source}` or null, `impact`, `threat_actor`, `entry_point`, `detection_response`, `likelihood`,
  `dependencies` of `{id, text}`, `mitigations`, `log_monitor`) and `verdicts`, each `{instance, verdict, checks`
  of `{dependency, result, source, evidence}`, `reason`, `closes}`. A card that changes is written again whole;
  a card merged into another has its file removed. Write a card first with no verdicts if its checks come
  later, then again when they are settled.
- `scripts/model_build.py <project>` puts `data/derived/model.json` together from those files and writes
  `threat-model.md` from it. Both are never typed by hand, and never edited: change a card's file and run it
  again. `scripts/check_model.py <project>` then refuses a model that claims more than its evidence. `build.sh`
  runs both.
- **A run that stopped** picks up from what is on disk: read `model-head.json` and the files in `threats/`, run
  `model_build.py` to see what is there (it names a card file that was cut off: write that one again), and go on
  from the round that was open. Never start the list again from nothing.
- Three documents, each with its PDF, as the script writes them:
  - `threat-model.md`: a header (subject, kind, parts, instances and how each was found, snapshot date), Where
    to start when there is a mitigation map, then every card. Each card opens with its verdict.
  - `threats-and-verdicts.md`: the one table of every threat with its verdict, on its own.
  - `leverage-and-coverage.md`: Mitigation leverage when there is a map, then coverage (the rounds, and each
    category with its cards or why none applies), then section 6. The main document says where these two are.
  - `what-the-model-revealed.md`, a fourth, when beliefs were put to the model (section 8).
- In a threat-feed run, also: `technical.md` Part A, S12, with one line per product modelled or not modelled and
  why; `briefing.md`, one table, `Threat | Instance | Verdict | Decided by | Cheapest fix`, susceptible rows
  first, one threat per row, and the count not assessed. The briefing never carries the cards.
- Every mention of a threat by id, in every document, carries its verdict (or "generic model").

**Publishing to Confluence.** After the fact-check, offer it; never do it unasked. It is sent outside this
machine, so it is high-stakes (`asking.md`) and asked every time: the ask names the space, says that
susceptibility verdicts map the organisation's gaps for everyone who can read that space, and offers the whole
model, the model with the Susceptibility blocks removed, or no. The page is built from the model's three documents
after its own fact-check pass (`fact-check.md`), with the session's Confluence connector; with none, hand over
the Markdown. Record what was published, where and when in the project README.

- `data/derived/references-head.json`: the method, the versions of the published ids the cards cite, and one row
  per framework the model relates to, each with its archived source (`frameworks.md`; its section 5 has the usual
  rows for a model, and what each may claim). `model_build.py` then puts the Identifiers paragraph and the
  Frameworks table in the header of `threat-model.md`, the line that defines each id at the top of the other two, and `check_refs.py` fails the build without them.

## 6. What this does not show

Say these in the document: the list is reasoned, not measured, so a threat nobody thought of is not on it;
likelihood is an assessment for the unprotected case; verdicts cover only the instances found and only what this
run could read on the snapshot date; nothing was tested, so "susceptible" is conditions in place, not a proven
attack, and "not susceptible" is one dependency shown absent, not a guarantee; a generic model says nothing
about any system.

## 7. Mitigation leverage: which projects to fund first

Every model with an instance ends by saying which few mitigations remove the most threats, and in what order to
fund them. It is part of the model, written with it, not added afterwards.

**Definitions (the owner's; do not change them in a run):**
1. **Unit.** One threat on one instance: a pair. The denominator of every figure is every pair in the model.
   Every figure is shown as numerator/denominator and a percentage to one decimal, split by verdict:
   susceptible, not assessed, not susceptible.
2. **Resolves.** A mitigation resolves a pair only when, applied to that instance, it
   makes at least one of the threat's dependencies false. A mitigation that lowers likelihood or impact without breaking a dependency is
   **reduces** and never counts as resolving. `log_monitor` items are **detects**: shown separately, and they
   never count either.
3. **Grouping.** By deployable project: one owner, one budget line, one piece of work (for example "managed
   settings delivered by device management", "API gateway policies on model operations", "agent sponsor and
   inventory process"). Each project has one primary tag, Technology, Process or People; a secondary tag is
   allowed.
4. **Credit only where it applies.** A platform-specific mitigation covers only that platform's instances.
   Resolving a pair that is already not susceptible gains nothing. Not-assessed pairs count as "would resolve if
   susceptible" and are always reported apart from proven-susceptible pairs, never merged into one headline number.

**The map, next to the cards, in small files (one per answer):**
- `data/derived/mitigation-map/projects.json`: `{"projects": [...]}`, each `{id, name, owner_role, tag,
  secondary_tag?, involves, purchase, effort}`. `purchase` says whether anything must be bought. `effort` is
  given only where there is evidence (`effort_evidence`, a file); otherwise write `"not estimated"` and, in
  `settles`, what would settle it. Never guess costs.
- `data/derived/mitigation-map/<threat id>.json`: `{"id", "mitigations": [...]}`, one entry for every mitigation
  of that card: `n` (its position on the card, from 1), `text` (the card's own words), `project`, `effect`
  (`resolves`, `reduces` or `detects`), `breaks` (the dependency id, for `resolves` only), `instances` (the ids
  it applies to) and `reason` (one line; for `resolves` it quotes the dependency's text).

**What the scripts do.** `model_build.py` reads the model and the map (`model_leverage.py`) and writes
`data/derived/leverage.json`: per project, the pairs resolved by verdict, the threats and instances touched; a
greedy funding order (take the project that resolves the most still-unresolved susceptible pairs, not-assessed
pairs break ties, count again, repeat) with the cumulative figures after each step; the overlaps between
projects; every reduces and detects item; and the pairs no project resolves. From that file it writes:
- **Where to start**, at the top of `threat-model.md`, in plain language for leadership: the first projects in
  funding order, and for each what it is, what it removes (of the susceptible pairs, and of those not yet checked; never called proven), who owns it, and
  whether anything must be bought. It states the limit: where pairs are not assessed, a figure says what the
  work would remove if that instance is susceptible, not proven exposure.
- **Mitigation leverage**, in `leverage-and-coverage.md`, for engineers: the full table, these rules, the greedy
  order with its cumulative figures, overlaps, every reduces and detects item, and the unresolved pairs.
- **`leverage-appendix.md`** (and its PDF): for each project, every pair it resolves, with a statement of what
  it leaves out.
No figure is typed: a number in prose that the derived data does not hold is a fault. `check_model.py` fails the
build on a mitigation missing from the map, a dependency or instance id that does not exist, a `resolves` with
no dependency, a project with no owner role, and any of these documents differing from what the map and the
model give.

**The fact-check.** The independent reviewer gets the cards and the map, not the conclusions, and checks that
each `resolves` really breaks the named dependency for that instance (`references/fact-check.md`).

## 8. What the model revealed: beliefs put to the test

A threat model is too much for a reader who is not technical. What they can use is the handful of things the
model overturned or confirmed. So the model is asked a few plain questions, and its answers go in a fourth
document, `what-the-model-revealed.md`, written for that reader. `/story-it` reads it to tell the model as a story.

- **The beliefs come from the person, never from the model.** A belief is something people say about the
  subject ("these agents think for themselves", "we need to buy something to fix this"), or what the person
  asking believes the model will show. Ask once, at the start with any other question, as one multi-select:
  three or four beliefs people commonly hold about this subject, and their own always possible. No pick, or the
  ask dismissed: no beliefs, no fourth document, and the run says so in one line.
- **Answer after the cards are settled, and only from them.** For each belief, one small file
  `data/derived/beliefs/<n>.json`: `belief` (their words), `held_by` (`people` or `the author`), `verdict`,
  `why` (two or three plain sentences, no abbreviations, no ids), `means` (one sentence: what a business reader
  should take from it) and `threats` (the cards it rests on).
- **Four answers:** `supported`, `not supported`, `partly` (the `why` says which part) or `cannot say`. Any
  answer but `cannot say` names the cards it rests on. A belief the cards do not bear on is `cannot say`.
- **Never bend a card to fit a belief,** and never soften a verdict that goes against what the person believes:
  say it plainly. An answer is the model's reading of its own cards, not a measurement, and the document says so.
- **Not assessed is not exposed.** A belief about how bad things are rests only on verdicts from evidence; where
  most pairs are not assessed, the answer says that this is what could not be seen.
- `model_build.py` writes the document; `check_model.py` refuses an answer with no card behind it, a card that
  is not in the model, or a document changed by hand.
