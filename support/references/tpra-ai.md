# The AI part of a vendor assessment (`--ai`, `--no-ai`)

A vendor whose solution uses AI adds risks a plain vendor does not: our data may train someone's model, reach a
model provider nobody listed, or come back as a confident wrong answer. This part of the vendor assessment
(`references/tpra.md`) settles whether the solution uses AI, and when it does, answers a fixed list of
criteria, each from evidence or as a question for the vendor. Nothing of the vendor's is scanned or tested, here
as everywhere in the vendor assessment.

## 1. When it runs

- **By default**, in every vendor assessment, inside a threat-feed run or a `--tpra <vendor>` run: first settle
  whether the solution uses AI, then answer the criteria when it does.
- **`--ai`**: the owner says the solution uses AI. Every criterion is answered even when the public material does
  not show AI, and the report says the owner declared it.
- **`--no-ai`**: the AI part is skipped. The report says so, with the flag, where the AI area would be, and the
  vendor gets no AI questions.
- `--ai` and `--no-ai` go only with a vendor assessment. Not together, not with `--no-tpra`, not in a run that
  assesses no vendor (`model <subject>` alone, `chains`, `refresh`, `update`, `help`): say so and stop, nothing
  started.
- Before the run starts, the one line that names the vendor and its domains also says whether the AI part runs.

## 2. Does the solution use AI?

Read the vendor's own material for the product: its product and documentation pages, its trust or AI pages, its
subprocessor list (a model provider on it is AI in the solution), its terms. Archive what is read
(`references/sources.md`). Look in the environment too: an enterprise app that asks for a model provider's
permissions, code that calls a model API with the vendor's key. As everywhere, a name is not evidence: "smart" or
"intelligent" in a product name is not AI in the solution.

Record it in `data/derived/tpra-head.json` as `ai`:

| `status` | When | Also |
|---|---|---|
| `involved` | The vendor's material or the environment shows AI in the solution | `evidence`: the files that show it |
| `declared` | The owner said so with `--ai` | `by: "--ai"`; `evidence`: what was read, if anything |
| `not found` | The material was read and shows no AI | `evidence`: what was read. Not the same as none: the vendor is asked |
| `not checked` | The material could not be read | `reason` |
| `skipped` | `--no-ai` | `flag: "--no-ai"` |

With `not found` or `not checked`, the AI area is rated not assessed, no criterion is answered, and
`vendor-questions.md` asks the screening question with every criterion's question beneath it.

## 3. The criteria

Thirty criteria in six groups, kept in `references/tpra-ai-criteria.json` with the question each puts to the
vendor, what a good answer shows (`look_for`) and what makes an answer a concern (`concern_if`). They are the
skill's own list, not a published standard's, and the report says so. The scripts read that file: a project
never carries its own copy.

| Group | Criteria (`key`) | What it settles |
|---|---|---|
| The data it needs | `data-classification`, `retention-deletion`, `data-location`, `human-review`, `tenant-isolation` | Which of our data it needs and at which of our classification levels (the profile's scheme); how long each kind is kept and how it is deleted, at the model provider too; where it is processed; who can read it; whether other customers' answers could show it |
| How data moves, and whose secrets | `call-initiator`, `transport-method`, `secret-ownership`, `secret-exchange`, `secret-storage`, `secret-rotation`, `access-scope`, `audit-logs` | Who starts each exchange; how it is sent (API, webhook, SFTP, managed file transfer, plain FTP, email, a database connection, a connector on our side); whose credentials; how they were exchanged; where each side keeps them (a vault, a key management service, a file on disk, a database, code); how and how often they are rotated; what the solution can reach in our systems; what records we get |
| Whose AI, and which models | `ai-instance`, `model-provenance`, `model-supply-chain`, `model-change` | The vendor's own AI, a model provider's service under the vendor's account, or ours; which models (built by the vendor, open-weight such as from Hugging Face, or closed such as Claude, GPT or Gemini) through which provider; where open weights come from and how they are checked; notice before a model changes |
| Training on our data, and onward sharing | `training-use`, `training-deliverable`, `onward-sharing` | Whether our data trains or fine-tunes any model, by default or at all; if a model is trained for us, whether it is part of the deliverable and who owns it; whether our data reaches partners or AI services we do not manage |
| Wrong answers, drift and escalation | `hallucination-controls`, `drift-monitoring`, `escalation`, `untrusted-input`, `autonomous-actions` | How made-up answers are prevented and caught; how drift is measured; the escalation route when either happens, and whether the AI can be switched off without losing the service; whether outsiders' content can steer it; what it can do on its own and whether a person approves |
| Assurance and terms | `ai-assurance`, `output-rights`, `ai-incident-notice`, `regulatory`, `exit` | Whether an audit's scope covers the AI; who owns outputs, indemnity and the liability cap; AI incidents in the notice terms; obligations under AI laws and, for decisions about people, bias testing; what comes back at exit and proof of deletion |

Training applies to closed models too: a closed model can be fine-tuned on our data through its provider, and
the provider's own terms decide what it keeps. Answer `training-use` for every model the solution uses.

## 4. Answering a criterion

One small file per criterion, `data/derived/tpra/ai/<key>.json`, one item per answer (the same rule as the areas):
`criterion` (its key), `answer`, and:

- **`settled`**: `kind`, `text`, `evidence`, and `concern` (true or false, against the criterion's `concern_if`).
  - `document`: an archived page. A vendor's page says what the vendor claims; word the text that way ("the vendor
    states…").
  - `lookup`: a `vendor_lookup.py` result.
  - `exposure`: the organisation's own evidence from the tenant, AWS or code (the app's granted permissions, a key
    in a vault, a transfer job), only when the vendor was found in the environment.
  - `owner`: the owner's own statement, archived under `data/raw/owner/` with its date and who said it, and only
    for a criterion that is the organisation's own decision (`owner_may_answer` in the criteria file: the data it
    intends to send, who starts each exchange, how it is sent, whose AI instance). Never for a fact about the
    vendor.
  - A settled answer may still carry a `question` (for example, a claim on a page that should become a contract
    term): it goes to `vendor-questions.md`.
- **`not settled`**: `reason` (what was looked at, and why it did not settle it). The criterion's question goes to
  `vendor-questions.md`; a `question` in the file replaces it when the vendor's material makes a sharper one
  possible.

A criterion is never settled by what AI products usually do, by a model provider's general terms with no evidence
that this vendor uses that provider on those terms, or by the vendor's marketing that names no mechanism.

## 5. The AI area and its rating

The AI area, `data/derived/tpra/areas/ai-use.json`, is rated like the other seven (`references/tpra.md`,
section 5), with the settled answers counted as its findings:
- **High**: a confirmed incident in the AI part, or an exposure of the organisation's own (an answer of kind
  `exposure` that is a concern).
- **Medium**: a settled answer that is a concern, short of the above.
- **Low**: settled answers, and none is a concern. Never low with a concern.
- **Not assessed**: no criterion settled, or AI not found or not checked. Say why and who closes it.
High and Medium carry a condition that would lower them, as everywhere: a `contract` term (no training on our
data, notice before a model change, deletion at the model provider) or a `setting` (a narrower permission, a
person's approval for actions, the AI switched off). When an AI answer also bears on another area (a model
provider is a fourth party, a key is access and integration), add it there as a finding too.

`tpra_build.py` writes the criteria table into the AI area of `tpra.md`, the open questions grouped by criteria
group into `vendor-questions.md`, and the conditions into `conditions.md`. `check_tpra.py` refuses an assessment
whose AI part claims more than its evidence (Rule 7).

## 6. What this does not show

What the vendor's AI does behind its login, which models it really calls, and whether its controls work are not
visible from public material; they are what the questions are for. An answer settled by a vendor's page is the
vendor's claim. The criteria are a list of what to ask, not a certification, and a rating is not a decision to
use the vendor: that is the owner's.
