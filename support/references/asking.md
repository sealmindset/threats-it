# How /threats-it asks, and how it reports

Copied on 2026-11-27 from make-it's `approval-block.md` (https://github.com/sealmindset/make-it,
`.claude/make-it/references/approval-block.md`, main at e605200), keeping only the parts /threats-it uses:
choosing how to ask, the decision-ready ask, the select, the message to the owner, and how the fact-check
sorts what it finds. It is this skill's own copy now; change it here.

## Pick the tier before you ask

| Tier | What it is | How |
|------|-----------|-----|
| **Routine** | Reversible, expected, inside the task's scope (archiving a source, running a read-only script) | Don't ask. Do it, say so in one line, and list it in the end-of-run summary. |
| **Consequential** | Changes what the reports say, costs real time, or is awkward to undo (go on with a part not assessed) | One ask: batch every such question of this step together. |
| **High-stakes** | Anything sent outside the team (contacting a vendor, sending the covering email); anything that would change the tenant | **Active confirmation:** the person picks the specific -- the target, the case -- never a plain yes. This gate is never batched away or removed. |

Never ask a question whose answer wouldn't change what happens. Torn between two tiers → the higher one.

## Every ask is decision-ready

1. **What changes** -- the action, in plain words.
2. **The evidence** -- what you looked at and what it showed (file, query result, status), not what you assume.
3. **Blast radius and undo** -- what it touches, and how to take it back (or "no undo").
4. **What is unusual** -- how this differs from the routine version of the step ("nothing" is a fine answer).
5. **The one thing to check** -- the single fact to look at before deciding.

No bare "approve? (y/n)" or "OK to proceed?". An option marked **Recommended** carries its strongest
counter-argument beside it.

## Every ask is a select

- **A select, never typing.** Ask with AskUserQuestion; otherwise give the options by name. Never ask the person to
  type a path, a name, a count or a set phrase to confirm something. Free text is only for information you can't
  know, such as the threat source itself or a reason in their own words.
- **Only an offer is put off.** A stop, a failed query or a real indicator is never put off: it still reports, and
  still holds what it held.
- **A yes to an action is never kept.** A send or a contact outside the team is asked each time it comes up.
- **The same stop twice is said so.** When a stop comes up again with nothing changed since the person last answered
  it (a line ending `from tenant_access.py`), don't present it as new: give the earlier answer.
- **No "all of them" option.** When the ask lists several targets, each is its own pick. If an answer picks both an
  action and "not sure" or "stop", it is a stop.

## A message to the owner

Whatever the skill or its fact-check agent writes for the person to read -- an update, a summary, the closing
reply, a question -- follows one rule:

- **A few plain lines**: what happened, what it means for them, what they must do (often nothing).
- **Plain simple English**: no jargon where a plain word exists, short sentences, no shorthand of your own.
- **Names, not bare ids**: a workspace, a rule or a finding by its name, never a bare id or number.
- **Every question is one click**: a select, each answer saying what it does.

When you pass on the fact-check's report, rewrite it in plain words; never forward its shorthand.

## A review sorts its findings

The fact-check sorts each finding into one of three, and says which:

- **IMPORTANT** -- the report does not say what the evidence shows; it tells the reader something untrue; or it
  can leak tenant data or send something wrong. Fixed before the report is delivered.
- **MINOR** -- anything else wrong with the report. At most five are listed, the quickest to fix; they are fixed in
  the same pass if quick. The rest are dropped.
- **ALREADY THERE** -- a fault older than this run (in the skill, a script or the profile). Named in one line in the
  closing reply.

Where a review grades findings Critical / Important / Minor, Critical and Important are both IMPORTANT here, and the
cap of five is on its Minor findings.
