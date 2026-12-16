# Messages for the CSIRT channel (`dm.md`, `CSIRT.md`)

The reports are the complete answer. The messages are what the analyst posts to the CSIRT channel so that each lead
reaches the team that owns it (owner, 2026-12-09). The skill drafts them; it **never posts, sends or contacts anyone**.
Posting is the analyst's, every time.

## When it runs

- **Every threat-feed run**, in phase 7c, after the incident-response answers (7b): the messages are drawn from
  those answers. `--no-dm` skips them. `--no-ir` skips them too, since there are no answers to draw from.
- **Every `/threats-it --ir <project>` run**, unless `--no-dm` is given.
- A run with nothing to raise still writes `dm.md`, saying so.

## What a message raises

One thing per message, as a lead for the team that owns it. A message is never the full answer: that is in
`briefing.md` and `ir.md`. Each message raises one or more answers, by question id, and carries the record behind it.

- **Two kinds:**
  - **Flag**, for a team to triage: the fact, the items, then "Should be triaged to answer <the question leadership
    will ask>."
  - **Precaution**: "Also discovered - <thing> - <what it can do> - should be <step> as a precaution, in case <risk>."
- **Three areas**, which the lead-in counts:
  - `attack`: could tell us more about the attack (an open alert on the accounts involved, a change made during the
    window that nobody has explained);
  - `hygiene`: post-incident hygiene for lessons learned (who can read a store, a setting that should be tighter);
  - `open`: still leaves us open (a credential that still works, an exposure not yet closed).
- **Not the analyst's to raise:** evidence clocks and preservation. Keeping evidence before it expires is the
  security operations team's own job. `dm.md` lists the clocks under "For your visibility (not for the channel)"; a
  message about them is refused. `CSIRT.md` gives them to the team with what to preserve.
- **Decisions that belong to others:** an answer's act that no message raises is listed in `dm.md`, for the analyst's
  visibility, not as a message.

- **Hosts, identities and indicators count only when CONFIRMED** (`references/in-scope.md`). A message that names
  hosts, servers, accounts, credentials or indicators lists them in `assets`, `identities` or `indicators`, each
  CONFIRMED in the ledger (what was exposed then goes in `exposed_then`, stated as such); one that is listed but
  not confirmed is raised as such ("listed, not confirmed: should be checked"), never as affected or contacted.

## How a message reads

- **Lead:** one plain sentence saying who or what, and the fact, joined with " - ". No bold heading, no "Asks:" list.
- **Items:** one per line: the id, the quoted name, then the ISO date in brackets. Separate them with commas, with
  "and" before the last.
- **Read:** one short line on what it means.
- **Close:** for a flag, "Should be <action> to answer <the question>"; for a precaution, "... as a precaution, in
  case <risk>."
- **Plain text only:** no markdown bold, headings or tables, because it is posted into a chat.
- **No labels:** never "user B" or "account 1". Say who in words ("the same two people"), or give the id the reader
  acts on. No names and no email addresses: `appendix.md` names people.
- **Active tone, so the team looks rather than shrugs.** Prefer "used" to "held". But a word never goes beyond the
  record without saying so: when the active word is stronger than the record, the message carries a limit that says
  so, once, and where possible a word that is also true (for example "stolen" for a vendor's "obtained").
- **Grey words** ("appears", "likely") are allowed in a message: it is the analyst's own voice. They are never
  allowed in the record behind it.

An example, invented:

```text
Same two people, whose sessions the attacker used - have 3 Sentinel incidents from before the attack, all still open:

11111 "Rare application consent" (2026-09-19),
22222 "Odd sign-in" (2026-10-15) and
33333 "New ASN" (2026-10-21).

Does not appear to be a part of this attack. Should be triaged to answer were either account already in someone else's hands.
```

```text
Also discovered - EXPORT-KEY - a key used from 12 cloud addresses that can read the export store - should be rotated as a precaution, in case the attacker had access to it.
```

## The lead-in

A series opens with a teaser that frames the list as leads for the teams that own them:

> Found N top areas from <subject> that we should take a closer look into - X that could tell us more about the
> attack, Y that are post-incident hygiene for lessons learned and Z that still leave us open. Each one below is a
> lead for the team that owns it.

Without it, a list reads as too much information, or as the analyst doing the team's job for them (a SOC manager's
own words). The counts come from the messages, never typed. The analyst may post it in their own words, with the same
counts. A posted lead-in whose counts differ from its parts is refused.

## Files

- **`data/derived/dm-head.json`:**
  - `title`: the run's subject, for the document titles;
  - `subject`: as the lead-in says it, for example "the vendor breach review";
  - `channel`: for example "the CSIRT channel";
  - `as_of`;
  - `companion` (default `technical.md`);
  - `marking` (optional; default "Internal — confidential.");
  - `who` (optional): each `{"label", "id"}`, for `CSIRT.md`'s "Who is who", with object ids and never names;
  - `order` (optional): message ids in the order to post;
  - `pending` (optional): sentences on what is still running and could produce a message.
- **`data/derived/dm/<id>.json`:** one file per message, never the whole set at once.
  - `id`: lower-case letters, digits and hyphens, never shown in a document;
  - `topic`: what it raises, in a few words;
  - `area`: `attack`, `hygiene` or `open`;
  - `kind`: `flag` or `precaution`;
  - `clear_text` (a precaution only): the labels of the places readable in clear text it raises
    (`references/clear-text.md`), each CONFIRMED in the ledger. One precaution message per area of ownership, area
    `hygiene`: "as a precaution, in case anyone who could read it took it", replace each at its issuer and move it to
    Key Vault. Every CONFIRMED one is in a message; `check_scope.py` fails the build otherwise. Never the value;
    never in `assets`, `identities` or `indicators`;
  - `text`: the draft;
  - `raises`: question ids answered in `data/derived/ir/`;
  - `record`: the record behind it, every figure in `technical.md`;
  - `look` (optional): each `{"where", "expect", "lang"?, "code"?}`, where the CSIRT team looks and what it finds
    there. Without it, `CSIRT.md` gives the proof of the answers it raises;
  - `limits` (optional): sentences on what it does not claim, for example the word that goes beyond the record.
  - `group` (a flag that raises Q16, when the run grouped its related alerts): the group id from
    `data/derived/alert-groups.json` (`G1`, `G2`, ...). One message per group, never one per alert; every group with
    an untriaged item has its message (`references/ir.md`, "Related alerts, grouped").
- **`data/curated/dm-sent.json`:** the analyst's record of what was posted, word for word. It holds
  `{"messages": [{"sent": <date>, "to", "lead"?, "parts": [{"item": <message id>, "text": <as posted>}]}]}`. It is
  written only from what the analyst says was posted. The posted wording stands, even when it differs from the draft.

## What comes out

- **`dm.md`**, for the analyst:
  - the lead-in to go first;
  - the drafts not yet posted;
  - what was posted, word for word;
  - for your visibility, not for the channel: the evidence clocks, and the decisions that belong to others;
  - what is still running;
  - what these messages do not claim.
- **`CSIRT.md`**, written once something is recorded as posted, for the CSIRT team. For each posted part:
  - the area and kind;
  - the text as posted;
  - the record behind it;
  - where to look in our own systems and what to expect there;
  - where the technical companion gives it.

  It also carries the evidence clocks with what to preserve, and what it does not claim. People appear by label and
  object id; names stay in `appendix.md`. With nothing posted, there is no `CSIRT.md`, and one left from an earlier
  build is removed.
- **`technical.md`** gets the section "Behind each message to <channel>": for each message, its area, kind, record,
  the answers it raises and when it was posted. It is written between the markers on every build and never edited.

## What `check_dm.py` refuses

1. A message with no topic, text or record; an area that is not attack, hygiene or open; a kind that is not flag or
   precaution; a repeated or malformed id.
2. A message that raises no answer, or one with no file in `data/derived/ir/`.
3. A message about evidence clocks or preservation.
4. A flag without "to answer"; a precaution without "as a precaution" and "in case".
5. Markdown in a message; a label for a person ("user B", "account 1").
6. A grey word in a record or in a look's expectation.
7. In what was posted: a date that is not a date, a part with no message file or no text, or a lead-in whose counts
   are not the parts'.
8. `dm.md` or `CSIRT.md` that is not exactly what `dm_build.py` writes; a `CSIRT.md` with nothing posted; a
   `technical.md` without the section.
9. A person's name (from the answers' `people`) or an email address in a message, `dm.md` or `CSIRT.md`.
10. A local reference (`check_local.py`) in `dm.md` or `CSIRT.md`.
11. A figure in a message, its record or its expectations that is not in `technical.md` outside the section the
    build writes. A copy of the record proves nothing; the lead-in's counts are computed.
12. With alert groups: a flag raising Q16 that names no group; a group that is not one; two messages for one group; a
    group with an untriaged item and no message.
