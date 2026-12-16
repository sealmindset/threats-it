#!/usr/bin/env python3
"""Messages for the CSIRT channel (references/dm.md): writes dm.md, the drafts the analyst posts, and the section of
technical.md that gives the record behind each one, from data/derived/dm-head.json and one file per message in
data/derived/dm/. Once the analyst records what was posted (data/curated/dm-sent.json, word for word), it also writes
CSIRT.md: for the CSIRT team, the record behind each part, where to look in our own systems and what to expect there.

  python3 -I dm_build.py <project>        (after ir_build.py; the build runs it, check_dm.py holds it)

The skill drafts; it never posts, sends or contacts anyone. A message raises one thing, as a flag ("Should be triaged
to answer ...") or a precaution ("... should be ... as a precaution, in case ..."). A series opens with a lead-in that
counts the messages by area, from the files, never typed. Evidence clocks are the security operations team's to
raise: dm.md lists them for the analyst's visibility, never as a message. A file that is not valid JSON (cut off) is
named and nothing is written, so no dm.md from an earlier run is left looking like this one's.
"""
import glob, json, os, re, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import ir_build as IR  # noqa: E402  (the answers each message raises, and where a reader looks)

# The lead-in sorts the messages into three areas, in this order (owner, 2026-12-09): (one, several, short label)
AREAS = {"attack": ("could tell us more about the attack", "could tell us more about the attack", "Could tell us more about the attack"),
         "hygiene": ("is post-incident hygiene for lessons learned", "are post-incident hygiene for lessons learned", "Post-incident hygiene"),
         "open": ("still leaves us open", "still leave us open", "Still leaves us open")}
KINDS = {"flag": "Flag, to triage", "precaution": "Precaution"}
START = "<!-- messages: written from the run's records, do not edit -->"
END = "<!-- end of messages -->"
EVIDENCE_KEY = "evidence-expiring"  # the question whose answer is the evidence clocks: never a message


def both(xs):
    xs = [str(x) for x in xs]
    if not xs:
        return ""
    return xs[0] if len(xs) == 1 else ", ".join(xs[:-1]) + " and " + xs[-1]


def cell(x):
    return " ".join(str(x).replace("|", "\\|").split())


def qnum(q):
    return int(q[1:]) if re.fullmatch(r"Q\d+", str(q)) else 10 ** 6


def assemble(root):
    """(dm, problems). problems are structural: a missing head, a cut-off file. Semantics are check_dm.py's."""
    problems = []
    der = os.path.join(root, "data", "derived")
    try:
        head = IR.read_json(os.path.join(der, "dm-head.json"))
    except FileNotFoundError:
        return None, ["data/derived/dm-head.json is missing: write it first (references/dm.md, Files)"]
    except ValueError as e:
        return None, [f"data/derived/dm-head.json is not valid JSON (cut off?): {e}"]
    items = []
    for path in sorted(glob.glob(os.path.join(der, "dm", "*.json"))):
        rel = os.path.relpath(path, root)
        try:
            x = IR.read_json(path)
        except ValueError as e:
            problems.append(f"{rel} is not valid JSON (cut off?): {e}")
            continue
        if not isinstance(x, dict) or not x.get("id"):
            problems.append(f"{rel} has no id")
            continue
        items.append(dict(x, file=rel))
    order = [str(i) for i in head.get("order") or []]
    items.sort(key=lambda x: (order.index(str(x["id"])) if str(x["id"]) in order else len(order), x["file"]))
    sent = []
    sent_p = os.path.join(root, "data", "curated", "dm-sent.json")
    if os.path.isfile(sent_p):
        try:
            sent = IR.read_json(sent_p).get("messages") or []
        except (ValueError, AttributeError) as e:
            problems.append(f"data/curated/dm-sent.json is not valid (cut off, or not an object with messages): {e}")
    ir, ir_problems = IR.assemble(root)
    if ir is None:
        problems += ir_problems
    return {"head": head, "items": items, "sent": sent, "ir": ir, "root": root}, problems


def answers(dm):
    """{question id: (question, its first answer)}"""
    return {q["id"]: (q, q["answers"][0]) for q in (dm["ir"] or {}).get("questions", []) if q["answers"]}


def evidence_ids(dm):
    return {q["id"] for q in (dm["ir"] or {}).get("questions", []) if q.get("key") == EVIDENCE_KEY}


def channel(dm):
    return dm["head"].get("channel") or "the CSIRT channel"


def lead_in(items, subject):
    """The teaser that goes first: how many, and how many of each area, counted from the items."""
    n = len(items)
    k = [(a, sum(1 for x in items if x.get("area") == a)) for a in AREAS]
    k = [f"{c} that {AREAS[a][c != 1]}" for a, c in k if c]
    return (f"Found {n} top {'area' if n == 1 else 'areas'} from {subject} that we should take a closer look into - {both(k)}. "
            + ("It is a lead" if n == 1 else "Each one below is a lead") + " for the team that owns it.")


def sent_ids(dm):
    return {str(p.get("item")) for m in dm["sent"] for p in m.get("parts") or []}


def posted_on(dm, item_id):
    return [m.get("sent") for m in dm["sent"] if any(str(p.get("item")) == str(item_id) for p in m.get("parts") or [])]


def parts_items(dm, m):
    by = {str(x["id"]): x for x in dm["items"]}
    return [by[str(p.get("item"))] for p in m.get("parts") or [] if str(p.get("item")) in by]


def unraised(dm):
    """Answers with something to act on that no message raises (the evidence clocks have their own place)."""
    raised = {q for x in dm["items"] for q in x.get("raises") or []}
    A, ev = answers(dm), evidence_ids(dm)
    return [(q, a) for q, (_, a) in sorted(A.items(), key=lambda t: qnum(t[0]))
            if (a.get("act_plain") or a.get("act")) and q not in raised and q not in ev]


def clock_lines(dm):
    h = (dm["ir"] or {}).get("head") or {}
    out = []
    for c in sorted(h.get("clocks") or [], key=lambda c: str(c.get("leaves"))):
        where = c.get("where") or IR.W.place(dm["root"], c.get("source"))
        out.append(f"| {cell(c.get('evidence', ''))} | {c.get('leaves', '')} | {cell(where)} |")
    return out


def header(dm, title, lines):
    h = dm["head"]
    return ["---", f'title: "{title}"', f'subtitle: "{h.get("marking") or "Internal — confidential."} As of {h.get("as_of", "")}. Read-only."',
            "---", "", f"# {title}", ""] + lines + IR.defs(dm.get("ir") or {})


def render_dm(dm):
    h, items = dm["head"], dm["items"]
    done = sent_ids(dm)
    drafts = [x for x in items if str(x["id"]) not in done]
    ch = channel(dm)
    out = header(dm, f"{h.get('title', '')}: messages for {ch}", [
        f"**{h.get('marking') or 'Internal — confidential.'}** As of {h.get('as_of', '')}. Drafts for the analyst to post to {ch}; "
        "nothing here has been posted by the run. Each message raises one thing, as a flag to triage or a precaution to take; "
        "the full answers are in `briefing.md`, `ir.md` and `ir-brief.md`. Every figure here is in the technical companion, "
        f"`technical.md`, whose section \"Behind each message to {ch}\" gives the record behind each one. People are not named "
        "here; `appendix.md` names them.", "", "## Lead-in", ""])
    shown = False
    if drafts:
        shown = True
        out += [f"To go first, before the {len(drafts)} {'draft' if len(drafts) == 1 else 'drafts'} below. Its counts come from the "
                "drafts; post it as it is, or in your own words with the same counts.", "", "```text", lead_in(drafts, h.get("subject", "")),
                "```", "", "| Draft | Area | Kind | What it raises |", "|---|---|---|---|"]
        out += [f"| {i} | {AREAS.get(x.get('area'), ('', '', '?'))[2]} | {KINDS.get(x.get('kind'), '?')} | {cell(x.get('topic', ''))} |"
                for i, x in enumerate(drafts, 1)] + [""]
    for m in dm["sent"]:
        if m.get("lead"):
            continue
        shown = True
        pi = parts_items(dm, m)
        out += [f"The {len(pi)} {'message' if len(pi) == 1 else 'messages'} posted {m.get('sent', '')} went without a lead-in. Post this "
                "ahead of them, then record it as posted:", "", "```text", lead_in(pi, h.get("subject", "")), "```", ""]
    if not shown:
        out += (["Every message posted so far went out with its lead-in (Sent).", ""] if items
                else ["Nothing to raise: no lead from the answers needs a message.", ""])
    out += ["## Drafts, not yet posted", ""]
    if drafts:
        for i, x in enumerate(drafts, 1):
            out += [f"### {i}. {x.get('topic', '')}", "",
                    f"{AREAS.get(x.get('area'), ('', '', '?'))[2]}; {KINDS.get(x.get('kind'), '?').lower()}. Raises "
                    f"{both(sorted(x.get('raises') or [], key=qnum))} in `ir.md`.", "", "```text", str(x.get("text", "")).strip(), "```", ""]
    else:
        out += ["None: every message has been posted (Sent)." if items else "None.", ""]
    out += ["## Sent", ""]
    if dm["sent"]:
        for m in dm["sent"]:
            body = ([m["lead"]] if m.get("lead") else []) + [str(p.get("text", "")).strip() for p in m.get("parts") or []]
            out += [f"### {m.get('sent', '')}, to {m.get('to') or ch}", "", "```text", "\n\n".join(body), "```", ""]
    else:
        out += ["Nothing recorded as posted yet. Once a message is posted, record it word for word: the build then writes "
                "`CSIRT.md` for the CSIRT team, with the record behind each part and where to verify it.", ""]
    out += ["## For your visibility (not for the channel)", "", "### Evidence clocks", "",
            "Raising these is the security operations team's job, not a message's. After these dates, questions still open "
            "cannot be answered from these records.", ""]
    cl = clock_lines(dm)
    out += (["| Evidence | Leaves its store | Where it is kept |", "|---|---|---|"] + cl) if cl else ["No clock is recorded in the incident-response answers."]
    out += ["", "### Decisions that belong to others, not raised in a message", ""]
    un = unraised(dm)
    out += [f"- {a.get('act_plain') or a.get('act')} ({q})" for q, a in un] or ["None: every answer with something to act on is raised by a message."]
    out.append("")
    if h.get("pending"):
        out += ["## Still running", ""] + [f"- {p}" for p in h["pending"]] + [""]
    out += ["## What these messages do not claim", ""]
    out += [f"- {x.get('topic', '')}: {lim}" for x in items for lim in x.get("limits") or []]
    out += ["- A message is a lead, not the answer: `briefing.md` and `ir.md` hold the answers and their proof.",
            "- No message names a person; `appendix.md` gives who each label is.",
            "- Nothing was changed in our systems, nothing was posted, and no one outside the team was contacted to write these "
            "drafts.", ""]
    return "\n".join(out)


def render_block(dm):
    ch = channel(dm)
    out = [START, f"## Behind each message to {ch}", "",
           f"The messages for {ch} (`dm.md`) raise one thing each. Below is the record behind each, from the same data as the "
           "rest of this document, and the answers it raises in `ir.md`.", ""]
    if dm["items"]:
        out += ["| What it raises | Area | Kind | The record | Answers | Posted |", "|---|---|---|---|---|---|"]
        out += [f"| {cell(x.get('topic', ''))} | {AREAS.get(x.get('area'), ('', '', '?'))[2]} | {KINDS.get(x.get('kind'), '?')} | "
                f"{cell(x.get('record', ''))} | {both(sorted(x.get('raises') or [], key=qnum))} | {both(posted_on(dm, x['id'])) or 'not yet'} |"
                for x in dm["items"]]
    else:
        out += ["No message: no lead from the answers needs one."]
    un = [q for q, _ in unraised(dm)]
    out += ["", "Not raised in a message, for the reader's visibility: the evidence clocks"
            + (f", and the decisions of {both(un)}." if un else "."), END]
    return "\n".join(out)


def render_csirt(dm):
    if not dm["sent"]:
        return None
    h, ch, A = dm["head"], channel(dm), answers(dm)
    title = f"{h.get('title', '')}: what was raised to {ch}, and where to verify it"
    out = header(dm, title, [
        f"**{h.get('marking') or 'Internal — confidential.'}** As of {h.get('as_of', '')}. Each item below is one part of a message "
        f"posted to {ch}: the record behind it, where to look in our own systems and what to expect there, so the team can "
        "verify it itself, and where the technical companion (`technical.md`) gives it. People are named by label and object "
        "id; `appendix.md` names them. Nothing was changed in our systems to produce it.", ""])
    if h.get("who"):
        out += ["## Who is who", "", "| Label | Object id |", "|---|---|"]
        out += [f"| {cell(w.get('label', ''))} | `{w.get('id', '')}` |" for w in h["who"]] + [""]
    by = {str(x["id"]): x for x in dm["items"]}
    for m in dm["sent"]:
        out += [f"## Raised {m.get('sent', '')}, to {m.get('to') or ch}", ""]
        pi = parts_items(dm, m)
        out += ([f"> {m['lead']}", ""] if m.get("lead") else [f"Lead-in, not posted with these: {lead_in(pi, h.get('subject', ''))}", ""])
        for i, p in enumerate(m.get("parts") or [], 1):
            x = by.get(str(p.get("item")))
            if x is None:
                continue
            out += [f"### {i}. {x.get('topic', '')}", "", f"**Area:** {AREAS.get(x.get('area'), ('', '', '?'))[2]}. "
                    f"**Kind:** {KINDS.get(x.get('kind'), '?')}.", "", "**As posted:**", ""]
            out += [f"> {ln}" if ln else ">" for ln in str(p.get("text", "")).strip().split("\n")] + [""]
            out += [f"**The record:** {x.get('record', '')}", "", "**Where to look, and what to expect:**", ""]
            if x.get("look"):
                for lk in x["look"]:
                    out += [f"- {lk.get('where', '')}. Expect: {lk.get('expect', '')}."]
                    if lk.get("code"):
                        out += ["", f"  ```{lk.get('lang', '')}"] + [f"  {ln}" for ln in str(lk["code"]).split("\n")] + ["  ```", ""]
            else:
                for q in sorted(x.get("raises") or [], key=qnum):
                    for pr in (A.get(q, (None, {}))[1].get("proof") or []):
                        out += IR.proof_lines(pr, dm["root"])
            out += ["", f"**In the technical companion:** \"Behind each message to {ch}\"; the answers "
                    f"{both(sorted(x.get('raises') or [], key=qnum))} in `ir.md`.", ""]
    out += ["## Evidence clocks", "", "After these dates, questions still open cannot be answered from these records.", ""]
    cl = clock_lines(dm)
    out += (["| Evidence | Leaves its store | Where it is kept |", "|---|---|---|"] + cl) if cl else ["No clock is recorded in the incident-response answers."]
    ev = [A[q][1] for q in sorted(evidence_ids(dm)) if q in A and A[q][1].get("act")]
    out += [""] + [f"What to preserve: {a['act']}" for a in ev] + ([""] if ev else [])
    out += ["## What this document does not claim", ""]
    out += [f"- {by[str(p.get('item'))].get('topic', '')}: {lim}" for m in dm["sent"] for p in m.get("parts") or []
            if str(p.get("item")) in by for lim in by[str(p.get("item"))].get("limits") or []]
    out += ["- People are given by label and object id; `appendix.md` names them.",
            "- Nothing was changed in our systems and no one outside the team was contacted to produce it.", ""]
    return "\n".join(out)


def with_block(doc, block):
    if START in doc and END in doc:
        return doc[:doc.index(START)] + block + doc[doc.index(END) + len(END):]
    return doc.rstrip("\n") + "\n\n" + block + "\n"


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: dm_build.py <project>")
    root = sys.argv[1]
    dm, problems = assemble(root)
    tech_p = os.path.join(root, (dm or {}).get("head", {}).get("companion") or "technical.md")
    if not problems and not os.path.isfile(tech_p):
        problems.append(f"{os.path.basename(tech_p)} is missing: the messages are drawn from a run with a report pair")
    if problems:
        for p in problems:
            print("FAILED:", p, file=sys.stderr)
        for stale in ("dm.md", "CSIRT.md"):
            if os.path.exists(os.path.join(root, stale)):
                os.remove(os.path.join(root, stale))
        sys.exit(1)
    with open(os.path.join(root, "dm.md"), "w", encoding="utf-8") as f:
        f.write(render_dm(dm))
    csirt = render_csirt(dm)
    cp = os.path.join(root, "CSIRT.md")
    if csirt is None:
        if os.path.exists(cp):
            os.remove(cp)  # nothing recorded as posted: no CSIRT.md from an earlier run may stay
    else:
        with open(cp, "w", encoding="utf-8") as f:
            f.write(csirt)
    doc = open(tech_p, encoding="utf-8").read()
    with open(tech_p, "w", encoding="utf-8") as f:
        f.write(with_block(doc, render_block(dm)))
    done = sent_ids(dm)
    print(f"wrote dm.md{' and CSIRT.md' if csirt else ''}: {len(dm['items'])} messages, "
          f"{sum(1 for x in dm['items'] if str(x['id']) not in done)} drafts, {len(dm['sent'])} posted; "
          + ", ".join(f"{a} {sum(1 for x in dm['items'] if x.get('area') == a)}" for a in AREAS))


if __name__ == "__main__":
    main()
