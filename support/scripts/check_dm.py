#!/usr/bin/env python3
"""Messages for the CSIRT channel: hold dm.md, CSIRT.md and their section of technical.md to the run's records
(references/dm.md, "What check_dm.py refuses").

  python3 -I check_dm.py <project>

Exit 0 when every rule holds, 1 with each failure listed. Run after dm_build.py; the build runs both.
"""
import os, re, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import dm_build as B  # noqa: E402
import check_ir as CI  # noqa: E402  (grey words, email addresses, names, one set of figures)
import check_local as L  # noqa: E402

ID = re.compile(r"[a-z0-9][a-z0-9-]*")
EVIDENCE_WORDS = re.compile(r"\b(preserv\w*|retention|ages? out|evidence clock)\b", re.I)
MARKDOWN = re.compile(r"\*\*|__|^\s*#|^\s*\|", re.M)
LABEL = re.compile(r"\b(?:user|account|person|people|identity)\s+(?:[A-Z]|\d+)\b")
LEAD_COUNTS = re.compile(r"\b(\d+) (?:top areas?|that)\b")


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: check_dm.py <project>")
    root = sys.argv[1]
    dm, problems = B.assemble(root)
    fail = list(problems)
    if dm is None or dm["ir"] is None:
        print("DM CHECK FAILED")
        for f in fail:
            print("  -", f)
        sys.exit(1)
    h, items = dm["head"], dm["items"]
    for k in ("title", "subject", "as_of"):
        if not h.get(k):
            fail.append(f"dm-head.json has no {k}")
    if h.get("as_of") and not CI.date(h["as_of"]):
        fail.append(f"dm-head.json as_of {h['as_of']!r} is not a date (YYYY-MM-DD)")
    A, ev = B.answers(dm), B.evidence_ids(dm)
    comp_p = os.path.join(root, h.get("companion") or "technical.md")
    tech = open(comp_p, encoding="utf-8").read() if os.path.isfile(comp_p) else ""
    if not tech:
        fail.append(f"the companion {os.path.basename(comp_p)} is missing or empty")

    # Rule 12: related alerts are one message per group (alert_groups.py), never one per alert
    ag = (dm["ir"] or {}).get("alert_groups")
    if ag is not None:
        gids = {g["id"]: g for g in ag.get("groups") or []}
        named = {}
        for x in items:
            w = f"message {x['id']!r} ({x['file']})"
            g = x.get("group")
            raises16 = "Q16" in (x.get("raises") or [])
            if g is None:
                if raises16 and x.get("kind") == "flag":
                    fail.append(f"{w}: a flag that raises Q16 names its group of related alerts (group: one of {', '.join(gids) or 'none'}): "
                                "one message per group, never one per alert")
                continue
            if g not in gids:
                fail.append(f"{w}: group {g!r} is not a group of related alerts ({', '.join(gids) or 'none'})")
            if not raises16 or x.get("kind") != "flag":
                fail.append(f"{w}: a message for a group of related alerts is a flag that raises Q16")
            if g in named:
                fail.append(f"{w}: group {g!r} already has a message ({named[g]}): one message per group")
            named.setdefault(g, x["file"])
        for gid, g in gids.items():
            if g.get("untriaged") and gid not in named:
                fail.append(f"group {gid} of related alerts holds {g['untriaged']} untriaged and has no message: draft one flag for it "
                            "(group: \"" + gid + "\")")

    # Rules 1 to 6, per message
    seen = {}
    for x in items:
        w = f"message {x['id']!r} ({x['file']})"
        if not ID.fullmatch(str(x["id"])):
            fail.append(f"{w}: id must be lower case letters, digits and hyphens (it is never shown in a document)")
        if str(x["id"]) in seen:
            fail.append(f"{w}: the same id as {seen[str(x['id'])]}")
        seen[str(x["id"])] = x["file"]
        for k in ("topic", "text", "record"):
            if not str(x.get(k) or "").strip():
                fail.append(f"{w}: no {k}")
        if x.get("area") not in B.AREAS:
            fail.append(f"{w}: area {x.get('area')!r} is not one of {', '.join(B.AREAS)} (the lead-in counts by area)")
        if x.get("kind") not in B.KINDS:
            fail.append(f"{w}: kind {x.get('kind')!r} is not flag or precaution")
        raises = x.get("raises")
        if not isinstance(raises, list) or not raises:
            fail.append(f"{w}: raises no answer: a message is a lead from the incident-response answers")
            raises = []
        for q in raises:
            if q not in A:
                fail.append(f"{w}: raises {q}, which has no answer in data/derived/ir/")
        text = str(x.get("text") or "")
        if (raises and set(raises) <= ev) or EVIDENCE_WORDS.search(text):
            fail.append(f"{w}: evidence clocks and preservation are the security operations team's to raise; dm.md lists them "
                        "for your visibility, never as a message")
        if x.get("kind") == "flag" and "to answer" not in text.lower():
            fail.append(f"{w}: a flag closes with \"Should be <action> to answer <the question it settles>\"")
        if x.get("kind") == "precaution" and not ("as a precaution" in text.lower() and "in case" in text.lower()):
            fail.append(f"{w}: a precaution says \"should be <step> as a precaution, in case <risk>\"")
        if MARKDOWN.search(text):
            fail.append(f"{w}: markdown in a message (bold, a heading or a table): it is posted as plain text, one item per line")
        m = LABEL.search(text)
        if m:
            fail.append(f"{w}: a label ({m.group(0)!r}) in a message: say who in words (\"the same two people\") or give the id the reader acts on")
        if CI.grey(x.get("record")):
            fail.append(f"{w}: grey word {CI.grey(x.get('record'))!r} in the record: the record states what was measured")
        for lk in x.get("look") or []:
            if not isinstance(lk, dict) or not lk.get("where") or not lk.get("expect"):
                fail.append(f"{w}: each look needs where and expect")
            elif CI.grey(lk.get("expect")):
                fail.append(f"{w}: grey word {CI.grey(lk['expect'])!r} in a look's expect")
        if not isinstance(x.get("limits", []), list):
            fail.append(f"{w}: limits is a list of sentences")

    # Rule 7: what was posted
    by = {str(x["id"]): x for x in items}
    for n, m in enumerate(dm["sent"], 1):
        w = f"posted message {n} ({m.get('sent')!r})"
        if not CI.date(m.get("sent")):
            fail.append(f"{w}: sent is not a date (YYYY-MM-DD)")
        parts = m.get("parts") or []
        if not parts:
            fail.append(f"{w}: no parts")
        for p in parts:
            if str(p.get("item")) not in by:
                fail.append(f"{w}: part names message {p.get('item')!r}, which has no file in data/derived/dm/")
            if not str(p.get("text") or "").strip():
                fail.append(f"{w}: a part with no text: record it word for word as posted")
        if m.get("lead"):
            got = LEAD_COUNTS.findall(m["lead"])
            want = LEAD_COUNTS.findall(B.lead_in(B.parts_items(dm, m), h.get("subject", "")))
            if sorted(got) != sorted(want):
                fail.append(f"{w}: its lead-in counts {', '.join(got) or 'nothing'}; its parts give {', '.join(want)}: "
                            "count from the parts, never type it")

    # Rule 8: the documents are the builder's
    docs = {}
    for name, text in (("dm.md", B.render_dm(dm)), ("CSIRT.md", B.render_csirt(dm))):
        p_ = os.path.join(root, name)
        d = open(p_, encoding="utf-8").read() if os.path.isfile(p_) else None
        if text is None:
            if d is not None:
                fail.append(f"{name} is there, but nothing is recorded as posted: run dm_build.py")
            continue
        if d is None:
            fail.append(f"{name} is missing: run dm_build.py")
        elif d != text:
            fail.append(f"{name} differs from what dm_build.py writes from the files: never edit it by hand, run the build")
        docs[name] = d
    block = B.render_block(dm)
    if tech and block not in tech:
        fail.append(f"{os.path.basename(comp_p)} does not hold the section dm_build.py writes (Behind each message): run the build")

    # Rule 9: no names, no email addresses
    appendix_p = os.path.join(root, (dm["ir"]["head"].get("appendix") or "appendix.md"))
    names = []
    for p in dm["ir"]["head"].get("people") or []:
        path = B.IR.inside(root, p.get("file"))
        if path:
            names += [nm for nm in CI.strings_for(B.IR.read_json(path).get("result"), set(p.get("keys") or []))]
    texts = {n: d for n, d in docs.items() if d}
    texts["the messages"] = "\n".join(str(x.get(k) or "") for x in items for k in ("text", "record"))
    for name, d in texts.items():
        for mm in sorted(set(CI.EMAIL.findall(d))):
            fail.append(f"{name} holds an email address ({mm.split('@')[0][:2]}…@…): people are named in "
                        f"{os.path.basename(appendix_p)} only")
        for nm in names:
            if nm.lower() in d.lower():
                fail.append(f"{name} names a person ({nm[:2]}…): use a label or the object id")

    # Rule 10: no local references
    for name, lh in L.check(root, [n for n, d in docs.items() if d]).items():
        for n, what in lh[:20]:
            fail.append(f"{name} line {n}: {what}")

    # Rule 11: one set of figures. Every figure in a message and its record is in technical.md outside the section
    # this script's partner writes (a copy of the record proves nothing); counts in the lead-in are computed.
    if tech:
        rest = tech.replace(block, " ") if block in tech else tech
        body = "\n\n".join(f"{x.get('text', '')}\n\n{x.get('record', '')}\n\n" + "\n".join(str(lk.get("expect", "")) for lk in x.get("look") or [] if isinstance(lk, dict))
                           for x in items)
        body += "\n\n" + "\n\n".join(str(p.get("text", "")) for m in dm["sent"] for p in m.get("parts") or [])
        body += "\n\n" + os.path.basename(comp_p)  # the pair check wants the companion named; the messages point to it
        tmp = tempfile.mkdtemp()
        rest_p = os.path.join(tmp, os.path.basename(comp_p))
        with open(rest_p, "w", encoding="utf-8") as t:
            t.write(rest)
        try:
            CI.figures(body, "the messages", rest_p, fail, [h.get("as_of")] + [m.get("sent") for m in dm["sent"]])
        finally:
            os.unlink(rest_p)
            os.rmdir(tmp)

    if fail:
        print("DM CHECK FAILED")
        for f in fail:
            print("  -", f)
        sys.exit(1)
    done = B.sent_ids(dm)
    print(f"dm check passed: {len(items)} messages ({sum(1 for x in items if str(x['id']) not in done)} drafts, "
          f"{len(done & set(by))} posted in {len(dm['sent'])} messages); "
          + ", ".join(f"{a} {sum(1 for x in items if x.get('area') == a)}" for a in B.AREAS))


if __name__ == "__main__":
    main()
