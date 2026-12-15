#!/usr/bin/env python3
"""Incident-response answers: hold ir.md and ir-brief.md to their evidence (references/ir.md, "What check_ir.py refuses").

  python3 -I check_ir.py <project>

Exit 0 when every rule holds, 1 with each failure listed. Run after ir_build.py; the build runs both.
"""
import datetime as dt, os, re, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import ir_build as B  # noqa: E402
import check_local as L  # noqa: E402

GREY = re.compile(r"\b(likely|unlikely|appears?|appeared|probably|possibly|perhaps|seems?|seemed|suggests?|suggested|"
                  r"apparently|might)\b", re.I)
GREY_MAY = re.compile(r"\bmay\b")  # lower case only: "May" is also a month
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")
KINDS = ("file", "query", "api", "evidence", "portal")


def grey(text):
    t = str(text or "")
    m = GREY.search(t) or GREY_MAY.search(t)
    return m.group(0) if m else None


def strings_for(x, keys):
    if isinstance(x, dict):
        for k, v in x.items():
            if k in keys and isinstance(v, str) and v.strip():
                yield v.strip()
            yield from strings_for(v, keys)
    elif isinstance(x, list):
        for v in x:
            yield from strings_for(v, keys)


def figures(doc, label, comp_p, fail, exempt=()):
    """Rule 6: one set of figures, by check_pair.py on the document with code, hashes, ids and addresses taken out,
    and the run's own as-of date and window (ir.md sets them in code; the brief in plain text)."""
    body = re.sub(r"\A---\n.*?\n---\n", "", doc, flags=re.S)
    for x in exempt:
        if x:
            body = body.replace(str(x), " ")
    body = re.sub(r"^[ \t]*```.*?^[ \t]*```[ \t]*$", " ", body, flags=re.S | re.M)
    body = re.sub(r"``.*?``|`[^`\n]*`", " ", body)
    body = re.sub(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b", " ", body)
    body = re.sub(r"\b\d{1,3}(?:\.\d{1,3}){3}(?:/\d+)?\b", " ", body)
    body = re.sub(r"\bQ\d+\b", " ", body)
    body = re.sub(r"SHA-256", " ", body)
    with tempfile.NamedTemporaryFile("w", suffix=".md", delete=False, encoding="utf-8") as t:
        t.write(body)
    try:
        r = subprocess.run([sys.executable, "-I", os.path.join(HERE, "check_pair.py"), t.name, comp_p],
                           capture_output=True, text=True)
    finally:
        os.unlink(t.name)
    if r.returncode:
        before = len(fail)
        for line in (r.stdout + r.stderr).splitlines():
            line = line.strip()
            if line.startswith("- "):
                fail.append(f"{label} " + line[2:].replace("briefing ", "").replace("briefing", label))
        if len(fail) == before:
            fail.append(f"check_pair.py on {label} failed: {(r.stdout + r.stderr).strip()[:300]}")


def date(s):
    try:
        return dt.date.fromisoformat(str(s))
    except ValueError:
        return None


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: check_ir.py <project>")
    root = sys.argv[1]
    ir, problems = B.assemble(root)
    fail = list(problems)
    if ir is None:
        print("IR CHECK FAILED")
        for f in fail:
            print("  -", f)
        sys.exit(1)
    h = ir["head"]
    comp_p = os.path.join(root, h.get("companion") or "technical.md")
    app_p = os.path.join(root, h.get("appendix") or "appendix.md")
    tech = open(comp_p, encoding="utf-8").read() if os.path.isfile(comp_p) else ""
    appendix = open(app_p, encoding="utf-8").read() if os.path.isfile(app_p) else ""
    if not tech:
        fail.append(f"the companion {os.path.basename(comp_p)} is missing or empty")
    if not appendix:
        fail.append(f"the appendix {os.path.basename(app_p)} is missing or empty")
    for k in ("subject", "as_of", "scope"):
        if not h.get(k):
            fail.append(f"ir-head.json has no {k}")
    as_of = date(h.get("as_of"))
    if h.get("as_of") and not as_of:
        fail.append(f"ir-head.json as_of {h.get('as_of')!r} is not a date (YYYY-MM-DD)")
    win = h.get("window")
    if not (isinstance(win, list) and len(win) == 2 and all(win)):
        fail.append("ir-head.json window must be [from, to]")
    std_ids = [q["id"] for q in ir["questions"] if q["standard"]]
    last = max(int(i[1:]) for i in std_ids)
    for q in ir["questions"]:
        if not q["standard"] and not (re.fullmatch(r"Q\d+", str(q.get("id"))) and int(q["id"][1:]) > last
                                      and q.get("text") and q.get("yes_means") and q.get("no_means")):
            fail.append(f"extra question {q.get('id')!r}: needs an id after Q{last}, text, yes_means and no_means")
    for i in ir["unknown_ids"]:
        fail.append(f"an answer for {i}, which is not a question in the list or in extra")

    # Rule 1 to 5, per answer
    n_proof = 0
    for q in ir["questions"]:
        qid = q["id"]
        if not q["answers"]:
            fail.append(f"{qid} has no answer (data/derived/ir/{qid}.json)")
            continue
        if len(q["answers"]) > 1:
            fail.append(f"{qid} is answered {len(q['answers'])} times: " + ", ".join(a["file"] for a in q["answers"]))
        for a in q["answers"]:
            ans, where = a.get("answer"), f"{qid} ({a['file']})"
            if ans not in B.ANSWERS:
                fail.append(f"{where}: answer {ans!r} is not YES, NO or NOT PROVEN")
                continue
            if not a.get("finding"):
                fail.append(f"{where}: no finding (the answer in one sentence)")
            proof = a.get("proof") or []
            if ans in ("YES", "NO"):
                if not proof:
                    fail.append(f"{where}: a {ans} needs proof")
                if not a.get("validate"):
                    fail.append(f"{where}: a {ans} needs validate steps")
            for p in proof:
                n_proof += 1
                if not isinstance(p, dict) or p.get("kind") not in KINDS:
                    fail.append(f"{where}: a proof item is not one of {', '.join(KINDS)}")
                    continue
                k = p["kind"]
                if not p.get("shows"):
                    fail.append(f"{where}: a {k} proof does not say what it shows")
                if k == "file" and not B.inside(root, p.get("path")):
                    fail.append(f"{where}: proof file {p.get('path')!r} is missing or not under data/")
                if k in ("query", "api"):
                    s = B.saved(root, p.get("result"))
                    if s is None:
                        fail.append(f"{where}: saved read {p.get('result')!r} is missing, not under data/, or not a saved read")
                    elif s[0] != 200:
                        fail.append(f"{where}: saved read {p.get('result')} did not answer (status {s[0]}): it is not proof; "
                                    "the answer is NOT PROVEN with that read under why")
                    elif p.get("empty") and s[1] != 0:
                        fail.append(f"{where}: {p.get('result')} is marked empty but holds {s[1]} rows")
                    if not p.get("where"):
                        fail.append(f"{where}: {k} proof {p.get('result')!r} does not say where it ran")
                    if EMAIL.search(str(p.get("text") or "")):
                        fail.append(f"{where}: the paste-ready query names an email address: key it on the object id")
                if k == "evidence":
                    sha = str(p.get("sha256") or "").lower()
                    if sha and not re.fullmatch(r"[0-9a-f]{64}", sha):
                        fail.append(f"{where}: evidence {p.get('label')!r}: sha256 is not a SHA-256")
                    if not p.get("label") or not p.get("holder"):
                        fail.append(f"{where}: evidence needs label and holder (who keeps the original: a role, never a drive or folder)")
                if k == "portal":
                    if not p.get("where") or not p.get("id"):
                        fail.append(f"{where}: portal proof needs where and id")
                    elif str(p["id"]) not in tech and str(p["id"]) not in appendix:
                        fail.append(f"{where}: portal id {p['id']!r} is not in {os.path.basename(comp_p)} or {os.path.basename(app_p)}")
                for fld in ("shows", "expect"):
                    if grey(p.get(fld)):
                        fail.append(f"{where}: grey word {grey(p.get(fld))!r} in a proof's {fld}")
            if ans == "NO":
                basis = a.get("basis")
                if basis not in ("absence", "fact"):
                    fail.append(f"{where}: a NO needs basis \"absence\" (a whole-scope search came back empty) or \"fact\"")
                elif basis == "absence":
                    sc = a.get("scope") or {}
                    if sc.get("complete") is not True or not sc.get("searched"):
                        fail.append(f"{where}: a NO on absence needs scope.searched and scope.complete true; "
                                    "a search of part of the scope is NOT PROVEN")
                    if not any(isinstance(p, dict) and p.get("empty") and p.get("kind") in ("query", "api") for p in proof):
                        fail.append(f"{where}: a NO on absence needs at least one query or api proof marked empty")
            if ans == "NOT PROVEN":
                for k in ("why", "value"):
                    if not a.get(k):
                        fail.append(f"{where}: a NOT PROVEN needs {k}")
                needs = a.get("needs") or []
                if not needs or not all(isinstance(n, dict) and n.get("access") and n.get("grants") for n in needs):
                    fail.append(f"{where}: a NOT PROVEN needs needs, each with access and grants")
                for n in needs if isinstance(needs, list) else []:
                    if isinstance(n, dict) and (n.get("blocked") not in B.BLOCKED or not n.get("why_not_us")):
                        fail.append(f"{where}: need {str(n.get('access'))[:50]!r}: say why the run did not settle it itself: "
                                    f"blocked ({', '.join(B.BLOCKED)}) and why_not_us")
                    elif isinstance(n, dict) and grey(n.get("why_not_us")):
                        fail.append(f"{where}: grey word {grey(n.get('why_not_us'))!r} in a need's why_not_us")
                    elif isinstance(n, dict) and n.get("blocked") == "rights" and re.search(
                            r"Premium Investigation|\b422\b|Cloud Control Plane", f"{n.get('access')} {n.get('why_not_us')}"):
                        fail.append(f"{where}: need {str(n.get('access'))[:50]!r} is not a lack of rights: ExtraHop's 422 means "
                                    "the records are kept in RevealX 360 (blocked: elsewhere), and RevealX 360's 403 on records "
                                    "means Premium Investigation is not confirmed (blocked: licence); one need for each")
            if a.get("clock") and not date(a["clock"]):
                fail.append(f"{where}: clock {a['clock']!r} is not a date (YYYY-MM-DD)")
            if a.get("act") and ans in ("YES", "NO") and not proof:
                fail.append(f"{where}: act on a {ans} needs proof")
            for k in ("means", "matters"):
                if not a.get(k):
                    fail.append(f"{where}: no {k} (ir-brief.md gives every answer what it means and why it matters, in plain English)")
            for k in ("finding", "why", "value", "act", "act_plain", "means", "matters"):
                if grey(a.get(k)):
                    fail.append(f"{where}: grey word {grey(a.get(k))!r} in {k}: if that is the honest word, the answer is NOT PROVEN")

    # Rule 11: Q16's related alerts, grouped (alert_groups.py): the grouping is the script's, and Q16 agrees with it
    if ir.get("alert_groups") is not None:
        import alert_groups as AG  # here: only a run with alert groups needs it
        want, ag_problems = AG.build(root)
        fail += [f"alert groups: {p}" for p in ag_problems]
        if want is not None and want != ir["alert_groups"]:
            fail.append("data/derived/alert-groups.json is not what alert_groups.py computes from its reads: run the build, never edit it")
        tot = (ir["alert_groups"].get("totals") or {})
        q16 = next((q for q in ir["questions"] if q.get("key") == "open-alerts"), None)
        a16 = (q16 or {}).get("answers") or []
        ans16 = a16[0].get("answer") if a16 else None
        if ans16 == "NO" and tot.get("untriaged"):
            fail.append(f"Q16 is NO, but {tot['untriaged']} related alerts or incidents are open and untriaged "
                        f"(in {tot.get('untriaged_groups')} groups)")
        if ans16 == "NO" and not ir["alert_groups"].get("listed"):
            fail.append("Q16 is NO, but a read behind the alert groups did not answer: the listing is partial, so NOT PROVEN")
        if ans16 == "YES" and not tot.get("untriaged"):
            fail.append("Q16 is YES, but no related alert or incident in the groups is open and untriaged")

    # Clocks and Q14
    soon = []
    for c in h.get("clocks") or []:
        d = date(c.get("leaves"))
        if not d or not c.get("evidence"):
            fail.append(f"clock {c!r}: needs evidence and leaves (YYYY-MM-DD)")
            continue
        if not (B.inside(root, c.get("source")) or B.saved(root, c.get("source"))):
            fail.append(f"clock for {c['evidence']!r}: source {c.get('source')!r} is not a file under data/")
        if str(c["leaves"]) not in tech:
            fail.append(f"clock date {c['leaves']} is not in {os.path.basename(comp_p)}")
        if as_of and 0 <= (d - as_of).days <= 30:
            soon.append(c["leaves"])
    q14 = next((q for q in ir["questions"] if q.get("key") == "evidence-expiring"), None)
    if q14 and q14["answers"] and as_of:
        a14 = q14["answers"][0].get("answer")
        if soon and a14 == "NO":
            fail.append(f"Q14 is NO, but evidence leaves on {', '.join(sorted(soon))}, within 30 days of {h['as_of']}")
        if a14 == "YES" and not soon:
            fail.append("Q14 is YES, but no clock in ir-head.json falls within 30 days of as_of")

    # The brief's cover and the tables
    b = h.get("brief") or {}
    if not (isinstance(b.get("cover"), list) and any(str(p).strip() for p in b["cover"])):
        fail.append("ir-head.json brief.cover is missing: ir-brief.md opens with what happened, in plain English")
    for k, items in (("connections", b.get("connections") or []), ("terms", b.get("terms") or [])):
        for x in items:
            for v in (x.values() if isinstance(x, dict) else [x]):
                if grey(v):
                    fail.append(f"ir-head.json brief.{k}: grey word {grey(v)!r}")
    for p in b.get("cover") or []:
        if grey(p):
            fail.append(f"ir-head.json brief.cover: grey word {grey(p)!r}")
    for t in ir.get("tables") or []:
        cols = t.get("columns") or []
        if not t.get("id") or not t.get("title") or not cols:
            fail.append(f"table {t.get('id')!r}: needs id, title and columns")
        for c in cols:
            if not c.get("header") or not (c.get("ir") or c.get("brief")):
                fail.append(f"table {t.get('id')!r}: column {c!r} needs a header and an ir or brief key")
            for aud in ("ir", "brief"):
                if c.get(aud) and t["rows"] and not any(c[aud] in r for r in t["rows"]):
                    fail.append(f"table {t.get('id')!r}: no row has the key {c[aud]!r} ({aud} column {c.get('header')!r})")

    # Rule 8: the documents are the builder's
    docs = {}
    for name, fn in (("ir.md", B.render), ("ir-brief.md", B.render_brief)):
        p_ = os.path.join(root, name)
        d = open(p_, encoding="utf-8").read() if os.path.isfile(p_) else None
        if d is None:
            fail.append(f"{name} is missing: run ir_build.py")
        elif d != fn(ir):
            fail.append(f"{name} differs from what ir_build.py writes from the files: never edit it by hand, run the build")
        docs[name] = d
    doc = docs["ir.md"]
    brief = docs["ir-brief.md"]
    if brief is not None:
        for must in ("ir.md", os.path.basename(comp_p)):
            if must not in brief:
                fail.append(f"ir-brief.md does not name {must}")

    # Rule 7: names, in both documents
    names_all = []
    for p in h.get("people") or []:
        path = B.inside(root, p.get("file"))
        if not path:
            fail.append(f"people file {p.get('file')!r} is missing or not under data/")
            continue
        names = set(strings_for(B.read_json(path).get("result"), set(p.get("keys") or [])))
        if not names:
            fail.append(f"people file {p.get('file')}: no value under {p.get('keys')}")
        for nm in names:
            names_all.append((p["file"], nm))
            if nm.lower() not in appendix.lower():
                fail.append(f"a name from {p['file']} ({nm[:2]}…) is not in {os.path.basename(app_p)}")
    for name, d in docs.items():
        if d is None:
            continue
        for m in sorted(set(EMAIL.findall(d))):
            fail.append(f"{name} holds an email address ({m.split('@')[0][:2]}…@…): people are named in the appendix only")
        for src, nm in names_all:
            if nm.lower() in d.lower():
                fail.append(f"{name} names a person from {src} ({nm[:2]}…): use the object id or a label")

    # Rule 10: no local references (check_local.py): where to look, never a file, folder or drive of this run
    found = L.check(root, [n for n, d in docs.items() if d is not None])
    for name, lh in found.items():
        for n, what in lh[:20]:
            fail.append(f"{name} line {n}: {what}")

    # Rule 6: one set of figures, in both documents
    for name, d in docs.items():
        if d is not None and tech:
            figures(d, name, comp_p, fail, [h.get("as_of")] + list(win if isinstance(win, list) else []))

    if fail:
        print("IR CHECK FAILED")
        for f in fail:
            print("  -", f)
        sys.exit(1)
    got = [a.get("answer") for q in ir["questions"] for a in q["answers"]]
    print(f"ir check passed (ir.md and ir-brief.md): {len(ir['questions'])} questions (" + ", ".join(f"{x} {got.count(x)}" for x in B.ANSWERS)
          + f"), {n_proof} proof items, act now {sum(1 for q in ir['questions'] for a in q['answers'] if a.get('act'))}")


if __name__ == "__main__":
    main()
