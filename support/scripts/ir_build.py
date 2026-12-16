#!/usr/bin/env python3
"""Incident-response answers (references/ir.md): puts data/derived/ir.json together from data/derived/ir-head.json and
one file per question in data/derived/ir/, and writes two documents from it: ir.md, terse, for the security
operations analyst, and ir-brief.md, the same answers in plain English for readers without a technical background
(a cover page, then for each answer what it means and why it matters, ahead of the proof). One set of files, so the
two cannot disagree.

  python3 -I ir_build.py <project>

Every question in references/ir-questions.json (and any `extra` in the head) is answered YES, NO or NOT PROVEN. The
builder adds what must not be typed: each proof file's SHA-256, and each saved read's status and row count. It
writes what it is given; check_ir.py decides whether it holds. A file that is not valid JSON (cut off) is named and
nothing is written, so no ir.md from an earlier run is left looking like this one's.
"""
import glob, hashlib, json, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import where as W  # noqa: E402  (where a reader looks; no published document names a file of this run)
QUESTIONS = os.path.join(HERE, "..", "references", "ir-questions.json")
ANSWERS = ("YES", "NO", "NOT PROVEN")


def read_json(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def inside(root, rel):
    """The absolute path of rel when it is a file under the project's data/, else None."""
    if not isinstance(rel, str) or not rel:
        return None
    path = os.path.realpath(os.path.join(root, rel))
    data = os.path.realpath(os.path.join(root, "data")) + os.sep
    return path if path.startswith(data) and os.path.isfile(path) else None


def rows(result):
    if isinstance(result, list):
        return len(result)
    if isinstance(result, dict):
        if isinstance(result.get("value"), list):
            return len(result["value"])
        if isinstance(result.get("tables"), list) and result["tables"]:
            return len(result["tables"][0].get("rows") or [])
    return None


def saved(root, rel):
    """(status, rows, request) of a saved read, or None when it is missing or not a saved read."""
    path = inside(root, rel)
    if not path:
        return None
    try:
        rec = read_json(path)
    except (OSError, ValueError):
        return None
    if not isinstance(rec, dict) or "http_status" not in rec:
        return None
    return rec.get("http_status"), rows(rec.get("result")), rec.get("request")


def id_lines(root):
    """The line that says Q1 to Q17 are the skill's own numbering (refs_build.py): every document that names a
    question by its id carries it, as check_refs.py requires."""
    import refs_build as R  # here: HERE is on sys.path, and only a run that keeps references needs it
    return R.lines_for(root, R.SKILL_KINDS)


def defs(ir):
    return [x for line in ir.get("id_lines") or [] for x in (line, "")]


def assemble(root):
    """(ir, problems). problems are structural: a missing head, a cut-off file. Semantics are check_ir.py's."""
    problems = []
    try:
        head = read_json(os.path.join(root, "data", "derived", "ir-head.json"))
    except FileNotFoundError:
        return None, ["data/derived/ir-head.json is missing: write it first (references/ir.md, Files)"]
    except ValueError as e:
        return None, [f"data/derived/ir-head.json is not valid JSON (cut off?): {e}"]
    std = read_json(QUESTIONS)["questions"]
    questions = [dict(q, standard=True) for q in std] + [dict(q, standard=False) for q in head.get("extra") or []]
    given = {}
    for path in sorted(glob.glob(os.path.join(root, "data", "derived", "ir", "*.json"))):
        try:
            a = read_json(path)
        except ValueError as e:
            problems.append(f"{os.path.relpath(path, root)} is not valid JSON (cut off?): {e}")
            continue
        if not isinstance(a, dict) or not a.get("id"):
            problems.append(f"{os.path.relpath(path, root)} has no id")
            continue
        given.setdefault(str(a["id"]), []).append(dict(a, file=os.path.relpath(path, root)))
    for q in questions:
        for a in given.get(q["id"], []):
            for p in a.get("proof") or []:
                if not isinstance(p, dict):
                    continue
                kind = p.get("kind")
                if kind == "file" and inside(root, p.get("path")):
                    p["sha256_computed"] = sha256(inside(root, p["path"]))
                elif kind in ("query", "api"):
                    s = saved(root, p.get("result"))
                    if s:
                        p["status"], p["rows"], req = s
                        if kind == "query" and not p.get("text"):
                            p["text"] = req.get("query") if isinstance(req, dict) else req
                        if kind == "api" and not p.get("url"):
                            p["url"] = req.get("url") if isinstance(req, dict) else req
                    if kind == "api" and not p.get("url"):  # printed as "GET None" before 1.21.2
                        problems.append(f"{a['file']}: the api proof {p.get('result')!r} has no url, and its saved read's "
                                        "request names none: give the proof its method and url (the call keyed on ids), "
                                        "or make it a query proof with its text")
    tables = []
    for t in head.get("tables") or []:
        if not isinstance(t, dict):
            problems.append("ir-head.json tables: each table is an object with id, title, file, columns")
            continue
        r = table_file(root, t.get("file"))
        if r is None:
            problems.append(f"ir-head.json table {t.get('id')!r}: {t.get('file')!r} is missing, not under data/, or not a list of rows")
        tables.append(dict(t, rows=r or []))
    ir = {"head": head, "questions": [dict(q, answers=given.get(q["id"], [])) for q in questions],
          "unknown_ids": sorted(set(given) - {q["id"] for q in questions}), "tables": tables, "root": root,
          "id_lines": id_lines(root)}
    # Q16's related alerts, grouped by what they share (alert_groups.py), and Q15's act from the detection drafts
    # (detection_build.py): both written by their own scripts before this one, never typed here
    for name, field in (("alert-groups.json", "alert_groups"), ("detections.json", "detections")):
        path = os.path.join(root, "data", "derived", name)
        if os.path.isfile(path):
            try:
                ir[field] = read_json(path)
            except ValueError as e:
                problems.append(f"data/derived/{name} is not valid JSON (cut off?): {e}")
    groups = (ir.get("alert_groups") or {}).get("groups") or []
    open_groups = [g["id"] for g in groups if g.get("untriaged")]
    drafts = (ir.get("detections") or {}).get("drafts") or []
    for q in ir["questions"]:
        for a in q["answers"]:
            if q.get("key") == "open-alerts" and open_groups and not a.get("act"):
                a["act"] = (f"The SOC triages each of the {len(open_groups)} groups under Q16 that hold untriaged items as one "
                            f"incident: {', '.join(open_groups)}.")
                a.setdefault("act_plain", "Have the security operations team look at each group of related alerts as one "
                                          "case, starting with the ones nobody has picked up.")
            if q.get("key") == "detect-repeat" and drafts and not a.get("act"):
                import detection_build as D  # here: only a run with drafts needs it
                a["act"], plain = D.q15_act(ir["detections"])
                a.setdefault("act_plain", plain)
    return ir, problems


def table_file(root, rel):
    """The rows of a table file (a JSON list, or a saved read whose result is a list), or None."""
    path = inside(root, rel)
    if not path:
        return None
    try:
        x = read_json(path)
    except (OSError, ValueError):
        return None
    x = x.get("result") if isinstance(x, dict) and "http_status" in x else x
    return x if isinstance(x, list) and all(isinstance(r, dict) for r in x) else None


def cell(v):
    if isinstance(v, bool):
        return "yes" if v else "no"
    if v is None or v == "" or v == []:
        return "-"
    if isinstance(v, list):
        v = "; ".join(str(x) for x in v)
    return str(v).replace("|", "\\|").replace("\n", " ")


def table_lines(t, rows, audience):
    """A table for one audience ("ir" or "brief"): a column shows when it names a key for that audience."""
    cols = [c for c in t.get("columns") or [] if c.get(audience)]
    if not cols:
        return []
    out = [f"### {t.get('title', '')}", ""]
    if t.get("note"):
        out += [t["note"], ""]
    out += ["| " + " | ".join(c.get("header", "") for c in cols) + " |", "|" + "---|" * len(cols)]
    out += ["| " + " | ".join(cell(r.get(c[audience])) for c in cols) + " |" for r in rows or []]
    if not rows:
        out.append("| " + " | ".join(["(no rows)"] + [""] * (len(cols) - 1)) + " |")
    return out + [""]


def tables_after(ir, qid, audience):
    out = []
    for t in ir.get("tables") or []:
        if t.get("after") == qid:
            out += table_lines(t, t.get("rows"), audience)
    return out


PLAIN_TYPES = {"account": "the same account", "device": "the same computer", "host": "the same computer",
               "hash": "the same file", "ip": "the same internet address", "app": "the same app"}


TYPE_WORDS = {"account": "account", "device": "device", "host": "host", "hash": "file hash", "ip": "IP address", "app": "app id"}


def count(n, word):
    return f"{n} {word}" + ("" if n == 1 else "s")


def item_state(m):
    if m.get("untriaged"):
        return "untriaged"
    if m.get("minutes") is not None:
        return f"{m['minutes']} minutes to triage"
    if not m.get("measured"):
        return "time to triage not measured"
    return m.get("status") or "closed"


def group_lines(ir, audience):
    """Q16's leads: one per group of related alerts (alert_groups.py), never one per alert."""
    ag = ir.get("alert_groups")
    if not ag:
        return []
    t = ag.get("totals") or {}
    groups = ag.get("groups") or []
    nm = ag.get("not_measured")
    if audience == "ir":
        out = ["### Q16 leads: related alerts, grouped by what they share", "",
               f"{t.get('items', 0)} alerts and incidents in {t.get('groups', 0)} groups, joined by a shared account object id, "
               "device id or host, file hash, IP address or app id; an alert inside an incident counts with it. Each group "
               "is one lead. Time to triage runs from creation to the first owner or status change.", ""]
        if nm:
            out += [f"Time to triage not measured for {nm.get('items')} items: {nm.get('why')}. Needs: {nm.get('access')} "
                    f"(granted by {nm.get('grants')}).", ""]
        for n, g in enumerate(groups, 1):
            shared = ", ".join(f"{TYPE_WORDS.get(s['type'], s['type'])} {code(s['value'])}" for s in g.get("shared") or []) or "nothing with another item"
            items = ", ".join(f"{m['id']} ({item_state(m)})" for m in g.get("items") or [])
            out += [f"{n}. **{g['id']}**: {count(len(g.get('items') or []), 'item')}; open {g.get('open')}; untriaged {g.get('untriaged')}"
                    + (f", the oldest since {code((g.get('oldest_untriaged') or '')[:10])}" if g.get("oldest_untriaged") else "")
                    + f". Shared: {shared}. Items: {items}."]
            body = [x for x in [g.get("query") or ""] + list(g.get("calls") or []) if x]
            if body:
                out += ["", "   ```kql" if g.get("query") else "   ```", *[f"   {ln}" for ln in "\n".join(body).splitlines()], "   ```"]
            out.append("")
        return out
    out = ["### Related alerts, taken together", "",
           f"Alerts that point at the same account, computer, file, internet address or app are one case, not several: "
           f"{t.get('items', 0)} alerts and incidents make {t.get('groups', 0)} groups.", ""]
    for g in groups:
        what = sorted({PLAIN_TYPES[s["type"]] for s in g.get("shared") or []})
        k = len(g.get("items") or [])
        out.append(f"- **{g['id']}:** {k} {'alert or incident' if k == 1 else 'alerts or incidents'}"
                   + (f" that share {' and '.join(what)}" if what else ", standing alone")
                   + (f"; {g['untriaged']} not yet picked up by anyone, the oldest since {(g.get('oldest_untriaged') or '')[:10]}."
                      if g.get("untriaged") else "; all picked up."))
    if nm:
        out += ["", f"How long these waited for a person could not be measured for {nm.get('items')} of them: the records "
                    "that keep it could not be read."]
    return out + [""]


def code(s):
    s = str(s)
    tick = "``" if "`" in s else "`"
    return f"{tick}{s}{tick}"


def proof_lines(p, root=""):
    """Where the analyst looks to confirm it, and what they should find there: never a file of this run. The saved
    read behind each item is ours (check_ir.py holds the answer to it); the document gives the place, the query or call
    keyed on ids, and the expectation."""
    kind, shows = p.get("kind"), p.get("shows", "")
    expect = f" Expect: {p['expect']}" if p.get("expect") else ""
    if kind == "file":
        return [f"- {shows}: {p.get('url') or W.place(root, p.get('path'))}.{expect}"]
    if kind in ("query", "api"):
        where = p.get("where") or W.place(root, p.get("result"))
        body = p.get("text") if kind == "query" else (f"{p.get('method') or 'GET'} {p['url']}" if p.get("url") else None)
        out = [f"- {shows}: in {where}.{expect}"]
        if body:
            lang = "kql" if kind == "query" and not str(body).lstrip().startswith(("resources", "authorizationresources", "resourcecontainers")) else ""
            out += ["", f"  ```{lang}", *[f"  {line}" for line in str(body).splitlines()], "  ```", ""]
        return out
    if kind == "evidence":
        return [f"- {shows}: {p.get('label', '')}, held by {p.get('holder') or 'the evidence owner'}.{expect}"]
    if kind == "portal":
        return [f"- {shows}: {p.get('where', '')}, {code(p.get('id'))}.{expect}"]
    return [f"- {shows} ({code(kind)}: not a known kind of proof)"]


def render(ir):
    h = ir["head"]
    win = h.get("window") or ["", ""]
    out = ["---", f'title: "Incident response: {h.get("subject", "")}"', "---", "",
           f"# Incident response: {h.get('subject', '')}", "",
           f"As of {code(h.get('as_of'))}. Attack window searched: {code(win[0])} to {code(win[1])}. {h.get('scope', '')}", "",
           "Each answer is **YES**, **NO** or **NOT PROVEN**. Each says where in our systems to look to confirm it, "
           "the query or call keyed on ids, and what you should find there; NOT PROVEN names the access or log that would "
           "settle it and what it would prove. Every figure here is in "
           f"{h.get('companion', 'technical.md')}, the technical companion. People's names are only in "
           f"{h.get('appendix', 'appendix.md')}; this document uses object ids.", ""] + defs(ir)
    acts = [(q, a) for q in ir["questions"] for a in q["answers"] if a.get("act")]
    out += ["## Act now", ""]
    out += [f"{n}. **{q['id']} {a.get('answer')}:** {a['act']}" for n, (q, a) in enumerate(acts, 1)] or ["Nothing to act on from these answers."]
    out += ["", "## Answers", "", "| # | Question | Answer |", "|---|---|---|"]
    for q in ir["questions"]:
        ans = " / ".join(a.get("answer", "?") for a in q["answers"]) or "NOT ANSWERED"
        out.append(f"| {q['id']} | {q['text']} | **{ans}** |")
    out.append("")
    for q in ir["questions"]:
        out += [f"## {q['id']}. {q['text']}", ""]
        if not q["answers"]:
            out += ["**NOT ANSWERED.**", ""]
            continue
        for a in q["answers"]:
            out += [f"**{a.get('answer')}.** {a.get('finding', '')}", ""]
            if a.get("answer") == "NOT PROVEN":
                needs = "; ".join(f"{n.get('access', '')} (granted by {n.get('grants', '')})" for n in a.get("needs") or [])
                out += [f"- **Why:** {a.get('why', '')}", f"- **Needs:** {needs}", f"- **Value:** {a.get('value', '')}",
                        "- **Why it was not settled here:**"]
                out += [f"  - {n.get('access', '')}: {BLOCKED.get(n.get('blocked'), n.get('blocked') or '?')}. {n.get('why_not_us', '')}"
                        for n in a.get("needs") or []]
                if a.get("clock"):
                    out.append(f"- **Clock:** {code(a['clock'])}")
                out.append("")
            if a.get("proof"):
                if a.get("answer") == "NO" and a.get("scope"):
                    out += [f"Scope searched: {a['scope'].get('searched', '')}", ""]
                out += ["Where to look:", ""]
                for p in a["proof"]:
                    out += proof_lines(p, ir.get("root", "")) if isinstance(p, dict) else [f"- {p}"]
                out.append("")
            if a.get("validate"):
                out += ["To confirm:", ""] + [f"{n}. {v}" for n, v in enumerate(a["validate"], 1)] + [""]
        out += tables_after(ir, q["id"], "ir")
        if q.get("key") == "open-alerts":
            out += group_lines(ir, "ir")
    placed = {q["id"] for q in ir["questions"]}
    for t in ir.get("tables") or []:
        if t.get("after") not in placed:
            out += table_lines(t, t.get("rows"), "ir")
    np = [(q, a) for q in ir["questions"] for a in q["answers"] if a.get("answer") == "NOT PROVEN"]
    if np:
        out += ["## What the NOT PROVEN answers need", "", "| # | Needs | Why not settled here | Granted by | Would prove | Clock |",
                "|---|---|---|---|---|---|"]
        for q, a in np:
            for n in a.get("needs") or [{}]:
                out.append(f"| {q['id']} | {n.get('access', '')} | {BLOCKED.get(n.get('blocked'), n.get('blocked') or '?')} | "
                           f"{n.get('grants', '')} | {a.get('value', '')} | {code(a['clock']) if a.get('clock') else ''} |")
        out.append("")
    if h.get("clocks"):
        out += ["## Evidence clocks", "", "| Evidence | Leaves its store | Where it is kept |", "|---|---|---|"]
        out += [f"| {c.get('evidence', '')} | {code(c.get('leaves'))} | {c.get('where') or W.place(ir.get('root', ''), c.get('source'))} |" for c in sorted(h["clocks"], key=lambda c: str(c.get("leaves")))]
        out.append("")
    out += ["## What these answers do not claim", "",
            "- A NO is given only where a search of the whole scope came back empty, or a measured fact rules YES out. "
            "Where a search covered part of the scope, did not answer, or the log is not kept, the answer is NOT PROVEN: "
            "no evidence that something happened is not proof that it did not.",
            "- Whether personal data in what was taken means anyone must be notified is Legal's decision. It is not answered here."]
    out += [f"- {x}" for x in h.get("limits") or []]
    out.append("")
    return "\n".join(out)


# Why a NOT PROVEN was not settled by the run itself: each need names one (check_ir.py refuses a need without it)
BLOCKED = {"rights": "We lack the rights",
           "rule": "Our own rule stops us",
           "elsewhere": "The record is kept somewhere this run does not read",
           "licence": "It needs a licence option we have not confirmed we hold",
           "fault": "A query of ours failed and can be run again"}

PLAIN = {"YES": "Yes. A record shows it; below is where the security team looks to see it for themselves.",
         "NO": "No. Either we searched everywhere it could be and found nothing, or a measured fact rules it out.",
         "NOT PROVEN": "We cannot say either way yet. The answer names what would settle it and who can give that access."}
# A NO to a question marked no_is_finding (is it contained, would we detect it again) is a record of a problem
NO_FINDING = "No, and that is the finding: a record shows it, and below is where the security team looks to see it for themselves."


def plain(q, answer):
    return NO_FINDING if answer == "NO" and q.get("no_is_finding") else PLAIN.get(answer, "")


def render_brief(ir):
    """ir-brief.md: the same answers for readers without a technical background. Every answer carries `means` and
    `matters` (check_ir.py refuses one without them); the proof follows them unchanged."""
    h = ir["head"]
    b = h.get("brief") or {}
    win = h.get("window") or ["", ""]
    comp, appx = h.get("companion", "technical.md"), h.get("appendix", "appendix.md")
    out = ["---", f'title: "{b.get("title") or "Incident response in plain English: " + h.get("subject", "")}"', "---", "",
           f"# {b.get('title') or 'Incident response in plain English: ' + h.get('subject', '')}", "",
           f"As of {h.get('as_of')}. Period searched: {win[0]} to {win[1]}.", "",
           "This is the plain-English version of ir.md, the answers the security operations team works from. Both are "
           "written from the same answer files, so they cannot disagree. Every figure here is in "
           f"{comp}, the technical companion, where each one can be checked. People are not named here: they are "
           f"labelled (for example \"account A\"), and {appx} gives the names.", ""] + defs(ir)
    out += ["## What happened", ""]
    for p in b.get("cover") or []:
        out += [p, ""]
    if b.get("connections"):
        out += ["## How our systems connect to it", "", "| System | What it is and how it connects | How we know |", "|---|---|---|"]
        out += [f"| {cell(c.get('system'))} | {cell(c.get('how'))} | {cell(c.get('source'))} |" for c in b["connections"]]
        out.append("")
    out += ["## How to read the answers", "", "Every question gets one of three answers, and nothing in between:", ""]
    out += [f"- **{k}:** {v}" for k, v in PLAIN.items()]
    flip = [q["text"] for q in ir["questions"] if q.get("no_is_finding")]
    if flip:
        out += ["", "A NO is not always the all-clear. To " + ", ".join(f"\"{t}\"" for t in flip)
                + ", NO is the problem found, shown on a record."]
    out += ["", "\"We found no sign of it\" is not the same as \"it did not happen\". Where a search could not cover "
            "everything, the answer is NOT PROVEN, not NO.", ""]
    if b.get("terms"):
        out += ["## Words used here", "", "| Word | Meaning |", "|---|---|"]
        out += [f"| {cell(t.get('term'))} | {cell(t.get('plain'))} |" for t in b["terms"]]
        out.append("")
    acts = [(q, a) for q in ir["questions"] for a in q["answers"] if a.get("act")]
    out += ["## What to do now", ""]
    out += [f"{n}. **{q['id']}:** {a.get('act_plain') or a['act']}" for n, (q, a) in enumerate(acts, 1)] or ["Nothing to act on from these answers."]
    out += ["", "## The answers at a glance", "", "| # | Question | Answer | What this means |", "|---|---|---|---|"]
    for q in ir["questions"]:
        for a in q["answers"] or [{}]:
            out.append(f"| {q['id']} | {q['text']} | **{a.get('answer', 'NOT ANSWERED')}** | {cell(a.get('means'))} |")
    out.append("")
    for q in ir["questions"]:
        out += [f"## {q['id']}. {q['text']}", ""]
        if not q["answers"]:
            out += ["**NOT ANSWERED.**", ""]
            continue
        for a in q["answers"]:
            out += [f"**{a.get('answer')}.** {plain(q, a.get('answer'))}", "",
                    f"**What this means:** {a.get('means', '')}", "", f"**Why it matters:** {a.get('matters', '')}", ""]
            if a.get("answer") == "NOT PROVEN":
                needs = "; ".join(f"{n.get('access', '')} (granted by {n.get('grants', '')})" for n in a.get("needs") or [])
                out += [f"**What would settle it:** {needs}. {a.get('value', '')}", "",
                        "**Why we could not check it ourselves:**", ""]
                out += [f"- {BLOCKED.get(n.get('blocked'), n.get('blocked') or '?')}: {n.get('why_not_us', '')} "
                        f"Who can unblock it: {n.get('grants', '')}." for n in a.get("needs") or []]
                out.append("")
                if a.get("clock"):
                    out += [f"**Deadline:** {a['clock']}, when the record it needs is gone.", ""]
            out += [f"**For the security team:** {a.get('finding', '')}", ""]
            if a.get("proof"):
                out += ["Where the security team looks:", ""]
                for p in a["proof"]:
                    out += proof_lines(p, ir.get("root", "")) if isinstance(p, dict) else [f"- {p}"]
                out.append("")
        out += tables_after(ir, q["id"], "brief")
        if q.get("key") == "open-alerts":
            out += group_lines(ir, "brief")
    placed = {q["id"] for q in ir["questions"]}
    for t in ir.get("tables") or []:
        if t.get("after") not in placed:
            out += table_lines(t, t.get("rows"), "brief")
    if h.get("clocks"):
        out += ["## Records with a deadline", "", "These records are deleted automatically on the date shown. After it, the "
                "question they answer cannot be settled.", "", "| Record | Deleted on |", "|---|---|"]
        out += [f"| {c.get('evidence', '')} | {c.get('leaves')} |" for c in sorted(h["clocks"], key=lambda c: str(c.get("leaves")))]
        out.append("")
    out += ["## What these answers do not claim", "",
            "- A NO is given only where a search of everything in scope came back empty, or a measured fact rules a YES "
            "out. Where a search could not cover everything, did not work, or the record is not kept, the answer is NOT "
            "PROVEN: no sign that something happened is not proof that it did not.",
            "- Whether personal data in what was taken means anyone must be notified is Legal's decision. It is not answered here."]
    out += [f"- {x}" for x in b.get("limits") or h.get("limits") or []]
    out.append("")
    return "\n".join(out)


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: ir_build.py <project>")
    root = sys.argv[1]
    ir, problems = assemble(root)
    if problems:
        for p in problems:
            print("FAILED:", p, file=sys.stderr)
        for stale in ("ir.md", "ir-brief.md", os.path.join("data", "derived", "ir.json")):
            if os.path.exists(os.path.join(root, stale)):
                os.remove(os.path.join(root, stale))
        sys.exit(1)
    with open(os.path.join(root, "data", "derived", "ir.json"), "w", encoding="utf-8") as f:
        json.dump({k: v for k, v in ir.items() if k != "root"}, f, indent=1, ensure_ascii=False)
    with open(os.path.join(root, "ir.md"), "w", encoding="utf-8") as f:
        f.write(render(ir))
    with open(os.path.join(root, "ir-brief.md"), "w", encoding="utf-8") as f:
        f.write(render_brief(ir))
    got = [a.get("answer") for q in ir["questions"] for a in q["answers"]]
    print(f"wrote ir.md and ir-brief.md: {len(ir['questions'])} questions; " + ", ".join(f"{x} {got.count(x)}" for x in ANSWERS)
          + f"; act now {sum(1 for q in ir['questions'] for a in q['answers'] if a.get('act'))}")


if __name__ == "__main__":
    main()
