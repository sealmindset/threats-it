#!/usr/bin/env python3
"""Incident-response answers (references/ir.md): puts data/derived/ir.json together from data/derived/ir-head.json and
one file per question in data/derived/ir/, and writes ir.md from it.

  python3 -I ir_build.py <project>

Every question in references/ir-questions.json (and any `extra` in the head) is answered YES, NO or NOT PROVEN. The
builder adds what must not be typed: each proof file's SHA-256, and each saved read's status and row count. It
writes what it is given; check_ir.py decides whether it holds. A file that is not valid JSON (cut off) is named and
nothing is written, so no ir.md from an earlier run is left looking like this one's.
"""
import glob, hashlib, json, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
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
    ir = {"head": head, "questions": [dict(q, answers=given.get(q["id"], [])) for q in questions],
          "unknown_ids": sorted(set(given) - {q["id"] for q in questions})}
    return ir, problems


def code(s):
    s = str(s)
    tick = "``" if "`" in s else "`"
    return f"{tick}{s}{tick}"


def proof_lines(p):
    kind, shows = p.get("kind"), p.get("shows", "")
    if kind == "file":
        return [f"- {shows}: {code(p.get('path'))} (SHA-256 {code(p.get('sha256_computed', 'file missing'))})"]
    if kind in ("query", "api"):
        read = f"HTTP {p.get('status', 'not read')} · rows {p.get('rows') if p.get('rows') is not None else '-'}"
        out = [f"- {shows}: {p.get('where', '')}, saved read {code(p.get('result'))} ({code(read)})"]
        body = p.get("text") if kind == "query" else f"{p.get('method', 'GET')} {p.get('url', '')}"
        if body:
            lang = "kql" if kind == "query" and not str(body).lstrip().startswith(("resources", "authorizationresources", "resourcecontainers")) else ""
            out += ["", f"  ```{lang}", *[f"  {line}" for line in str(body).splitlines()], "  ```", ""]
        return out
    if kind == "evidence":
        return [f"- {shows}: {p.get('label', '')}, kept at {code(p.get('location'))} (SHA-256 {code(p.get('sha256'))})"]
    if kind == "portal":
        return [f"- {shows}: {p.get('where', '')}, {code(p.get('id'))}"]
    return [f"- {shows} ({code(kind)}: not a known kind of proof)"]


def render(ir):
    h = ir["head"]
    win = h.get("window") or ["", ""]
    out = ["---", f'title: "Incident response: {h.get("subject", "")}"', "---", "",
           f"# Incident response: {h.get('subject', '')}", "",
           f"As of {code(h.get('as_of'))}. Attack window searched: {code(win[0])} to {code(win[1])}. {h.get('scope', '')}", "",
           "Each answer is **YES**, **NO** or **NOT PROVEN**. YES and NO carry proof you can re-run or open; NOT PROVEN "
           "names the access or log that would settle it and what it would prove. Every figure here is in "
           f"{h.get('companion', 'technical.md')}, the technical companion. People's names are only in "
           f"{h.get('appendix', 'appendix.md')}; this document uses object ids.", ""]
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
                out += [f"- **Why:** {a.get('why', '')}", f"- **Needs:** {needs}", f"- **Value:** {a.get('value', '')}"]
                if a.get("clock"):
                    out.append(f"- **Clock:** {code(a['clock'])}")
                out.append("")
            if a.get("proof"):
                if a.get("answer") == "NO" and a.get("scope"):
                    out += [f"Scope searched: {a['scope'].get('searched', '')}", ""]
                out += ["Proof:" if a.get("answer") != "NOT PROVEN" else "What we have:", ""]
                for p in a["proof"]:
                    out += proof_lines(p) if isinstance(p, dict) else [f"- {p}"]
                out.append("")
            if a.get("validate"):
                out += ["Validate:", ""] + [f"{n}. {v}" for n, v in enumerate(a["validate"], 1)] + [""]
    np = [(q, a) for q in ir["questions"] for a in q["answers"] if a.get("answer") == "NOT PROVEN"]
    if np:
        out += ["## What the NOT PROVEN answers need", "", "| # | Needs | Granted by | Would prove | Clock |", "|---|---|---|---|---|"]
        for q, a in np:
            for n in a.get("needs") or [{}]:
                out.append(f"| {q['id']} | {n.get('access', '')} | {n.get('grants', '')} | {a.get('value', '')} | "
                           f"{code(a['clock']) if a.get('clock') else ''} |")
        out.append("")
    if h.get("clocks"):
        out += ["## Evidence clocks", "", "| Evidence | Leaves its store | Read from |", "|---|---|---|"]
        out += [f"| {c.get('evidence', '')} | {code(c.get('leaves'))} | {code(c.get('source'))} |" for c in sorted(h["clocks"], key=lambda c: str(c.get("leaves")))]
        out.append("")
    out += ["## What these answers do not claim", "",
            "- A NO is given only where a search of the whole scope came back empty, or a measured fact rules YES out. "
            "Where a search covered part of the scope, did not answer, or the log is not kept, the answer is NOT PROVEN: "
            "no evidence that something happened is not proof that it did not.",
            "- Whether personal data in what was taken means anyone must be notified is Legal's decision. It is not answered here."]
    out += [f"- {x}" for x in h.get("limits") or []]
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
        for stale in ("ir.md", os.path.join("data", "derived", "ir.json")):
            if os.path.exists(os.path.join(root, stale)):
                os.remove(os.path.join(root, stale))
        sys.exit(1)
    with open(os.path.join(root, "data", "derived", "ir.json"), "w", encoding="utf-8") as f:
        json.dump(ir, f, indent=1, ensure_ascii=False)
    with open(os.path.join(root, "ir.md"), "w", encoding="utf-8") as f:
        f.write(render(ir))
    got = [a.get("answer") for q in ir["questions"] for a in q["answers"]]
    print(f"wrote ir.md: {len(ir['questions'])} questions; " + ", ".join(f"{x} {got.count(x)}" for x in ANSWERS)
          + f"; act now {sum(1 for q in ir['questions'] for a in q['answers'] if a.get('act'))}")


if __name__ == "__main__":
    main()
