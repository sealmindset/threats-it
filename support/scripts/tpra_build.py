"""Put a third-party risk assessment together from its small files, and write its three documents.

  python3 -I tpra_build.py <project dir>

A vendor assessment is written one small file at a time (references/tpra.md, section 6), so no single answer
carries the whole report and a run that stops keeps what it wrote:
  data/derived/tpra-head.json              vendor, domains, snapshot, environment, instances, leads, recheck
  data/derived/tpra/incidents/<id>.json    one incident each; the file name is its id (I1.json)
  data/derived/tpra/areas/<area>.json      one risk area each; the file name is its key (AREAS below)
  data/derived/tpra/ai/<criterion>.json    one answer per AI criterion (references/tpra-ai-criteria.json), when the
                                           solution uses AI or the owner said it does (--ai); none with --no-ai
This script writes four files from them, and nothing in them is typed by hand:
  data/derived/tpra.json    the head, every incident and every area: what check_tpra.py checks
  tpra.md                   the ratings, the incidents, each area with its evidence, the AI criteria, the re-check
  vendor-questions.md       what public evidence could not settle, as questions for the vendor
  conditions.md             the conditions behind the ratings: contract terms to ask for, settings to change
A file that is not valid JSON or whose id or area is not its file name stops the script (exit 1) with the file
named; the four files from an earlier run are removed first. It judges nothing: check_tpra.py does.
"""
import glob
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import refs_build  # noqa: E402
import where as W  # noqa: E402  (where a reader looks; no published document names a file of this run)

_ROOT = [""]

AREAS = {"incident-history": "Incident history", "data-handling": "Data handling",
         "access-integration": "Access and integration", "fourth-parties": "Fourth parties",
         "platform-exposure": "Platform exposure", "resilience": "Resilience", "compliance-claims": "Compliance claims",
         "ai-use": "AI in the solution"}
AI_AREA = "ai-use"
AI_STATUS = ("involved", "declared", "not found", "not checked", "skipped")
ANSWER = {"settled": "Settled", "not settled": "Not settled: asked"}
CRITERIA = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "references", "tpra-ai-criteria.json")
WORDS = {"high": "High", "medium": "Medium", "low": "Low", "not assessed": "Not assessed"}
STATUS = {"confirmed": "Confirmed", "reported": "Reported, not confirmed"}
MADE = ("data/derived/tpra.json", "tpra.md", "vendor-questions.md", "conditions.md")
NOTE = "<!-- generated from the run's vendor assessment: do not edit by hand -->"
NOT_SHOWN = ("This is built from what is public and from read-only evidence, on the snapshot date. Nothing of the "
             "vendor's was scanned or tested. A vendor's own pages say what the vendor claims, not what is true. "
             "\"Reported, not confirmed\" means no statement from the vendor or a regulator was found, not that the "
             "report is false. An incident nobody has published is not here. A rating is a judgement held to the "
             "evidence listed under it, not a measurement, and it is not a decision to use or drop the vendor: that "
             "is the owner's.")


def catalog():
    """The AI criteria every assessment answers (references/tpra-ai.md), as the skill ships them."""
    with open(CRITERIA, encoding="utf-8") as f:
        return json.load(f)


def ai_status(t):
    return (t.get("ai") or {}).get("status")


def required_areas(t):
    """The seven areas, and the AI area unless the AI part was skipped with --no-ai."""
    return [k for k in AREAS if k != AI_AREA or ai_status(t) != "skipped"]


def order(name):
    return [int(p) if p.isdigit() else p for p in re.split(r"(\d+)", name)]


def read(root, path, key):
    name = os.path.relpath(path, root)
    try:
        with open(path, encoding="utf-8") as f:
            item = json.load(f)
    except ValueError as e:
        sys.exit(f"tpra_build: {name} is not valid JSON ({e}): write that file again")
    if not isinstance(item, dict) or item.get(key) != os.path.basename(path)[:-5]:
        sys.exit(f"tpra_build: {name} must hold one item whose {key} is its file name")
    return item


def load(root):
    d = os.path.join(root, "data", "derived")
    with open(os.path.join(d, "tpra-head.json"), encoding="utf-8") as f:
        t = json.load(f)
    files = sorted(glob.glob(os.path.join(d, "tpra", "incidents", "*.json")), key=lambda p: order(os.path.basename(p)))
    t["incidents"] = [read(root, p, "id") for p in files]
    found = {os.path.basename(p)[:-5]: p for p in glob.glob(os.path.join(d, "tpra", "areas", "*.json"))}
    t["areas"] = [read(root, found[k], "area") for k in AREAS if k in found]
    t["areas"] += [read(root, found[k], "area") for k in sorted(found) if k not in AREAS]  # check_tpra.py names these
    keys = [c["key"] for c in catalog()["criteria"]]
    got = {os.path.basename(p)[:-5]: p for p in glob.glob(os.path.join(d, "tpra", "ai", "*.json"))}
    t["ai_answers"] = [read(root, got[k], "criterion") for k in keys if k in got]
    t["ai_answers"] += [read(root, got[k], "criterion") for k in sorted(got) if k not in keys]  # check_tpra.py names these
    t["ai_criteria_version"] = catalog()["version"]
    return t


def cell(s):
    return " ".join(str(s).replace("|", "\\|").split())


def ticks(paths):
    """Where a reader confirms each piece of evidence (a URL, a tenant call or query), never a file of this run."""
    return "; ".join(dict.fromkeys(W.place(_ROOT[0], p) for p in paths if p)) or "none"


def sources(inc):
    return [inc.get("primary")] + list(inc.get("sources") or [])


def finding(f, incidents):
    if f.get("kind") == "incident":
        inc = incidents.get(f.get("incident")) or {}
        return f"- {f.get('incident')} ({STATUS.get(inc.get('status'), inc.get('status'))}): {f.get('text')} Evidence: {ticks(sources(inc))}"
    return f"- {f.get('text')} ({f.get('kind')}) Evidence: {ticks([f.get('evidence')])}"


def ai_line(t):
    ai = t.get("ai") or {}
    st, ev = ai.get("status"), ticks(ai.get("evidence") or [])
    if st == "involved":
        return (f"AI in the solution: yes, shown by {ev}. Every AI question (the thirty AI criteria) is answered below "
                "from evidence or put to the vendor.")
    if st == "declared":
        return ("AI in the solution: the owner says it does (`--ai`)" + (f"; the public material read was {ev}" if ai.get("evidence") else "")
                + ". Every AI question (the thirty AI criteria) is answered below from evidence or put to the vendor.")
    if st == "not found":
        return (f"AI in the solution: no use of AI was found in the vendor's public material ({ev}). That is not the same as "
                "none: the vendor is asked, and the AI questions go with the question.")
    if st == "not checked":
        return f"AI in the solution: not checked. {ai.get('reason')} The vendor is asked, and the AI questions go with the question."
    if st == "skipped":
        return "AI in the solution: not assessed in this run (`--no-ai`)."
    return "AI in the solution: not stated."


def ai_table(t):
    cat = catalog()
    crit = {c["key"]: c for c in cat["criteria"]}
    group = {g["key"]: g["name"] for g in cat["groups"]}
    rows = ["**AI criteria** (the skill's own list of thirty):", "",
            "| Group | Criterion | Answer | What the evidence says | Evidence |", "|---|---|---|---|---|"]
    for x in t.get("ai_answers") or []:
        c = crit.get(x.get("criterion")) or {}
        ans = ANSWER.get(x.get("answer"), x.get("answer"))
        if x.get("answer") == "settled" and x.get("concern"):
            ans += ": a concern"
        said = x.get("text") if x.get("answer") == "settled" else x.get("reason")
        rows.append(f"| {cell(group.get(c.get('group'), c.get('group')))} | {cell(c.get('title', x.get('criterion')))} | {ans} | "
                    f"{cell(said)} | {ticks([x.get('evidence')]) if x.get('answer') == 'settled' else 'asked'} |")
    return rows + [""]


def ai_questions(t, a):
    """The AI area's questions: its own, then every criterion not settled (or, with no AI found, the screening
    question and every criterion), grouped as the criteria are."""
    cat = catalog()
    out = ["## AI in the solution", ""]
    own = list(a.get("questions") or [])
    st = ai_status(t)
    if st in ("not found", "not checked"):
        own.append(cat["screening"])
        open_ = [(c, c["question"]) for c in cat["criteria"]]
    else:
        ans = {x.get("criterion"): x for x in t.get("ai_answers") or []}
        open_ = [(c, (ans[c["key"]].get("question") or c["question"])) for c in cat["criteria"]
                 if c["key"] in ans and (ans[c["key"]].get("answer") != "settled" or ans[c["key"]].get("question"))]
    out += [f"{n}. {q}" for n, q in enumerate(own, 1)] + ([""] if own else [])
    for g in cat["groups"]:
        qs = [q for c, q in open_ if c["group"] == g["key"]]
        if qs:
            out += [f"### {g['name']}", "", *[f"{n}. {q}" for n, q in enumerate(qs, 1)], ""]
    return out if len(out) > 2 else []


def render(t, refs=None, root=None):
    """The three documents, as {file name: text}. refs: refs_build.render()'s texts, for the header of tpra.md.
    root: the project, so evidence is written as where a reader looks (where.py), never as a file of the run."""
    if root:
        _ROOT[0] = root
    env, snap, areas = t.get("environment") or {}, t.get("snapshot"), t.get("areas") or []
    incidents = {i.get("id"): i for i in t.get("incidents") or []}
    out = [NOTE, f"# Third-party risk assessment: {t.get('vendor')}", "",
           f"Domains: {', '.join(t.get('domains') or [])}. Snapshot: {snap}. Read-only: nothing was scanned or tested.", ""]
    if env.get("status") == "found":
        out += ["An existing vendor: it was found in the environment.", "", "| Where it is used | Found by |", "|---|---|"]
        out += [f"| {cell(i.get('name'))} | {cell(ticks([i.get('evidence')]))} |" for i in t.get("instances") or []]
    elif env.get("status") == "not found":
        out += [f"A pre-contract assessment: the vendor was looked for in the environment and not found ({ticks(env.get('evidence') or [])}). "
                "No exposure of the organisation's own is claimed anywhere below."]
    else:
        out += [f"The environment was not checked: {env.get('reason')} No exposure of the organisation's own is claimed anywhere below."]
    out += ["", ai_line(t)]
    if refs:
        out += ["", refs["block"]]
    out += ["", "## Ratings", "", "| Area | Rating | Why |", "|---|---|---|"]
    out += [f"| {AREAS.get(a.get('area'), a.get('area'))} | {WORDS.get(a.get('rating'), a.get('rating'))} | "
            f"{cell(a.get('reason') if a.get('rating') == 'not assessed' else a.get('basis'))} |" for a in areas]
    out += ["", "## Incidents", ""]
    if incidents:
        out += ["| Id | Date | Incident | Status | Sources |", "|---|---|---|---|---|"]
        out += [f"| {i.get('id')} | {i.get('date')} | {cell(i.get('title'))}: {cell(i.get('summary'))} | {STATUS.get(i.get('status'), i.get('status'))} | {ticks(sources(i))} |"
                for i in incidents.values()]
        out += ["", "Confirmed: the vendor, a regulator or a breach notice says so. Reported, not confirmed: published by others only."]
    else:
        out += ["No published incident was found. That is what the search found, not proof that none happened."]
    for a in areas:
        out += ["", f"## {AREAS.get(a.get('area'), a.get('area'))}: {WORDS.get(a.get('rating'), a.get('rating'))}", ""]
        if a.get("rating") == "not assessed":
            out += [f"Not assessed: {a.get('reason')} Closes it: {a.get('closes')}", ""]
        else:
            out += [str(a.get("basis")), ""]
        if a.get("area") == AI_AREA and t.get("ai_answers"):
            out += ai_table(t)
        out += ["**Findings:**", *([finding(f, incidents) for f in a.get("findings") or []] or ["- none"]), "",
                "**Conditions that would lower it:**",
                *([f"- ({c.get('kind')}) {c.get('text')}" for c in a.get("conditions") or []] or ["- none"]), "",
                "**Not settled by public evidence:**", *([f"- {q}" for q in a.get("questions") or []] or ["- nothing"])]
    out += ["", "## Leads given", ""]
    out += [f"- {x.get('url')}: " + ("read and kept" if x.get("archived") else f"not archived ({x.get('failed')})")
            for x in t.get("leads") or []] or ["None were given: every source was found by the run."]
    re_ = t.get("recheck") or {}
    out += ["", "## Re-check", "", f"Run this again by {re_.get('date')}, or sooner when:", *[f"- {x}" for x in re_.get("triggers") or []],
            "", "## What this does not show", "", NOT_SHOWN, ""]

    head = f"{t.get('vendor')}, from the assessment of {snap} (`tpra.md`)"
    qs = [NOTE, f"# Questions for {t.get('vendor')}", "", f"What public evidence could not settle about {head}.", ""]
    cs = [NOTE, f"# Conditions for using {t.get('vendor')}", "",
          f"The conditions behind the ratings for {head}. Contract terms are for the vendor to agree; settings are the organisation's own to change.", ""]
    for a in areas:
        title = AREAS.get(a.get("area"), a.get("area"))
        if a.get("area") == AI_AREA:
            qs += ai_questions(t, a)
        elif a.get("questions"):
            qs += [f"## {title}", "", *[f"{n}. {q}" for n, q in enumerate(a["questions"], 1)], ""]
        for kind, label in (("contract", "Contract terms to ask for"), ("setting", "Settings to change on our side")):
            rows = [c.get("text") for c in a.get("conditions") or [] if c.get("kind") == kind]
            if rows:
                cs += [f"## {title}: {label}", "", *[f"- [ ] {r}" for r in rows], ""]
    return {"tpra.md": "\n".join(out), "vendor-questions.md": "\n".join(qs), "conditions.md": "\n".join(cs)}


if __name__ == "__main__":
    root = sys.argv[1]
    for rel in MADE:  # an earlier run's files: whatever happens below, they are not this run's result
        if os.path.exists(os.path.join(root, rel)):
            os.remove(os.path.join(root, rel))
    t = load(root)
    with open(os.path.join(root, MADE[0]), "w", encoding="utf-8") as f:
        json.dump(t, f, indent=1, ensure_ascii=False)
    for name, text in render(t, refs_build.build(root), root).items():  # build() reads the tpra.json just written
        with open(os.path.join(root, name), "w", encoding="utf-8") as f:
            f.write(text)
    print(f"tpra_build: {len(t['areas'])} areas and {len(t['incidents'])} incidents in data/derived/tpra.json, tpra.md, vendor-questions.md and conditions.md")
