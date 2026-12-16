"""Define a run's own identifiers and cite its frameworks, from data: nothing here is typed into a report.

  python3 -I refs_build.py <project dir>

Reads the run's derived data and data/derived/references-head.json (what only the analyst can say:
references/frameworks.md), and writes data/derived/references.json:
  identifiers    every id scheme the run made up, found in the derived data (threat, dependency and instance ids in
                 model.json, project ids in the mitigation map, incident ids in tpra.json, statement ids in vex.json,
                 finding and path ids in paths.json): prefix, what it stands for, first and last id, count.
  published_ids  the published ids the derived data cites (MITRE ATT&CK, MITRE ATLAS, CVE, GHSA, CWE, OWASP list
                 items), counted, with the version the head gives.
  frameworks     the head's rows, as given: check_refs.py holds each to its archived source.
Then, when technical.md is there, it writes the Identifiers paragraph and the Frameworks table between its two
marker lines (under S0). model_build.py and tpra_build.py call build() to put the same text in the header of
threat-model.md and tpra.md. With no references-head.json nothing is written: check_refs.py then fails the build
and says what to add.
"""
import glob
import json
import os
import re
import sys

START = "<!-- identifiers and frameworks: generated from the run's references, do not edit by hand -->"
OLD_START = "<!-- identifiers and frameworks: written by refs_build.py from data/derived/references.json, do not edit -->"
_ROOT = [""]


def place(ref):
    """Where a reader finds a framework's text: its URL and the day it was read, never the archived file."""
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import where
    return where.place(_ROOT[0], ref)
END = "<!-- end of identifiers and frameworks -->"
MARK = "<!-- id definition -->"   # on every generated line that defines an id range: exempt from the verdict-word rule
RELATIONS = {"used": "Used", "same_shape": "Same shape", "comparable": "Comparable", "not_used": "Not used"}
# Prefixes that published schemes already use: a run never mints ids with one of these.
PUBLISHED_PREFIXES = ("T", "TA", "M", "S", "G", "C", "DS", "AML", "CVE", "GHSA", "CWE", "CAPEC", "ASI", "LLM", "D3",
                      "RHSA", "OSV", "KEV")
SCHEMES = (("MITRE ATT&CK", r"T\d{4}(\.\d{3})?", True), ("MITRE ATLAS", r"AML\.[A-Z]+\d{4}(\.\d{3})?", True),
           ("CVE", r"CVE-\d{4}-\d{4,}", False), ("GHSA", r"GHSA(-[0-9a-z]{4}){3}", False), ("CWE", r"CWE-\d+", True),
           ("OWASP list item", r"(ASI|LLM)\d{2}(:\d{4})?", True))   # (name, the whole id, a version is required)
DEFAULT_MEANING = {("TM", "threat"): "threat model", ("D", "dependency"): "dependency", ("I", "incident"): "incident",
                   ("V", "VEX statement"): "VEX statement", ("P", "project"): "project",
                   ("Q", "incident-response question"): "question"}
SKILL_KINDS = {"incident-response question"}   # numbered by the skill, the same in every run, not by the run
NOT_SCANNED = ("references.json", "references-head.json", "leverage.json", "model-head.json")


def read(root, rel):
    path = os.path.join(root, rel)
    if not os.path.isfile(path):
        return None
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def ids(items):
    return [str(x.get("id")) for x in items or [] if isinstance(x, dict) and x.get("id")]


def labels(items):
    """The ids of items that are labels the run gave, not the item's own name: an instance whose id is its resource's
    name ("gwprdapi001", named "gwprdapi001: Classic Basic") is the organisation's naming, not a numbering of
    this run's, and before 1.21.2 its line read "'gwprdapi' stands for None"."""
    return [i for i, x in zip(ids(items), [x for x in items or [] if isinstance(x, dict) and x.get("id")])
            if i not in str(x.get("name") or "")]


def own_ids(root):
    """[(kind, [ids])] for every id scheme the derived data holds."""
    out, model, tpra = [], read(root, "data/derived/model.json") or {}, read(root, "data/derived/tpra.json") or {}
    vex, paths = read(root, "data/derived/vex.json"), read(root, "data/derived/paths.json") or {}
    projects = read(root, "data/derived/mitigation-map/projects.json") or {}
    threats = model.get("threats") or []
    out.append(("threat", ids(threats)))
    out.append(("dependency", sorted({i for t in threats for i in ids(t.get("dependencies"))})))
    out.append(("instance", labels(model.get("instances"))))
    out.append(("project", ids(projects.get("projects"))))
    out.append(("incident", ids(tpra.get("incidents"))))
    out.append(("place the vendor is used", labels(tpra.get("instances"))))
    out.append(("VEX statement", ids(vex if isinstance(vex, list) else [])))
    out.append(("finding", ids(paths.get("findings"))))
    out.append(("path", ids(paths.get("paths"))))
    answers = [read(root, os.path.relpath(p, root)) for p in sorted(glob.glob(os.path.join(root, "data", "derived", "ir", "*.json")))]
    out.append(("incident-response question", sorted({i for i in ids(answers)}, key=lambda i: (len(i), i))))
    return out


def strings(x):
    if isinstance(x, dict):
        for k, v in x.items():
            yield k
            yield from strings(v)
    elif isinstance(x, list):
        for v in x:
            yield from strings(v)
    elif isinstance(x, str):
        yield x


def compute(root):
    """references.json as a dict, or None when the run has no references-head.json."""
    _ROOT[0] = root
    head = read(root, "data/derived/references-head.json")
    if head is None:
        return None
    meaning = DEFAULT_MEANING
    identifiers = []
    for kind, found in own_ids(root):
        groups = {}
        for i in found:
            m = re.fullmatch(r"([A-Za-z]+)[-_]?(\d+)", i)
            if m:  # an id that is a plain name ("prod-api") is not a numbering scheme
                groups.setdefault(m.group(1), []).append((int(m.group(2)), i))
        for prefix, got in sorted(groups.items()):
            got.sort()
            identifiers.append({"prefix": prefix, "kind": kind, "own": True, "first": got[0][1], "last": got[-1][1], "count": len(got),
                                "stands_for": (head.get("prefixes") or {}).get(prefix) or meaning.get((prefix, kind))})
    seen = set()
    for path in sorted(glob.glob(os.path.join(root, "data", "derived", "*.json"))):
        if os.path.basename(path) not in NOT_SCANNED:
            with open(path, encoding="utf-8") as f:
                seen |= set(strings(json.load(f)))
    cards = (read(root, "data/derived/model.json") or {}).get("threats") or []
    published = []
    for name, pattern, _ in SCHEMES:
        got = {s for s in seen if re.fullmatch(pattern, s)}  # the whole string: a loose T\d{4} also matches inside AML.T0051
        if got:
            # a card carries the scheme when it cites one of its ids anywhere: a technique, or a CVE in its text
            cite = re.compile(r"(?<![\w.-])(?:" + pattern + r")(?![\w-])")
            carrying = sum(1 for c in cards if any(cite.search(s) for s in strings(c)))
            published.append({"scheme": name, "version": (head.get("published_versions") or {}).get(name), "ids": len(got),
                              "items_carrying": carrying if cards else None})
    return {"method": head.get("method"), "identifiers": identifiers, "published_ids": published,
            "frameworks": head.get("frameworks") or []}


def cell(s):
    return " ".join(str(s).replace("|", "\\|").split())


def plural(k, word):
    return f"{k} {word}" + ("" if k == 1 else "s")


def id_line(i):
    span = f"{i['first']} to {i['last']}" if i["first"] != i["last"] else i["first"]
    whose = ("the skill's own numbering, the same in every run" if i["kind"] in SKILL_KINDS else "this run's own numbering")
    return (f"Each {i['kind']} has a label, {span}. '{i['prefix']}' stands for {i['stands_for']}; the labels are "
            f"{whose}, not a published standard's. {MARK}")


def lines_for(root, kinds):
    """The lines that define the ids of these kinds, as check_refs.py wants them in every document that names one:
    ir.md, ir-brief.md, dm.md and CSIRT.md name Q1 to Q17. None when the run keeps no references-head.json."""
    refs = compute(root)
    return [id_line(i) for i in refs["identifiers"] if i["kind"] in kinds] if refs else []


def render(refs):
    """{"id_lines": [one plain line per scheme], "block": the Identifiers paragraph and Frameworks table,
        "bullet": the line the briefing carries under "What we are not claiming"}"""
    lines = [id_line(i) for i in refs["identifiers"]]
    pub = []
    for p in refs["published_ids"]:
        on = f" on {plural(p['items_carrying'], 'threat')}" if p.get("items_carrying") is not None else ""
        pub.append(f"{p['scheme']}{' ' + p['version'] if p.get('version') else ''}: {plural(p['ids'], 'id')}{on}")
    b = [START, "**Identifiers.**", ""]
    b += [x for ln in lines for x in (ln, "")] or ["This report makes up no identifiers of its own.", ""]
    b += ["Published ids cited, each from its own scheme: " + "; ".join(pub) + "." if pub else "No published id is cited.", "",
          f"**Frameworks.** The method is the skill's own ({refs['method']}). It was not built from a published framework. "
          "Each framework this report relates to, and how:", "",
          "| Framework | Relation | In this report | Source and quote |", "|---|---|---|---|"]
    for f in refs["frameworks"]:
        name = f"{f.get('name')}{' ' + str(f['version']) if f.get('version') else ''}"
        what = str(f.get("in_this_report")) + (f" Limits: {f['limits']}" if f.get("limits") else "")
        if f.get("source"):
            src = place(f["source"])
            src += f": \"{f['quote']}\"" if f.get("quote") else ""
        else:
            src = f"not assessed: {f.get('not_assessed')}"
        b.append(f"| {cell(name)} | {RELATIONS.get(f.get('relation'), f.get('relation'))} | {cell(what)} | {cell(src)} |")
    b += ["", "Used: ids or a list are taken from it. Same shape: a step works the way it describes, but it was not used to "
          "build the report. Comparable: it lines up only by the analyst's reading. Not used: named because a reader may expect it.", END]
    used = [f"{f.get('name')}{' ' + str(f['version']) if f.get('version') else ''}" for f in refs["frameworks"] if f.get("relation") == "used"]
    bullet = (f"- The method is the skill's own ({refs['method']}); no published method was followed as a whole. It takes ids or lists from "
              + (", ".join(used) if used else "no published framework") + ". How it relates to every other framework a reader may expect "
              "is in `technical.md`, under Frameworks.")
    return {"id_lines": lines, "block": "\n".join(b), "bullet": bullet}


def build(root):
    """Write references.json and return render()'s texts; None, and nothing written, with no references-head.json."""
    out = os.path.join(root, "data", "derived", "references.json")
    if os.path.exists(out):
        os.remove(out)
    refs = compute(root)
    if refs is None:
        return None
    with open(out, "w", encoding="utf-8") as f:
        json.dump(refs, f, indent=1, ensure_ascii=False)
    return render(refs)


if __name__ == "__main__":
    root = sys.argv[1]
    texts = build(root)
    if texts is None:
        print("refs_build: no data/derived/references-head.json, so no references.json was written (check_refs.py says what to add)")
        sys.exit(0)
    tech_p = os.path.join(root, "technical.md")
    if os.path.isfile(tech_p):
        with open(tech_p, encoding="utf-8") as f:
            tech = f.read()
        tech = tech.replace(OLD_START, START)
        if tech.count(START) != 1 or tech.count(END) != 1 or tech.index(END) < tech.index(START):
            sys.exit(f"refs_build: technical.md needs these two lines, once each, where the references go (under S0):\n{START}\n{END}")
        with open(tech_p, "w", encoding="utf-8") as f:
            f.write(tech[:tech.index(START)] + texts["block"] + tech[tech.index(END) + len(END):])
    print("refs_build: data/derived/references.json written" + (", and the references in technical.md" if os.path.isfile(tech_p) else ""))
