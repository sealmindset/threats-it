#!/usr/bin/env python3
"""Detection drafts for the stages no live rule covers (references/detections.md). Offline: it reads the run's own
files and changes nothing in any tenant. The skill never creates, enables or changes a rule; every draft is NOT TESTED.

  python3 -I detection_build.py <project>

Reads data/derived/detections-head.json:
  {"coverage": <sentinel-coverage.json under data/, from sentinel_coverage.py>,
   "stages": [{"chain", "stage", "behaviour", "technique", "state"}, ...]}   every stage of every chain, with its standing
                                                                         detection's state (live, partial, blind,
                                                                         disabled, none, not assessed)
and one file per draft in data/derived/detections/<id>.json:
  {"id", "chain", "stage", "technique", "behaviour", "table", "query", "log_source"?, "label"}

For each draft it works out, from the coverage file, whether the table it reads is collected in any workspace the run
read (yes, with the workspaces; no; or not known, with the workspaces whose ingestion was not read). Writes
data/derived/detections.json and the section "Detection drafts for blind stages" in technical.md, between its markers.
check_detections.py holds them to the rules. ir_build.py gives Q15 its act line from them.
"""
import glob
import json
import os
import sys

START = "<!-- detection drafts: written from the run's records, do not edit -->"
END = "<!-- end of detection drafts -->"
LABEL = "NOT TESTED; never deployed by the skill"
NEEDS_DRAFT = ("blind", "partial", "disabled", "none")
SECTION = "Detection drafts for blind stages"


def read_json(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def inside(root, rel):
    if not isinstance(rel, str) or not rel:
        return None
    path = os.path.realpath(os.path.join(root, rel))
    data = os.path.realpath(os.path.join(root, "data")) + os.sep
    return path if path.startswith(data) and os.path.isfile(path) else None


def collected(cov, table):
    """("yes" | "no" | "not known", [workspaces]) for one table, from sentinel-coverage.json."""
    ws = (cov or {}).get("workspaces") or {}
    have, unknown = [], []
    for name, w in sorted(ws.items()):
        ing = w.get("ingested") if isinstance(w, dict) else None
        if isinstance(ing, list):
            if table in ing:
                have.append(name)
        else:
            unknown.append(name)  # ingestion not read ("NOT ASSESSED"), or the rules could not be listed
    if have:
        return "yes", have
    if unknown or not ws:
        return "not known", unknown
    return "no", []


def key(chain, stage):
    return (str(chain).strip().lower(), str(stage).strip())


def assemble(root):
    """(doc, problems). problems are structural (a missing head, a cut-off file); the rules are check_detections.py's."""
    problems = []
    try:
        head = read_json(os.path.join(root, "data", "derived", "detections-head.json"))
    except FileNotFoundError:
        return None, ["data/derived/detections-head.json is missing"]
    except ValueError as e:
        return None, [f"data/derived/detections-head.json is not valid JSON (cut off?): {e}"]
    cov = None
    cp = inside(root, head.get("coverage"))
    if not cp:
        problems.append(f"detections-head.json coverage {head.get('coverage')!r} is missing or not under data/ "
                        "(sentinel-coverage.json from sentinel_coverage.py)")
    else:
        try:
            cov = read_json(cp)
        except ValueError as e:
            problems.append(f"{head.get('coverage')} is not valid JSON (cut off?): {e}")
    drafts = []
    for path in sorted(glob.glob(os.path.join(root, "data", "derived", "detections", "*.json"))):
        try:
            d = read_json(path)
        except ValueError as e:
            problems.append(f"{os.path.relpath(path, root)} is not valid JSON (cut off?): {e}")
            continue
        if not isinstance(d, dict):
            problems.append(f"{os.path.relpath(path, root)} is not a draft (an object)")
            continue
        state, where = collected(cov, d.get("table")) if d.get("table") else ("not known", [])
        drafts.append(dict(d, file=os.path.relpath(path, root), collected=state, collected_in=where))
    stages = [s for s in head.get("stages") or [] if isinstance(s, dict)]
    by = {}
    for d in drafts:
        by.setdefault(key(d.get("chain"), d.get("stage")), []).append(d["id"] if d.get("id") else d["file"])
    for s in stages:
        s["drafts"] = by.get(key(s.get("chain"), s.get("stage")), [])
    turn_on = sorted({d["log_source"] for d in drafts if d.get("collected") != "yes" and d.get("log_source")})
    return {"head": head, "stages": stages, "drafts": drafts, "turn_on": turn_on}, problems


def cell(v):
    return str(v if v not in (None, "") else "-").replace("|", "\\|").replace("\n", " ")


def collected_cell(d):
    if d["collected"] == "yes":
        return "yes (" + ", ".join(d["collected_in"]) + ")"
    first = f"; turn on first: {d['log_source']}" if d.get("log_source") else ""
    if d["collected"] == "no":
        return "no, in any workspace read" + first
    return "not known: ingestion not read in " + (", ".join(d["collected_in"]) or "any workspace") + first


def render_block(doc):
    drafts, stages = doc["drafts"], doc["stages"]
    need = [s for s in stages if str(s.get("state") or "").lower() in NEEDS_DRAFT]
    out = [START, f"## {SECTION}", "",
           "For each attack-chain stage whose standing detection is blind, partial, disabled or none, a draft rule keyed on "
           "what the attacker has to do, never on an indicator alone. Each is " + LABEL + ": it was written from the "
           "run's records and run nowhere. Whether it fires, how often, and on what, is for the security operations team "
           "to find out before anything is turned on. The skill never creates, enables or changes a rule.", "",
           f"Stages: {len(stages)}; needing a draft: {len(need)}; drafts: {len(drafts)}; log sources to turn on first: "
           f"{len(doc['turn_on'])}" + (f" ({', '.join(doc['turn_on'])})" if doc["turn_on"] else "") + ".", ""]
    if stages:
        out += ["| Chain | Stage | Behaviour | ATT&CK | Standing detection | Drafts |", "|---|---|---|---|---|---|"]
        out += [f"| {cell(s.get('chain'))} | {cell(s.get('stage'))} | {cell(s.get('behaviour'))} | {cell(s.get('technique'))} | "
                f"{cell(s.get('state'))} | {cell(', '.join(s['drafts']) or 'none')} |" for s in stages]
        out.append("")
    for d in drafts:
        out += [f"### {cell(d.get('id'))}: {cell(d.get('chain'))}, stage {cell(d.get('stage'))}", "",
                f"- **Label:** {d.get('label', '')}",
                f"- **Behaviour it keys on:** {d.get('behaviour', '')}",
                f"- **ATT&CK:** {d.get('technique', '')}",
                f"- **Table:** {d.get('table', '')}; collected: {collected_cell(d)}", "",
                "```kql", *str(d.get("query") or "").rstrip("\n").splitlines(), "```", ""]
    if not drafts:
        out += ["No draft: no stage needs one." if not need else "No draft written yet.", ""]
    out.append(END)
    return "\n".join(out)


def q15_act(doc):
    """Q15's act line when it has none of its own (ir_build.py): the drafts, and the log sources to turn on first."""
    n = len(doc["drafts"])
    if not n:
        return None, None
    logs = doc["turn_on"]
    act = (f"The SOC reviews the {n} detection drafts in technical.md, \"{SECTION}\" ({LABEL})"
           + (f", and turns on {', '.join(logs)} first" if logs else "") + ".")
    plain = (f"Have the security operations team review the {n} draft detection rules for the steps nobody watches"
             + (" and switch on the records they need first" if logs else "") + "; none has been tried.")
    return act, plain


def with_block(doc, block):
    if START in doc and END in doc:
        return doc[:doc.index(START)] + block + doc[doc.index(END) + len(END):]
    return doc.rstrip("\n") + "\n\n" + block + "\n"


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: detection_build.py <project>")
    root = sys.argv[1]
    doc, problems = assemble(root)
    out_p = os.path.join(root, "data", "derived", "detections.json")
    if problems or doc is None:
        for p in problems:
            print("FAILED:", p, file=sys.stderr)
        if os.path.exists(out_p):
            os.remove(out_p)  # no drafts from an earlier run may stay looking like this one's
        sys.exit(1)
    with open(out_p, "w", encoding="utf-8") as f:
        json.dump(doc, f, indent=1, ensure_ascii=False)
    tech_p = os.path.join(root, "technical.md")
    if os.path.isfile(tech_p):
        t = open(tech_p, encoding="utf-8").read()
        with open(tech_p, "w", encoding="utf-8") as f:
            f.write(with_block(t, render_block(doc)))
    need = sum(1 for s in doc["stages"] if str(s.get("state") or "").lower() in NEEDS_DRAFT)
    print(f"detection drafts: {len(doc['drafts'])} for {need} stages needing one, of {len(doc['stages'])}; "
          f"log sources to turn on first: {len(doc['turn_on'])}; every draft {LABEL}")


if __name__ == "__main__":
    main()
