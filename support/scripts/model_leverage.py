"""Mitigation leverage for a threat model: which few projects remove the most threats, and in what order.

Used by model_build.py (which writes the results) and check_model.py (which holds the documents to them); it is
not run on its own. The rules are in references/threat-model.md, section 7. In short:
  unit      one threat on one instance (a pair). The denominator of every figure is every pair in the model.
  resolves  a mitigation resolves a pair only when, applied to that instance, it makes one of the threat's
            dependencies false. Lowering likelihood or impact is "reduces"; a log_monitor item is "detects".
            Neither ever counts as resolving.
  credit    only on the instances the mitigation applies to. Resolving a pair that is already not susceptible
            gains nothing. Not-assessed pairs are counted apart from susceptible ones, never added to them.
Input, next to the cards (small files, one per threat):
  data/derived/mitigation-map/projects.json   {"projects": [{id, name, owner_role, tag, secondary_tag?, involves,
                                               purchase, effort, effort_evidence? | settles}]}
  data/derived/mitigation-map/<threat id>.json {"id", "mitigations": [{n, text, project, effect, breaks?,
                                               instances, reason}]}  one entry per mitigation of that card
Output: data/derived/leverage.json, a section of threat-model.md and one of leverage-and-coverage.md, and leverage-appendix.md.
"""
import glob
import json
import os
import sys

TAGS = ("Technology", "Process", "People")
EFFECTS = ("resolves", "reduces", "detects")
CLASSES = ("susceptible", "not assessed", "not susceptible")
WORDS = {"susceptible": "Susceptible", "not assessed": "Not assessed", "not susceptible": "Not susceptible"}
START = "<!-- where to start: written by model_build.py from data/derived/leverage.json, do not edit -->"
FULL = "<!-- mitigation leverage: written by model_build.py from data/derived/leverage.json, do not edit -->"
END = "<!-- end of generated leverage text -->"
TOP = 5


def map_dir(root):
    return os.path.join(root, "data", "derived", "mitigation-map")


def load(root):
    """(projects, {threat id: entries}), or None when the run has no map. Exits 1 on a file that cannot be read."""
    d = map_dir(root)
    if not os.path.isdir(d):
        return None
    out = {}
    for path in sorted(glob.glob(os.path.join(d, "*.json"))):
        try:
            with open(path, encoding="utf-8") as f:
                out[os.path.basename(path)[:-5]] = json.load(f)
        except ValueError as e:
            sys.exit(f"model_leverage: {os.path.relpath(path, root)} is not valid JSON ({e}): write that file again")
    projects = (out.pop("projects", None) or {}).get("projects") or []
    return projects, {tid: (m.get("mitigations") or []) if isinstance(m, dict) else [] for tid, m in out.items()}


def problems(model, projects, entries):
    """Everything wrong with the map; the build fails on any of it."""
    out, pids = [], set()
    inst = {i.get("id") for i in model.get("instances") or []}
    for p in projects:
        pid = p.get("id") or "(no id)"
        if pid in pids:
            out.append(f"project {pid}: the id is used twice")
        pids.add(pid)
        if not p.get("owner_role"):
            out.append(f"project {pid}: has no owner role")
        if not all(p.get(k) for k in ("name", "involves", "purchase")):
            out.append(f"project {pid}: needs a name, what is involved, and whether anything must be bought")
        if p.get("tag") not in TAGS or p.get("secondary_tag") not in (None, *TAGS):
            out.append(f"project {pid}: tag must be one of {', '.join(TAGS)}")
        if p.get("effort") == "not estimated":
            if not p.get("settles"):
                out.append(f"project {pid}: effort 'not estimated' must say what would settle it")
        elif not p.get("effort") or not p.get("effort_evidence"):
            out.append(f"project {pid}: an effort needs its evidence; without it write 'not estimated'")
    threats = {t.get("id"): t for t in model.get("threats") or []}
    for tid in sorted(set(entries) - set(threats)):
        out.append(f"{tid}: the map names a threat that is not in the model")
    for tid, t in threats.items():
        deps = {d.get("id"): d.get("text") for d in t.get("dependencies") or []}
        mapped = {e.get("n"): e for e in entries.get(tid) or []}
        if len(mapped) != len(entries.get(tid) or []):
            out.append(f"{tid}: a mitigation is mapped twice")
        for n, text in enumerate(t.get("mitigations") or [], 1):
            e = mapped.pop(n, None)
            if e is None or e.get("text") != text:
                out.append(f"{tid}: mitigation {n} is missing from the map, or its text is not the card's")
                continue
            if e.get("project") not in pids:
                out.append(f"{tid} mitigation {n}: project {e.get('project')!r} is not in the project list")
            if e.get("effect") not in EFFECTS or not e.get("reason"):
                out.append(f"{tid} mitigation {n}: needs an effect ({', '.join(EFFECTS)}) and a reason")
            if not e.get("instances") or not set(e["instances"]) <= inst:
                out.append(f"{tid} mitigation {n}: names an instance that does not exist, or none")
            if e.get("effect") == "resolves":
                if not e.get("breaks"):
                    out.append(f"{tid} mitigation {n}: 'resolves' with no dependency; without one it is 'reduces'")
                elif e["breaks"] not in deps:
                    out.append(f"{tid} mitigation {n}: dependency {e['breaks']!r} does not exist on that card")
                elif str(deps[e["breaks"]]) not in str(e.get("reason")):
                    out.append(f"{tid} mitigation {n}: the reason must quote the dependency it breaks: {deps[e['breaks']]!r}")
            elif e.get("breaks"):
                out.append(f"{tid} mitigation {n}: only 'resolves' names a dependency")
        for n in mapped:
            out.append(f"{tid}: the map has mitigation {n!r}, which the card does not")
    return out


def compute(model, projects, entries):
    """The derived data: every figure in the documents comes from here."""
    inst = [i.get("id") for i in model.get("instances") or []]
    verdict = {(t["id"], v.get("instance")): v.get("verdict") for t in model.get("threats") or [] for v in t.get("verdicts") or []}
    pairs = [(t["id"], i) for t in model.get("threats") or [] for i in inst]
    of = {c: [p for p in pairs if verdict.get(p) == c] for c in CLASSES}
    by, why, reduces, detects = {p["id"]: set() for p in projects}, {}, [], []
    for t in model.get("threats") or []:
        for e in sorted(entries.get(t["id"]) or [], key=lambda e: e["n"]):
            row = {"threat": t["id"], "n": e["n"], "text": e["text"], "project": e["project"], "reason": e["reason"]}
            if e["effect"] == "resolves":
                for i in e["instances"]:
                    by[e["project"]].add((t["id"], i))
                    why.setdefault((e["project"], t["id"], i), {"breaks": e["breaks"], "n": e["n"], "text": e["text"]})
            else:
                (reduces if e["effect"] == "reduces" else detects).append(row)
        detects += [{"threat": t["id"], "n": None, "text": x, "project": None, "reason": "a log_monitor item of the card"}
                    for x in t.get("log_monitor") or []]
    gain = {pid: {c: sorted(p for p in ps if verdict.get(p) == c) for c in CLASSES} for pid, ps in by.items()}
    rows = []
    for p in projects:
        g = gain[p["id"]]
        live = g["susceptible"] + g["not assessed"]
        rows.append({"id": p["id"], **{c: len(g[c]) for c in CLASSES}, "threats": len({t for t, _ in live}),
                     "instances": len({i for _, i in live}),
                     "pairs": [{"threat": t, "instance": i, "verdict": verdict.get((t, i)), **why[(p["id"], t, i)]}
                               for c in CLASSES for t, i in g[c]]})
    # greedy funding order: most still-unresolved susceptible pairs; not-assessed pairs break ties; then list order
    done, order = set(), []
    left = [p["id"] for p in projects]
    while left:
        new = {pid: (len(set(gain[pid]["susceptible"]) - done), len(set(gain[pid]["not assessed"]) - done)) for pid in left}
        best = max(left, key=lambda pid: new[pid])  # max keeps the first of equals: the project list's own order
        if new[best] == (0, 0):
            break
        done |= set(gain[best]["susceptible"]) | set(gain[best]["not assessed"])
        left.remove(best)
        order.append({"step": len(order) + 1, "project": best, "new_susceptible": new[best][0], "new_not_assessed": new[best][1],
                      "cum_susceptible": len(done & set(of["susceptible"])), "cum_not_assessed": len(done & set(of["not assessed"]))})
    live = {pid: set(g["susceptible"]) | set(g["not assessed"]) for pid, g in gain.items()}
    ids = [p["id"] for p in projects]
    overlaps = [{"a": a, "b": b, "susceptible": len(live[a] & live[b] & set(of["susceptible"])),
                 "not_assessed": len(live[a] & live[b] & set(of["not assessed"]))}
                for n, a in enumerate(ids) for b in ids[n + 1:] if live[a] & live[b]]
    covered = set().union(*live.values()) if live else set()
    return {"pairs": len(pairs), "threats": len(model.get("threats") or []), "instances": len(inst),
            "totals": {c: len(of[c]) for c in CLASSES}, "projects": rows, "order": order, "not_funded": left,
            "overlaps": overlaps, "reduces": reduces, "detects": detects,
            "unresolved": [{"threat": t, "instance": i, "verdict": verdict.get((t, i))}
                           for t, i in pairs if verdict.get((t, i)) != "not susceptible" and (t, i) not in covered]}


def frac(n, d):
    return f"{n}/{d} ({100 * n / d:.1f}%)" if d else f"{n}/0"


def cell(s):
    return " ".join(str(s).replace("|", "\\|").split())


def render(model, projects, lev, id_lines=()):
    """{"start": the Where to start section, "full": the Mitigation leverage section, "appendix": leverage-appendix.md}"""
    P, T, tot = {p["id"]: p for p in projects}, lev["pairs"], lev["totals"]
    names = {i.get("id"): i.get("name") for i in model.get("instances") or []}
    titles = {t["id"]: t.get("title") for t in model.get("threats") or []}
    rows = {r["id"]: r for r in lev["projects"]}
    counts = (f"{T} in this model: {frac(tot['susceptible'], T)} susceptible, {frac(tot['not assessed'], T)} not assessed, "
              f"{frac(tot['not susceptible'], T)} not susceptible")
    s = [START, "## Where to start", ""]
    if not T:
        s += ["A generic model has no instances, so there are no threat and instance pairs to count."]
    else:
        s += [f"Every figure counts pairs, one threat on one instance. There are {counts}. A project removes a pair only "
              "when it makes one of that threat's dependencies false on that instance.", ""]
        if tot["not assessed"]:
            s += [f"**The limit of these figures:** {frac(tot['not assessed'], T)} of the pairs are not assessed. For those, a "
                  "figure says what the work would remove if that instance turns out to be susceptible. It is not proven exposure.", ""]
        for o in lev["order"][:TOP]:
            p = P[o["project"]]
            effort = p["effort"] if p["effort"] != "not estimated" else f"not estimated. What would settle it: {p['settles']}"
            s += [f"### {o['step']}. {p['name']}", "",
                  f"- **What it is:** {p['involves']} ({p['tag']}{', ' + p['secondary_tag'] if p.get('secondary_tag') else ''})",
                  f"- **Removes, proven:** {frac(o['new_susceptible'], T)} more susceptible pairs; {frac(o['cum_susceptible'], T)} removed in total after this step.",
                  f"- **Would remove, not yet checked:** {frac(o['new_not_assessed'], T)} more not-assessed pairs; {frac(o['cum_not_assessed'], T)} in total after this step.",
                  f"- **Owner:** {p['owner_role']}", f"- **To buy:** {p['purchase']}", f"- **Effort:** {effort}", ""]
        if not lev["order"]:
            s += ["No project in the map removes a susceptible or a not-assessed pair."]
        elif len(lev["order"]) > TOP:
            s += [f"The full order of {len(lev['order'])} projects is under Mitigation leverage, in `leverage-and-coverage.md`."]
    s += [END]

    f = [FULL, "## Mitigation leverage", "",
         "How the figures are made. The unit is one threat on one instance (a pair), and the denominator is every pair in "
         f"the model: {counts if T else 'none, this is a generic model'}. A mitigation resolves a pair only when, applied to that "
         "instance, it makes one of the threat's dependencies false. A mitigation that lowers likelihood or impact without "
         "breaking a dependency reduces, and a logging or monitoring item detects; neither is counted as resolving. Credit "
         "is given only on the instances a mitigation applies to. A pair that is already not susceptible gains nothing. "
         "Not-assessed pairs are always counted apart from susceptible ones.", "",
         "### Projects", "", "| Project | Tag | Owner | Susceptible pairs resolved | Not-assessed pairs it would resolve | Already not susceptible (no gain) | Threats | Instances |",
         "|---|---|---|---|---|---|---|---|"]
    f += [f"| {p['id']} {cell(p['name'])} | {p['tag']}{'/' + p['secondary_tag'] if p.get('secondary_tag') else ''} | {cell(p['owner_role'])} | "
          f"{frac(rows[p['id']]['susceptible'], T)} | {frac(rows[p['id']]['not assessed'], T)} | {frac(rows[p['id']]['not susceptible'], T)} | "
          f"{rows[p['id']]['threats']}/{lev['threats']} | {rows[p['id']]['instances']}/{lev['instances']} |" for p in projects]
    f += ["", "### Funding order", "",
          "Greedy: take the project that resolves the most pairs that are susceptible and still unresolved, count again, and "
          "repeat. Not-assessed pairs break a tie; after that, the order of the project list.", "",
          "| Step | Project | New susceptible | New not assessed | Cumulative susceptible | Cumulative not assessed |", "|---|---|---|---|---|---|"]
    f += [f"| {o['step']} | {o['project']} {cell(P[o['project']]['name'])} | {frac(o['new_susceptible'], T)} | {frac(o['new_not_assessed'], T)} | "
          f"{frac(o['cum_susceptible'], T)} | {frac(o['cum_not_assessed'], T)} |" for o in lev["order"]] or ["| none | | | | | |"]
    if lev["not_funded"]:
        f += ["", "Not in the order, because they resolve nothing that is still unresolved: " + ", ".join(lev["not_funded"]) + "."]
    f += ["", "### Overlaps", ""]
    f += ([f"- {o['a']} and {o['b']} both resolve {frac(o['susceptible'], T)} susceptible and {frac(o['not_assessed'], T)} not-assessed pairs."
           for o in lev["overlaps"]] or ["No two projects resolve the same pair."])
    for key, title, none in (("reduces", "Reduces (lowers likelihood or impact, resolves no pair)", "No mitigation is mapped as reduces."),
                             ("detects", "Detects (resolves no pair)", "No detection item.")):
        f += ["", f"### {title}", ""]
        f += [f"- {x['threat']}" + (f" mitigation {x['n']} ({x['project']})" if x["n"] else " log and monitor") + f": {x['text']}. {x['reason']}"
              for x in lev[key]] or [none]
    f += ["", "### Pairs no project resolves", ""]
    f += [f"- {x['threat']} on {names.get(x['instance'], x['instance'])}: {WORDS.get(x['verdict'], x['verdict'])}" for x in lev["unresolved"]] or \
         ["Every susceptible and every not-assessed pair is resolved by at least one project."]
    f += ["", "Each project's pairs are listed one by one in `leverage-appendix.md`.", END]

    a = ["<!-- written by model_build.py from data/derived/leverage.json: do not edit -->",
         f"# Mitigation leverage appendix: {model.get('subject')}", "",
         f"Every pair each project resolves, from the mitigation map. Pairs: {counts if T else 'none'}.", "",
         *[x for ln in id_lines for x in (ln, "")],  # what each id used below means (refs_build.py)
         "What this leaves out: mitigations mapped as reduces or detects, which resolve no pair and are listed in the model; "
         "pairs no project resolves, listed there too; and any cost, which is never estimated here. A pair marked not assessed "
         "is one the project would resolve if that instance is susceptible. A pair already not susceptible gains nothing.", ""]
    for p in projects:
        r = rows[p["id"]]
        a += [f"## {p['id']} {p['name']}", "",
              f"Owner: {p['owner_role']}. Susceptible {frac(r['susceptible'], T)}, not assessed {frac(r['not assessed'], T)}, "
              f"already not susceptible {frac(r['not susceptible'], T)}.", ""]
        if r["pairs"]:
            a += ["| Threat | Instance | Verdict | Dependency it breaks | Mitigation |", "|---|---|---|---|---|"]
            a += [f"| {x['threat']} {cell(titles.get(x['threat']))} | {cell(names.get(x['instance'], x['instance']))} | "
                  f"{WORDS.get(x['verdict'], x['verdict'])} | {x['breaks']} | {x['n']}: {cell(x['text'])} |" for x in r["pairs"]]
        else:
            a += ["It resolves no pair."]
        a += [""]
    return {"start": "\n".join(s), "full": "\n".join(f), "appendix": "\n".join(a)}
