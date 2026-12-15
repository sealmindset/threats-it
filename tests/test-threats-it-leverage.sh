#!/usr/bin/env bash
# A threat model says which few projects resolve the most threat and instance pairs, and in what order to fund
# them (owner, 2026-12-04). A synthetic model, 4 threats on 3 instances, with the answers worked out by hand:
#
#   verdicts        A1  A2  B1      S = susceptible, U = not assessed, N = not susceptible
#   TM1              S   S   S       12 pairs: 7 S, 3 U, 2 N
#   TM2              S   U   N
#   TM3              S   S   U
#   TM4              U   N   S
#   P1 (platform A only)  TM1 m1 breaks D1 on A1 A2; TM2 m1 breaks D1 on A1 A2      -> S 3, U 1, N 0
#   P2                    TM1 m2 breaks D2 on A1 A2 B1; TM3 m1 breaks D1 on all     -> S 5, U 1, N 0
#   P3 (reduces only)     TM2 m2, TM4 m2                                            -> nothing
#   P4                    TM4 m1 breaks D2 on A2 B1 (A2 is N: no gain)             -> S 1, U 0, N 1
#   greedy: P2 (5 S, 1 U) -> P1 (1 S, 1 U; beats P4's 1 S, 0 U on the tie) -> P4 (1 S). P3 is never funded.
#   overlap: P1 and P2 share TM1 on A1 and A2 (2 S). Unresolved: TM4 on A1 (U).
set -euo pipefail
cd "$(dirname "$0")/.."
fail=0
T=support
proj="$(mktemp -d)"; trap 'rm -rf "$proj"' EXIT
python3 -I - "$PWD/$T/scripts" "$proj" <<'PY' || fail=1
import copy, json, os, shutil, subprocess, sys
scripts, proj = sys.argv[1:]
bad = 0
CATS = ["Authentication", "Authorization", "Input Validation", "Data Exposure", "Encryption", "Session Management",
        "Network Security", "Configuration", "API Security", "Dependency Security", "Logging/Monitoring", "Error Handling"]
D = {"D1": "the agent accepts settings from any folder", "D2": "model calls bypass the gateway"}
def verdict(inst, v):
    ev = lambda dep, res: {"dependency": dep, "result": res, "source": "code", "evidence": "data/raw/code/x.json"}
    if v == "S": return {"instance": inst, "verdict": "susceptible", "checks": [ev("D1", "present"), ev("D2", "present")]}
    if v == "N": return {"instance": inst, "verdict": "not susceptible", "checks": [ev("D1", "absent")]}
    return {"instance": inst, "verdict": "not assessed", "reason": "not readable", "closes": "read access"}
def card(tid, vs, mitigations):
    return {"id": tid, "title": "Threat " + tid, "description": "d", "tactics": ["Initial Access"], "techniques": [{"id": "T1190"}],
            "procedure": "p", "risk": {"attack_vector": "Network", "attack_complexity": "Low", "privileges_required": "None",
                                       "user_interaction": "None", "ease_of_exploitation": "High", "ease_basis": "PoC"},
            "example": None, "impact": "i", "threat_actor": "a", "entry_point": "e", "detection_response": "r", "likelihood": "High",
            "dependencies": [{"id": k, "text": v} for k, v in D.items()], "mitigations": mitigations, "log_monitor": ["watch " + tid],
            "verdicts": [verdict(i, v) for i, v in zip(("A1", "A2", "B1"), vs)]}
CARDS = [card("TM1", "SSS", ["lock settings", "route calls"]), card("TM2", "SUN", ["lock settings again", "train people"]),
         card("TM3", "SSU", ["policy on calls"]), card("TM4", "UNS", ["sponsor every agent", "remind owners"])]
HEAD = {"subject": "agents", "kind": "own system", "attack_ids": "data/raw/attack-ids.json", "snapshot": "2026-12-04",
        "instances": [{"id": i, "name": n, "presence_evidence": "data/raw/code/x.json"} for i, n in (("A1", "agent one"), ("A2", "agent two"), ("B1", "other agent"))],
        "rounds": [{"round": 1, "new": 4}, {"round": 2, "new": 0}],
        "categories": [{"category": c, "none_because": "no such part"} for c in CATS]}
HEAD["categories"][7] = {"category": "Configuration", "threats": ["TM1", "TM2", "TM3", "TM4"]}
def proj_(pid, name, tag, **more):
    return dict({"id": pid, "name": name, "owner_role": "the platform owner", "tag": tag, "involves": "what is involved",
                 "purchase": "nothing to buy", "effort": "not estimated", "settles": "a pilot on one device"}, **more)
# P4 is listed before P1 on purpose: both add 1 susceptible pair at step 2, and only the not-assessed tie-break puts P1 first
PROJECTS = [proj_("P4", "Sponsor process", "Process"), proj_("P1", "Managed settings", "Technology"),
            proj_("P2", "Gateway policies", "Technology", secondary_tag="Process"), proj_("P3", "Awareness", "People")]
def m(n, text, project, effect, instances, breaks=None):
    e = {"n": n, "text": text, "project": project, "effect": effect, "instances": instances,
         "reason": f"It makes this false: {D[breaks]}" if breaks else "It lowers likelihood only."}
    return dict(e, breaks=breaks) if breaks else e
ALL = ["A1", "A2", "B1"]
MAP = {"TM1": [m(1, "lock settings", "P1", "resolves", ["A1", "A2"], "D1"), m(2, "route calls", "P2", "resolves", ALL, "D2")],
       "TM2": [m(1, "lock settings again", "P1", "resolves", ["A1", "A2"], "D1"), m(2, "train people", "P3", "reduces", ALL)],
       "TM3": [m(1, "policy on calls", "P2", "resolves", ALL, "D1")],
       "TM4": [m(1, "sponsor every agent", "P4", "resolves", ["A2", "B1"], "D2"), m(2, "remind owners", "P3", "reduces", ALL)]}
def write(d, projects, mp, with_map=True):
    shutil.rmtree(d, ignore_errors=True)
    for rel, text in {"data/raw/attack-ids.json": json.dumps({"techniques": {"T1190": "Exploit Public-Facing Application"}}),
                      "data/raw/code/x.json": "x"}.items():
        os.makedirs(os.path.dirname(os.path.join(d, rel)), exist_ok=True); open(os.path.join(d, rel), "w").write(text)
    os.makedirs(os.path.join(d, "data/derived/threats")); json.dump(HEAD, open(os.path.join(d, "data/derived/model-head.json"), "w"))
    for c in CARDS: json.dump(c, open(os.path.join(d, "data/derived/threats", c["id"] + ".json"), "w"))
    if with_map:
        os.makedirs(os.path.join(d, "data/derived/mitigation-map"))
        json.dump({"projects": projects}, open(os.path.join(d, "data/derived/mitigation-map/projects.json"), "w"))
        for tid, es in mp.items(): json.dump({"id": tid, "mitigations": es}, open(os.path.join(d, "data/derived/mitigation-map", tid + ".json"), "w"))
def py(name, d):
    p = subprocess.run([sys.executable, "-I", os.path.join(scripts, name), d], capture_output=True, text=True)
    return p.returncode, p.stdout + p.stderr
def say(name, ok, detail=""):
    global bad
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f"\n     {detail}")); bad |= not ok

d = os.path.join(proj, "good"); write(d, PROJECTS, MAP)
rc, out = py("model_build.py", d); say("the model with its mitigation map builds", rc == 0, out)
rc, out = py("check_model.py", d); say("and passes check_model.py", rc == 0, out)
L = json.load(open(os.path.join(d, "data/derived/leverage.json")))
P = {p["id"]: p for p in L["projects"]}
num = lambda pid: (P[pid]["susceptible"], P[pid]["not assessed"], P[pid]["not susceptible"], P[pid]["threats"], P[pid]["instances"])
say("12 pairs: 7 susceptible, 3 not assessed, 2 not susceptible", (L["pairs"], L["totals"]) == (12, {"susceptible": 7, "not assessed": 3, "not susceptible": 2}), str(L["totals"]))
say("a platform-only project is credited only on its platform's instances (P1: 3 S, 1 U; 2 threats, 2 instances)", num("P1") == (3, 1, 0, 2, 2), str(num("P1")))
say("P2 resolves 5 susceptible and 1 not-assessed pair across 3 instances", num("P2") == (5, 1, 0, 2, 3), str(num("P2")))
say("a reduces-only project resolves nothing", num("P3") == (0, 0, 0, 0, 0), str(num("P3")))
say("resolving a pair that is already not susceptible gains nothing (P4: 1 S, and 1 N counted apart)", num("P4") == (1, 0, 1, 1, 1), str(num("P4")))
order = [(o["project"], o["new_susceptible"], o["new_not_assessed"], o["cum_susceptible"], o["cum_not_assessed"]) for o in L["order"]]
say("the greedy order is P2, P1, P4 with the hand-computed cumulative figures; not-assessed pairs break the tie",
    order == [("P2", 5, 1, 5, 1), ("P1", 1, 1, 6, 2), ("P4", 1, 0, 7, 2)], str(order))
say("the reduces-only project is never in the funding order", L["not_funded"] == ["P3"], str(L["not_funded"]))
say("the overlap of P1 and P2 is 2 susceptible pairs", L["overlaps"] == [{"a": "P1", "b": "P2", "susceptible": 2, "not_assessed": 0}], str(L["overlaps"]))
say("the one pair no project resolves is TM4 on A1, not assessed; a not-susceptible pair is not listed",
    L["unresolved"] == [{"threat": "TM4", "instance": "A1", "verdict": "not assessed"}], str(L["unresolved"]))
say("2 mitigations reduce and 4 log_monitor items detect; none resolves", (len(L["reduces"]), len(L["detects"])) == (2, 4), "")
main = open(os.path.join(d, "threat-model.md")).read(); cov = open(os.path.join(d, "leverage-and-coverage.md")).read()
tab = open(os.path.join(d, "threats-and-verdicts.md")).read(); doc = main + cov   # the model's documents; the table is on its own
say("Where to start stays in the main document, and Mitigation leverage is in its own", "## Where to start" in main and "## Mitigation leverage" in cov and "## Mitigation leverage" not in main, "")
say("the verdict table is in its own document and not in the main one", "| Threat | Title | Instance | Verdict |" in tab and "| Threat | Title | Instance | Verdict |" not in main, "")
say("coverage and what it does not show follow the leverage", cov.index("## Mitigation leverage") < cov.index("## Coverage") < cov.index("## What this does not show") and "## Coverage" not in main, "")
say("each card carries its own verdict", "**Verdict:** TM4: " in main, "")
sys.path.insert(0, scripts); import model_leverage as ML   # the sentence appears only when more projects are ordered than Where to start shows
ML.TOP = 1; mp = ML.load(d); m = json.load(open(os.path.join(d, "data/derived/model.json")))
say("Where to start points to the document that holds the full order", "is under Mitigation leverage, in `leverage-and-coverage.md`." in ML.render(m, mp[0], ML.compute(m, *mp))["start"], "")
say("the main document says where the other two are", "`threats-and-verdicts.md`" in main and "`leverage-and-coverage.md`" in main, "")
app = open(os.path.join(d, "leverage-appendix.md")).read()
for name, text in [("the model opens with Where to start, in funding order", "### 1. Gateway policies"),
                   ("a figure is numerator/denominator and a percentage to one decimal", "5/12 (41.7%) more susceptible pairs; 5/12 (41.7%) removed in total"),
                   ("the limit on not-assessed pairs is stated", "3/12 (25.0%) of the pairs are not assessed"),
                   ("it is not called proven exposure", "It is not proven exposure."),
                   ("what a step removes is of the susceptible pairs, never called proven", "- **Removes, of the susceptible pairs:**"),
                   ("the owner and what must be bought are given", "- **To buy:** nothing to buy"),
                   ("an effort with no evidence reads not estimated, with what would settle it", "not estimated. What would settle it: a pilot on one device"),
                   ("the full table splits each project by verdict", "| P1 Managed settings | Technology | the platform owner | 3/12 (25.0%) | 1/12 (8.3%) | 0/12 (0.0%) | 2/4 | 2/3 |"),
                   ("the funding order shows the cumulative figures", "| 3 | P4 Sponsor process | 1/12 (8.3%) | 0/12 (0.0%) | 7/12 (58.3%) | 2/12 (16.7%) |"),
                   ("the overlap is listed", "- P1 and P2 both resolve 2/12 (16.7%) susceptible"),
                   ("a reduces item is listed apart", "- TM2 mitigation 2 (P3): train people."),
                   ("a detects item is listed apart", "- TM1 log and monitor: watch TM1."),
                   ("the unresolved pair is listed with its verdict", "- TM4 on agent one: Not assessed")]:
    say(name, text in doc, text)
say("the appendix lists each pair a project resolves, with the dependency it breaks",
    "| TM4 Threat TM4 | other agent | Susceptible | D2 | 1: sponsor every agent |" in app and "| TM4 Threat TM4 | agent two | Not susceptible | D2 |" in app, "")
say("the appendix says what it leaves out", "What this leaves out:" in app, "")

# a figure changed by hand, in the model or in the appendix, fails the check
open(os.path.join(d, "leverage-and-coverage.md"), "w").write(cov.replace("7/12 (58.3%) | 2/12 (16.7%) |", "8/12 (66.7%) | 2/12 (16.7%) |"))
rc, out = py("check_model.py", d); say("a figure in the model that does not match the derived data fails", rc != 0 and "does not match the derived data" in out, out)
open(os.path.join(d, "leverage-and-coverage.md"), "w").write(cov)
open(os.path.join(d, "threats-and-verdicts.md"), "w").write(tab.replace("| Not assessed |", "| Susceptible |", 1))
rc, out = py("check_model.py", d); say("a verdict changed by hand in the verdict table fails", rc != 0 and "threats-and-verdicts.md is missing or is not what the model gives" in out, out)
open(os.path.join(d, "threats-and-verdicts.md"), "w").write(tab)
open(os.path.join(d, "leverage-appendix.md"), "w").write(app.replace("Susceptible 5/12", "Susceptible 6/12"))
rc, out = py("check_model.py", d); say("a figure in the appendix that does not match fails", rc != 0 and "leverage-appendix.md is not what the map and the model give" in out, out)

def case(name, want, change, with_map=True):
    ps, mp = copy.deepcopy(PROJECTS), copy.deepcopy(MAP)
    change(ps, mp)
    c = os.path.join(proj, "case"); write(c, ps, mp, with_map)
    rc, out = py("model_build.py", c)
    if rc == 0: rc, out = py("check_model.py", c)
    say(name, rc != 0 and want in out, f"exit {rc}: {out.strip()[-300:]}")
case("a mitigation missing from the map fails", "TM1: mitigation 2 is missing from the map", lambda ps, mp: mp["TM1"].pop())
case("a dependency that does not exist fails", "dependency 'D9' does not exist on that card", lambda ps, mp: mp["TM3"][0].update(breaks="D9"))
case("an instance that does not exist fails", "names an instance that does not exist", lambda ps, mp: mp["TM3"][0].update(instances=["A1", "Z9"]))
case("a 'resolves' entry with no dependency fails", "'resolves' with no dependency", lambda ps, mp: mp["TM3"][0].pop("breaks"))
case("a 'resolves' reason that does not quote the dependency fails", "must quote the dependency it breaks", lambda ps, mp: mp["TM3"][0].update(reason="It helps."))
case("a 'reduces' entry that names a dependency fails", "only 'resolves' names a dependency", lambda ps, mp: mp["TM2"][1].update(breaks="D1"))
case("a project with no owner role fails", "project P2: has no owner role", lambda ps, mp: ps[2].update(owner_role=""))
case("an effort with no evidence fails", "an effort needs its evidence", lambda ps, mp: ps[1].update(effort="two weeks"))
case("a project the map names but the list lacks fails", "is not in the project list", lambda ps, mp: ps.pop())
case("a model with an instance and no mitigation map fails", "no mitigation map", lambda ps, mp: None, with_map=False)
sys.exit(bad)
PY
say() { if "${@:2}"; then echo "ok   $1"; else echo "FAIL $1"; fail=1; fi; }
g="$proj/good"; mkdir -p "$g/scripts" "$proj/bin"; cp "$T/templates/build.sh" "$g/scripts/build.sh"
printf '%s\n' '#!/bin/sh' 'while [ $# -gt 1 ]; do [ "$1" = "-o" ] && out="$2"; shift; done; echo pdf > "$out"' > "$proj/bin/pandoc"; chmod +x "$proj/bin/pandoc"
python3 -I "tests/stand-in/add_references.py" "$g"  # every report carries its references (tests/stand-in/add_references.py)
python3 -I tests/stand-in/describe_sources.py "$g"   # where a reader finds each stand-in source
say "the build makes the model's PDF and the leverage appendix's" sh -c "PATH='$proj/bin':\"\$PATH\" THREATS_IT='$PWD/$T' sh '$g/scripts/build.sh' >/dev/null 2>&1 && [ -s '$g/dist/threat-model.pdf' ] && [ -s '$g/dist/leverage-appendix.pdf' ] && [ -s '$g/dist/threats-and-verdicts.pdf' ] && [ -s '$g/dist/leverage-and-coverage.pdf' ]"

has() { if grep -qF -- "$1" "$2"; then echo "ok   $3"; else echo "FAIL $3"; fail=1; fi; }
F=$T/references/threat-model.md
has 'makes at least one of the threat'"'"'s dependencies false' "$F" "the reference defines resolves"
has 'never counts as resolving' "$F" "reduces and detects never count as resolving"
has 'one owner, one budget line, one piece of work' "$F" "a project is a deployable piece of work"
has 'never merged into one headline number' "$F" "not-assessed pairs are reported apart"
has 'Never guess costs' "$F" "costs are never guessed"
has 'not the conclusions' "$F" "the fact-check gets the cards and the map, not the conclusions"
has 'mitigation-map' commands/threats-it.md "the skill names the mitigation map"
has 'model_leverage.py' commands/threats-it.md "the skill lists the leverage module"
has 'really breaks the named dependency' "$T/references/fact-check.md" "the fact-check tests each resolves"
exit $fail
