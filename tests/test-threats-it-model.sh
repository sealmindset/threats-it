#!/usr/bin/env bash
# /threats-it builds a threat model of a subject and says, from evidence, whether each threat applies (owner, 2026-12-03).
# Part 1: check_model.py refuses a model that claims more than its evidence. Part 2: the rules are written down.
set -euo pipefail
cd "$(dirname "$0")/.."
fail=0
T=support
proj="$(mktemp -d)"; trap 'rm -rf "$proj"' EXIT
MODEL_PROJ="$proj" python3 -I - "$PWD/$T/scripts/check_model.py" <<'PY' || fail=1
import copy, json, os, subprocess, sys, tempfile
script, bad = sys.argv[1], 0
CATS = ["Authentication", "Authorization", "Input Validation", "Data Exposure", "Encryption", "Session Management",
        "Network Security", "Configuration", "API Security", "Dependency Security", "Logging/Monitoring", "Error Handling"]
def card(tid, title, verdicts):
    return {"id": tid, "title": title, "description": "d", "tactics": ["Initial Access"],
            "techniques": [{"id": "T1190"}], "procedure": "p",
            "risk": {"attack_vector": "Network", "attack_complexity": "Low", "privileges_required": "None",
                     "user_interaction": "None", "ease_of_exploitation": "High", "ease_basis": "PoC"},
            "example": None, "impact": "i", "threat_actor": "Cybercriminal", "entry_point": "the public API",
            "detection_response": "r", "likelihood": "High",
            "dependencies": [{"id": "D1", "text": "reachable from the internet"}, {"id": "D2", "text": "no request filter"}],
            "mitigations": ["m"], "log_monitor": ["l"], "verdicts": verdicts}
PRESENT = lambda dep: {"dependency": dep, "result": "present", "source": "aws", "evidence": "data/raw/aws/sg.json"}
GOOD = {
 "subject": "the public API", "kind": "own system", "attack_ids": "data/raw/attack-ids.json",
 "instances": [{"id": "I1", "name": "prod API", "presence_evidence": "data/raw/aws/lb.json"}],
 "rounds": [{"round": 1, "new": 2}, {"round": 2, "new": 1}, {"round": 3, "new": 0}],
 "categories": [{"category": c, "none_because": "no such part in this subject"} for c in CATS],
 "threats": [
  card("TM1", "Flooding the API", [{"instance": "I1", "verdict": "susceptible", "checks": [PRESENT("D1"), PRESENT("D2")]}]),
  card("TM2", "Reading data in transit", [{"instance": "I1", "verdict": "not susceptible", "checks": [
      {"dependency": "D2", "result": "absent", "source": "code", "evidence": "data/raw/code/tls.json"}]}]),
  card("TM3", "Guessing passwords", [{"instance": "I1", "verdict": "not assessed", "reason": "sign-in logs not readable",
                                      "closes": "Log Analytics Reader on the workspace"}])]}
GOOD["categories"][6] = {"category": "Network Security", "threats": ["TM1", "TM2"]}
GOOD["categories"][0] = {"category": "Authentication", "threats": ["TM3"]}
FILES = {"data/raw/attack-ids.json": json.dumps({"techniques": {"T1190": "Exploit Public-Facing Application"}}),
         "data/raw/aws/sg.json": "x", "data/raw/aws/lb.json": "x", "data/raw/code/tls.json": "x",
         "data/raw/example.txt": "x", "data/raw/atlas.html": "x", "outside.txt": "x",
         "threat-model.md": "| TM1 | Susceptible |\n| TM2 | Not susceptible |\n| TM3 | Not assessed |\nTM10 is another thing\n"}
def run(name, want, change=None, files=None):
    global bad
    doc, fs = copy.deepcopy(GOOD), dict(FILES, **(files or {}))
    if change: change(doc)
    with tempfile.TemporaryDirectory() as d:
        for rel, text in fs.items():
            if text is None: continue
            os.makedirs(os.path.dirname(os.path.join(d, rel)) or d, exist_ok=True)
            open(os.path.join(d, rel), "w").write(text)
        os.makedirs(os.path.join(d, "data/derived"), exist_ok=True)
        json.dump(doc, open(os.path.join(d, "data/derived/model.json"), "w"))
        r = subprocess.run([sys.executable, "-I", script, d], capture_output=True, text=True)
    ok = r.returncode == 0 if want is None else (r.returncode == 1 and want in r.stdout)
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f"  [exit {r.returncode}] {r.stdout.strip()[:300]} {r.stderr.strip()[-200:]}"))
    bad |= not ok
TH = lambda d, n=0: d["threats"][n]
V = lambda d, n=0: d["threats"][n]["verdicts"][0]
def generic(d):
    d.update(kind="technology", instances=[])
    for t in d["threats"]: t["verdicts"] = []
run("a model whose every verdict is in evidence passes", None)
run("susceptible with one dependency not checked is refused", "every dependency checked present", lambda d: V(d)["checks"].pop())
run("susceptible with a dependency checked absent is refused", "every dependency checked present", lambda d: V(d)["checks"][1].update(result="absent"))
run("a check with no evidence file is refused", "check's evidence", files={"data/raw/aws/sg.json": None})
run("a check whose evidence is empty is refused", "check's evidence", files={"data/raw/aws/sg.json": ""})
run("a check whose evidence is outside the project's raw data is refused", "check's evidence", lambda d: V(d)["checks"][0].update(evidence="outside.txt"))
run("a check from a source that is not tenant, aws or code is refused", "source must be", lambda d: V(d)["checks"][0].update(source="owner said so"))
run("a check on a dependency the card does not list is refused", "does not list", lambda d: V(d)["checks"][0].update(dependency="D9"))
run("not susceptible with nothing checked absent is refused", "checked absent", lambda d: V(d, 1)["checks"][0].update(result="present"))
run("not assessed with no reason is refused", "must say why", lambda d: V(d, 2).pop("reason"))
run("not assessed that names nobody to close it is refused", "must say why", lambda d: V(d, 2).pop("closes"))
run("a verdict of likely susceptible is refused", "verdict must be", lambda d: V(d).update(verdict="likely susceptible"))
run("a threat with no verdict for an instance is refused", "one verdict per instance", lambda d: TH(d).update(verdicts=[]))
run("an instance with no presence evidence is refused", "presence evidence", lambda d: d["instances"][0].pop("presence_evidence"))
run("a generic model with no instance and no verdicts passes", None, generic,
    files={"threat-model.md": "TM1 generic model, not assessed against any system\n"})
run("a generic model that still gives a verdict is refused", "none in a generic model",
    lambda d: (generic(d), TH(d).update(verdicts=[{"instance": "I1", "verdict": "not assessed", "reason": "r", "closes": "c"}])))
run("a generic model whose document calls a threat susceptible is refused", "does not hold", generic,
    files={"threat-model.md": "TM1 is susceptible\n"})
run("a model whose last round still added a threat is refused", "last round", lambda d: d["rounds"].pop())
run("rounds that do not add up to the threats are refused", "rounds add up", lambda d: d["rounds"][0].update(new=5))
run("two cards with the same title are refused", "merge the two cards", lambda d: TH(d, 1).update(title="flooding  the API!"))
run("a card with no mitigations is refused", "missing mitigations", lambda d: TH(d).update(mitigations=[]))
run("a card with no dependencies is refused", "missing dependencies", lambda d: (TH(d).update(dependencies=[]), V(d).update(checks=[])))
run("a risk value that is not on the card's list is refused", "risk.attack_vector", lambda d: TH(d)["risk"].update(attack_vector="Internet"))
run("an ATT&CK id that was not verified is refused", "not in the verified ATT&CK ids", lambda d: TH(d)["techniques"].append({"id": "T1557"}))
run("a technique that is not an ATT&CK id and has no archived page is refused", "no archived page", lambda d: TH(d)["techniques"].append({"id": "AML.T0051"}))
run("an ATLAS id with its archived page passes", None, lambda d: TH(d)["techniques"].append({"id": "AML.T0051", "evidence": "data/raw/atlas.html"}))
run("an example with no archived source is refused", "archived source", lambda d: TH(d).update(example={"text": "a breach"}))
run("an example with its archived source passes", None, lambda d: TH(d).update(example={"text": "a breach", "source": "data/raw/example.txt"}))
run("real-world ease of exploitation with no verified example is refused", "needs a verified example", lambda d: TH(d)["risk"].update(ease_basis="real-world"))
run("a category with no threat and no reason is refused", "say why none applies", lambda d: d["categories"][3].pop("none_because"))
run("a category left out is refused", "say why none applies", lambda d: d["categories"].pop(5))
run("a category listing a threat that does not exist is refused", "not in the model", lambda d: d["categories"][3].update(threats=["TM9"]))
run("a threat in no category is refused", "is in no category", lambda d: d["categories"][0].update(threats=[], none_because="x"))
run("a document that calls a not-assessed threat not susceptible is refused", "does not hold",
    files={"threat-model.md": "| TM1 | Susceptible |\n| TM2 | Not susceptible |\n| TM3 | Not susceptible |\n"})
run("a document that calls a not-susceptible threat susceptible is refused", "does not hold",
    files={"threat-model.md": "| TM1 | Susceptible |\n| TM2 | Susceptible |\n| TM3 | Not assessed |\n"})
run("a briefing that mentions a threat without its verdict is refused", "briefing.md mentions", files={"briefing.md": "TM1 is serious\n"})
run("another threat whose id only starts the same is not mistaken for it", None, files={"technical.md": "TM10 is not susceptible\n"})
d = os.environ["MODEL_PROJ"]   # a good model-only project, for the build check below
for rel, text in FILES.items():
    if rel == "outside.txt": continue
    os.makedirs(os.path.dirname(os.path.join(d, rel)) or d, exist_ok=True)
    open(os.path.join(d, rel), "w").write(text)
os.makedirs(os.path.join(d, "data/derived"), exist_ok=True)
json.dump(GOOD, open(os.path.join(d, "data/derived/model.json"), "w"))
sys.exit(bad)
PY
# A `model` run has threat-model.md and no report pair: the build checks the model and makes its PDF, and does not
# stop for a briefing or a technical companion that the run never writes. A pair that is half there is still checked.
mkdir -p "$proj/scripts" "$proj/bin"; cp "$T/templates/build.sh" "$proj/scripts/build.sh"
printf '%s\n' '#!/bin/sh' 'while [ $# -gt 1 ]; do [ "$1" = "-o" ] && out="$2"; shift; done; echo pdf > "$out"' > "$proj/bin/pandoc"; chmod +x "$proj/bin/pandoc"
if out="$(PATH="$proj/bin:$PATH" THREATS_IT="$PWD/$T" sh "$proj/scripts/build.sh" 2>&1)" && [ -s "$proj/dist/threat-model.pdf" ]; then
  echo "ok   a project with only a threat model builds its PDF"; else echo "FAIL a project with only a threat model builds its PDF: $(printf '%s' "$out" | tail -2)"; fail=1; fi
echo "# Briefing" > "$proj/briefing.md"
if PATH="$proj/bin:$PATH" THREATS_IT="$PWD/$T" sh "$proj/scripts/build.sh" >/dev/null 2>&1; then
  echo "FAIL a briefing with no technical companion still fails the build"; fail=1; else echo "ok   a briefing with no technical companion still fails the build"; fi
R=$T/references
flat() { tr '\n' ' ' | tr -s ' '; }
has() { if [ "$(flat < "$2" | grep -cF -- "$1")" -gt 0 ]; then echo "ok   $3"; else echo "FAIL $3"; fail=1; fi; }
F=$R/threat-model.md
has '/threats-it model <subject>' "$F" "the standalone run is defined"
has 'Inside every threat-feed run' "$F" "the in-run pass is defined"
has 'confirmed present in the environment' "$F" "a feed run models only the products the organisation runs"
has 'not present, not modelled' "$F" "products not present are listed, not modelled"
has 'A name match is a name hint' "$F" "a technology subject is not matched to a system by name alone"
has 'generic model, not assessed against any system' "$F" "a subject with no instance found gets no verdict"
has 'never a reason to leave a threat out' "$F" "a safeguard does not remove a threat from the model"
has 'until a round adds no new threat' "$F" "the model stops when a round adds nothing"
has 'one weakness and one fix' "$F" "duplicate cards are merged"
has '**Susceptibility:**' "$F" "the card carries the susceptibility block"
has 'Only a read-only check decides a verdict' "$F" "verdicts come from evidence only"
has 'never from what the owner says' "$F" "the owner's word is not evidence"
has 'no verified example' "$F" "an example with no archived source is dropped"
has 'never cited from memory' "$F" "technique ids are verified, not remembered"
has 'Describe, Get and List calls only' "$F" "AWS is read with read-only calls"
has 'never run' "$F" "a repository is read, never run"
has 'in the code at' "$F" "a verdict from code says it is about the code"
has 'No working exploit code, payloads or credentials' "$F" "no exploit code in a card"
has 'asked every time' "$F" "publishing to Confluence is asked each time"
has 'What this does not show' "$F" "the model says what it does not show"
S=commands/threats-it.md
has '**5c — Threat model.**' "$S" "the skill has the threat model step"
has '`model <subject>`' "$S" "the skill takes the model input"
has 'check_model.py' "$S" "the skill lists the checker"
has 'check_model.py' "$T/templates/build.sh" "the build runs the checker"
has 'threat-model' "$T/templates/build.sh" "the build makes the threat model PDF"
has 'threat-model.md' "$R/report-standard.md" "the report standard defines the threat model document"
has 'a threat called susceptible or not susceptible' "$R/fact-check.md" "the fact-check looks for verdicts with no check behind them"
has 'model.json' "$R/fact-check.md" "the fact-check reads the model"
exit $fail
