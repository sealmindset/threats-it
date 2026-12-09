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
python3 -I "tests/stand-in/add_references.py" "$proj"  # every report carries its references (tests/stand-in/add_references.py)
if out="$(PATH="$proj/bin:$PATH" THREATS_IT="$PWD/$T" sh "$proj/scripts/build.sh" 2>&1)" && [ -s "$proj/dist/threat-model.pdf" ]; then
  echo "ok   a project with only a threat model builds its PDF"; else echo "FAIL a project with only a threat model builds its PDF: $(printf '%s' "$out" | tail -2)"; fail=1; fi
echo "# Briefing" > "$proj/briefing.md"
if PATH="$proj/bin:$PATH" THREATS_IT="$PWD/$T" sh "$proj/scripts/build.sh" >/dev/null 2>&1; then
  echo "FAIL a briefing with no technical companion still fails the build"; fail=1; else echo "ok   a briefing with no technical companion still fails the build"; fi
# One small file per card (E01-S5): model_build.py puts model.json together from the head and the card files and
# writes threat-model.md from it, so no answer has to carry every card and a stopped run keeps the cards it wrote.
split="$proj/split-run"; mkdir -p "$split"
python3 -I - "$proj" "$split" <<'PY' || fail=1
import json, os, shutil, sys
proj, split = sys.argv[1:]
m = json.load(open(os.path.join(proj, "data/derived/model.json")))
shutil.copytree(os.path.join(proj, "data/raw"), os.path.join(split, "data/raw"))
os.makedirs(os.path.join(split, "data/derived/threats"))
head = dict({k: v for k, v in m.items() if k != "threats"}, snapshot="2026-12-04", parts=["the listener", "the sign-in"])
json.dump(head, open(os.path.join(split, "data/derived/model-head.json"), "w"))
for t in m["threats"]:
    json.dump(t, open(os.path.join(split, "data/derived/threats", t["id"] + ".json"), "w"))
json.dump(dict(head, threats=m["threats"]), open(os.path.join(split, "want.json"), "w"))
# a model with an instance carries a mitigation map (references/threat-model.md, section 7; tests/test-threats-it-leverage.sh)
os.makedirs(os.path.join(split, "data/derived/mitigation-map"))
json.dump({"projects": [{"id": "P1", "name": "Request filter", "owner_role": "the API owner", "tag": "Technology", "involves": "a filter in front of the API",
                         "purchase": "nothing to buy", "effort": "not estimated", "settles": "a trial on one route"}]},
          open(os.path.join(split, "data/derived/mitigation-map/projects.json"), "w"))
for t in m["threats"]:
    json.dump({"id": t["id"], "mitigations": [{"n": 1, "text": "m", "project": "P1", "effect": "resolves", "breaks": "D2", "instances": ["I1"],
                                               "reason": "It makes this false: no request filter"}]},
              open(os.path.join(split, "data/derived/mitigation-map", t["id"] + ".json"), "w"))
PY
B=$T/scripts/model_build.py
say() { if "${@:2}"; then echo "ok   $1"; else echo "FAIL $1"; fail=1; fi; }
same() { python3 -I -c 'import json,sys; sys.exit(json.load(open(sys.argv[1])) != json.load(open(sys.argv[2])))' "$1" "$2"; }
say "model_build puts the head and the card files together" python3 -I "$B" "$split"
say "the model it writes is the head plus every card, nothing added or dropped" same "$split/data/derived/model.json" "$split/want.json"

# What the model revealed (owner, 2026-12-05): beliefs put to the model, answered from its cards, in a fourth document.
rev="$proj/revealed"; cp -R "$split" "$rev"; K=$T/scripts/check_model.py
say "with no belief, there is no fourth document" test ! -e "$rev/what-the-model-revealed.md"
mkdir -p "$rev/data/derived/beliefs"
belief() { python3 -I -c 'import json,sys; json.dump(dict(belief=sys.argv[2], held_by="people", verdict=sys.argv[3], why="The cards are about who can reach it.", means="Start with who can reach it.", threats=[t for t in sys.argv[4].split(",") if t]), open(sys.argv[1], "w"))' "$@"; }
belief "$rev/data/derived/beliefs/1.json" "It thinks for itself" "not supported" "TM1,TM2"
belief "$rev/data/derived/beliefs/2.json" "It costs a fortune to fix" "cannot say" ""
python3 -I "$B" "$rev" >/dev/null
W="$rev/what-the-model-revealed.md"
say "a belief gives the fourth document, with the model's answer" grep -qF '**The model'"'"'s answer:** Not supported.' "$W"
say "the belief is in the person's words" grep -qF '## 1. "It thinks for itself"' "$W"
say "each card it rests on is named with its verdict" grep -qF -- '- TM1 Flooding the API: Susceptible on prod API.' "$W"
say "an answer the cards do not bear on reads as the model cannot say" grep -qF '**The model'"'"'s answer:** The model cannot say.' "$W"
say "it says who it is for and that it is not a measurement" grep -qF 'For readers who are not technical.' "$W"
say "a model with its beliefs answered passes the check" python3 -I "$K" "$rev"
refuse() { local out; out="$(python3 -I "$K" "$rev" 2>&1)" && { echo "FAIL $1 (passed)"; fail=1; return; }; if printf '%s' "$out" | grep -qF "$2"; then echo "ok   $1"; else echo "FAIL $1: $out"; fail=1; fi; }
echo "edited by hand" >> "$W"
refuse "the fourth document changed by hand is refused" "what-the-model-revealed.md is missing or is not what the model gives"
belief "$rev/data/derived/beliefs/1.json" "It thinks for itself" "supported" ""; python3 -I "$B" "$rev" >/dev/null
refuse "an answer with no card behind it is refused" "belief 1: 'supported' rests on no card"
belief "$rev/data/derived/beliefs/1.json" "It thinks for itself" "partly" "TM1,TM99"; python3 -I "$B" "$rev" >/dev/null
refuse "a card that is not in the model is refused" "belief 1: rests on TM99, which is not in the model"
belief "$rev/data/derived/beliefs/1.json" "It thinks for itself" "true" "TM1"; python3 -I "$B" "$rev" >/dev/null
refuse "an answer outside the four is refused" "belief 1: needs the belief, why, and a verdict from"
printf '{"belief": "cut o' > "$rev/data/derived/beliefs/1.json"
out="$(python3 -I "$B" "$rev" 2>&1)" && { echo "FAIL a belief file that was cut off is named"; fail=1; } || { printf '%s' "$out" | grep -q "beliefs/1.json is not valid JSON" && [ ! -e "$W" ] && echo "ok   a belief file that was cut off is named, and no document from before is left" || { echo "FAIL cut-off belief: $out"; fail=1; }; }
rm -r "$rev/data/derived/beliefs"; python3 -I "$B" "$rev" >/dev/null
say "taking the beliefs away takes the document away, and the model still passes" sh -c "[ ! -e '$W' ] && python3 -I '$K' '$rev' >/dev/null"
say "the model and the document it writes pass check_model.py" python3 -I "$T/scripts/check_model.py" "$split"
M="$split/threat-model.md"
say "the document carries each card in the fixed layout" grep -qF "## Threat: TM1 Flooding the API" "$M"
say "the document names a technique as the verified check gave it" grep -qF "T1190 Exploit Public-Facing Application" "$M"
say "a card with no example reads 'no verified example'" grep -qF "**Real-World Example:** no verified example" "$M"
say "a verdict is a row for its instance, in the verdict table's own document" grep -qF "| TM3 | Guessing passwords | prod API | Not assessed |" "$split/threats-and-verdicts.md"
say "the card says its verdict too" grep -qF "**Verdict:** TM3: Not assessed on prod API." "$M"
say "a not-assessed row says why and who closes it" grep -qF "closes it: Log Analytics Reader on the workspace" "$M"
say "the model says what it does not show, with its coverage" grep -qF "## What this does not show" "$split/leverage-and-coverage.md"
# a run that stopped: the cards already on disk are kept, and the next card is added to them
mv "$split/data/derived/threats/TM3.json" "$split/TM3.later"; mv "$split/data/derived/mitigation-map/TM3.json" "$split/TM3.map"  # its map is not written yet either
python3 -I "$B" "$split" >/dev/null 2>&1
say "with one card not written yet, the model holds the cards that are on disk" [ "$(grep -c '^## Threat: ' "$M")" = 2 ]
say "and check_model.py does not pass it as finished" sh -c "! python3 -I '$T/scripts/check_model.py' '$split' >/dev/null 2>&1"
mv "$split/TM3.later" "$split/data/derived/threats/TM3.json"; mv "$split/TM3.map" "$split/data/derived/mitigation-map/TM3.json"
python3 -I "$B" "$split" >/dev/null 2>&1
say "when the missing card is written, the model is whole again" same "$split/data/derived/model.json" "$split/want.json"
# a card that was cut off mid-write
cp "$split/data/derived/threats/TM2.json" "$split/TM2.good"; head -c 40 "$split/TM2.good" > "$split/data/derived/threats/TM2.json"
out="$(python3 -I "$B" "$split" 2>&1)" && rc=0 || rc=$?
say "a card file cut off mid-write stops the script (exit 1)" [ "$rc" = 1 ]
say "it names the file to write again" sh -c "printf '%s' \"\$1\" | grep -qF 'data/derived/threats/TM2.json is not valid JSON'" _ "$out"
say "no model or document from the earlier run is left behind" sh -c "[ ! -e '$split/data/derived/model.json' ] && [ ! -e '$M' ]"
sed 's/"id": "TM2"/"id": "TM9"/' "$split/TM2.good" > "$split/data/derived/threats/TM2.json"
out="$(python3 -I "$B" "$split" 2>&1)" && rc=0 || rc=$?
say "a card whose id is not its file name is refused" sh -c "[ '$rc' = 1 ] && printf '%s' \"\$1\" | grep -qF 'id is its file name'" _ "$out"
cp "$split/TM2.good" "$split/data/derived/threats/TM2.json"
# the build runs it first, so the PDF is made from the card files
mkdir -p "$split/scripts"; cp "$T/templates/build.sh" "$split/scripts/build.sh"; rm -f "$split/data/derived/model.json" "$M"
python3 -I "tests/stand-in/add_references.py" "$split"  # every report carries its references (tests/stand-in/add_references.py)
python3 -I tests/stand-in/describe_sources.py "$split"   # where a reader finds each stand-in source
say "the build puts the model together from the card files and makes the PDF" sh -c "PATH='$proj/bin':\"\$PATH\" THREATS_IT='$PWD/$T' sh '$split/scripts/build.sh' >/dev/null 2>&1 && [ -s '$split/dist/threat-model.pdf' ] && [ -s '$M' ]"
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
has 'one small file per threat' "$F" "each card is its own file"
has 'never typed by hand' "$F" "the model and the document are written by the script"
has 'A run that stopped' "$F" "a stopped run picks up from the cards on disk"
has 'one card per answer' "$F" "no answer carries more than one card"
S=commands/threats-it.md
has 'model_build.py' "$S" "the skill lists the script that puts the model together"
has 'Beliefs put to the test' "$S" "the skill puts beliefs to the model"
has 'No pick means no such' "$S" "no belief picked means no fourth document"
has 'Never bend a card to fit a belief' "$S" "a card is never bent to fit a belief"
has 'The beliefs come from the person, never from the model' "$F" "the reference says where beliefs come from"
has 'Not assessed is not exposed' "$F" "the reference keeps not assessed apart from exposed"
has 'what-the-model-revealed' "$T/templates/build.sh" "the build makes the fourth PDF"
has 'what-the-model-revealed.md' docs/overview.md "the overview lists the fourth document"
has 'model_build.py' "$T/templates/build.sh" "the build runs it"
has '**5c — Threat model.**' "$S" "the skill has the threat model step"
has '`model <subject>`' "$S" "the skill takes the model input"
has 'A threat feed runs all four parts by default' "$S" "a feed run does the analysis, the model, the vendor assessment and the incident-response answers"
has '`--no-model` skips the threat model' "$S" "--no-model switches the model off"
has 'Unclear means ask, once, before anything starts' "$S" "an unclear subject or vendor is asked, never guessed"
has 'Say what was chosen before starting' "$S" "the user is told the subject and vendor first"
has '`--model <subject>` names the subject yourself, whether or not the feed names it' "$S" "--model models the chosen subject"
has 'The flags do not go with `chains`, `refresh`, `update` or `help`' "$S" "the flags are refused with the other modes"
has 'modelled only when phase 5 confirmed it present' "$S" "a product the feed names is still never modelled on its name alone"
has 'With `--model <subject>` the model is of that subject and no other' "$S" "phase 5c holds one model"
has '`/threats-it <feed> --model <subject>`' "$F" "the reference defines the combined run"
has 'unless `--no-model` was given' "$F" "the reference has the skip flag"
has 'present, not modelled in this run' "$F" "other present products are listed, not dropped"
has '--model <subject>' README.md "the README lists the combined run"
for doc in README.md docs/overview.md "$S"; do   # the same list of every way to run it, in all three
  has '| `/threats-it <feed> --no-model --no-tpra` | The analysis only |' "$doc" "$doc lists how to run it"
  has '| `/threats-it --model <subject> --tpra <vendor>` | A threat model and a vendor assessment, no feed |' "$doc" "$doc lists the run with no feed"
  has '| `/threats-it help` | Shows this list and does nothing else |' "$doc" "$doc lists help"
done
has 'When the input is exactly `help` (any case), or `--help` or `-h`: show the list below as it is, and do nothing else.' "$S" "help shows the list and stops"
has 'argument-hint:' "$S" "the command hints its arguments"
has 'check_model.py' "$S" "the skill lists the checker"
has 'check_model.py' "$T/templates/build.sh" "the build runs the checker"
has 'threat-model' "$T/templates/build.sh" "the build makes the threat model PDF"
has 'threat-model.md' "$R/report-standard.md" "the report standard defines the threat model document"
has 'a threat called susceptible or not susceptible' "$R/fact-check.md" "the fact-check looks for verdicts with no check behind them"
has 'model.json' "$R/fact-check.md" "the fact-check reads the model"
exit $fail
