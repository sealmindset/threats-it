#!/usr/bin/env bash
# The AI part of a vendor assessment (owner, 2026-12-07): --ai / --no-ai. A vendor whose solution uses AI answers
# thirty criteria (references/tpra-ai-criteria.json), each from evidence or as a question for the vendor.
# Part 1: tpra_build.py and check_tpra.py hold the AI part to its evidence. Part 2: the rules are written down.
set -euo pipefail
cd "$(dirname "$0")/.."
fail=0
T=support
proj="$(mktemp -d)"; trap 'rm -rf "$proj"' EXIT
python3 -I - "$PWD/$T/scripts" "$PWD/$T/references/tpra-ai-criteria.json" "$proj" <<'PY' || fail=1
import copy, json, os, shutil, subprocess, sys
scripts, crit_file, proj = sys.argv[1:]
CRIT = json.load(open(crit_file))
KEYS = [c["key"] for c in CRIT["criteria"]]
bad = 0
FILES = {"data/raw/sources/ai-page.txt": "the vendor's page on its AI features",
         "data/raw/sources/subprocessors.txt": "a model provider is listed",
         "data/raw/sources/product.txt": "the product page, no AI named",
         "data/raw/owner/intended-use.txt": "2026-12-07, the owner: we would send order records (confidential)",
         "data/raw/tenant/apps.json": "[1]", "outside.txt": "not evidence",
         "data/derived/places.json": json.dumps({"ai-page.txt": "https://vendor.example/ai (read 2026-12-07)",
                                                 "subprocessors.txt": "https://vendor.example/subprocessors (read 2026-12-07)",
                                                 "product.txt": "https://vendor.example/product (read 2026-12-07)",
                                                 "intended-use.txt": "the owner's statement of intended use, 2026-12-07",
                                                 "apps.json": "Microsoft Graph, the tenant's enterprise apps"})}
HEAD = {"vendor": "AI Example", "domains": ["ai.example"], "snapshot": "2026-12-07",
        "environment": {"status": "not found", "evidence": ["data/raw/tenant/apps.json"]},
        "leads": [], "recheck": {"date": "2027-06-07", "triggers": ["a new model provider"]},
        "ai": {"status": "involved", "evidence": ["data/raw/sources/ai-page.txt"]}}
DOC = {"kind": "document", "text": "The vendor states it.", "evidence": "data/raw/sources/subprocessors.txt"}
def area(key, rating, findings, **more):
    return dict({"area": key, "rating": rating, "basis": "b", "findings": findings, "conditions": [], "questions": []}, **more)
LOW = {"incident-history": area("incident-history", "not assessed", [], basis=None, reason="None found.", closes="The vendor.", questions=["Any incidents?"])}
for k in ("data-handling", "access-integration", "fourth-parties", "platform-exposure", "resilience", "compliance-claims"):
    LOW[k] = area(k, "low", [DOC])
AI_AREA = area("ai-use", "medium", [], conditions=[{"kind": "contract", "text": "No training on our data, in the contract."}])
def answers():
    out = []
    for k in KEYS:
        if k == "training-use":
            out.append({"criterion": k, "answer": "settled", "kind": "document", "evidence": "data/raw/sources/ai-page.txt",
                        "text": "The vendor states customer prompts improve its models unless the customer opts out.", "concern": True})
        elif k == "model-provenance":
            out.append({"criterion": k, "answer": "settled", "kind": "document", "evidence": "data/raw/sources/subprocessors.txt",
                        "text": "The vendor lists a model provider among its subprocessors.", "concern": False})
        else:
            out.append({"criterion": k, "answer": "not settled", "reason": "The vendor's public pages do not say."})
    return out
def write(d, head, areas, ans):
    shutil.rmtree(d, ignore_errors=True)
    for rel, text in FILES.items():
        os.makedirs(os.path.dirname(os.path.join(d, rel)) or d, exist_ok=True); open(os.path.join(d, rel), "w").write(text)
    for sub in ("incidents", "areas", "ai"): os.makedirs(os.path.join(d, "data/derived/tpra", sub))
    json.dump(head, open(os.path.join(d, "data/derived/tpra-head.json"), "w"))
    for a in areas: json.dump(a, open(os.path.join(d, "data/derived/tpra/areas", a["area"] + ".json"), "w"))
    for x in ans: json.dump(x, open(os.path.join(d, "data/derived/tpra/ai", str(x["criterion"]) + ".json"), "w"))
def run(d):
    b = subprocess.run([sys.executable, "-I", os.path.join(scripts, "tpra_build.py"), d], capture_output=True, text=True)
    if b.returncode: return b.returncode, b.stdout + b.stderr
    c = subprocess.run([sys.executable, "-I", os.path.join(scripts, "check_tpra.py"), d], capture_output=True, text=True)
    return c.returncode, c.stdout + c.stderr
def case(name, want, change=None, expect_ok=False):
    global bad
    h, A, ans = copy.deepcopy(HEAD), copy.deepcopy(LOW), answers()
    A["ai-use"] = copy.deepcopy(AI_AREA)
    if change: change(h, A, ans)
    d = os.path.join(proj, "case"); write(d, h, list(A.values()), ans)
    rc, out = run(d)
    ok = (rc == 0) if expect_ok else (rc != 0 and want in out)
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f"\n     exit {rc}: {out.strip()[-400:]}")); bad |= not ok
    return d

ok = len(KEYS) == 30 and len(set(KEYS)) == 30 and all(c["question"] and c["look_for"] and c["concern_if"] and c["group"] in {g["key"] for g in CRIT["groups"]} for c in CRIT["criteria"])
print(("ok   " if ok else "FAIL ") + "thirty criteria, each with a question, what to look for, what makes a concern, and a group"); bad |= not ok
for k in ("data-classification", "call-initiator", "transport-method", "secret-ownership", "secret-exchange", "secret-storage",
          "secret-rotation", "ai-instance", "model-provenance", "training-use", "training-deliverable", "onward-sharing",
          "hallucination-controls", "drift-monitoring", "escalation"):
    ok = k in KEYS
    print(("ok   " if ok else "FAIL ") + f"the owner's criterion is there: {k}"); bad |= not ok

d = case("a complete AI assessment passes", "", expect_ok=True)
t, q = open(os.path.join(d, "tpra.md")).read(), open(os.path.join(d, "vendor-questions.md")).read()
for name, ok in [("the ratings carry the AI area", "| AI in the solution | Medium |" in t),
                 ("the report says what shows AI in the solution", "AI in the solution: yes, shown by https://vendor.example/ai (read 2026-12-07)" in t),
                 ("a settled concern reads as one", "| Training on our data | Settled: a concern |" in t),
                 ("a criterion not settled reads as asked", "| Where secrets are kept | Not settled: asked |" in t),
                 ("the open questions go to the vendor, grouped", "### How data moves, and whose secrets" in q
                  and next(c["question"] for c in CRIT["criteria"] if c["key"] == "secret-rotation") in q),
                 ("a settled criterion is not asked again", next(c["question"] for c in CRIT["criteria"] if c["key"] == "training-use") not in q)]:
    print(("ok   " if ok else "FAIL ") + name); bad |= not ok

def f(h, A, ans): h.pop("ai")
case("a head that does not say whether the solution uses AI is refused", "must say whether the solution uses AI", f)
def f(h, A, ans): h["ai"]["evidence"] = ["outside.txt"]
case("'involved' needs the evidence that shows AI", "the evidence that shows AI", f)
def f(h, A, ans): h["ai"] = {"status": "declared"}
case("'declared' is only the owner's, with --ai", "only the owner declares it, with --ai", f)
def f(h, A, ans): h["ai"] = {"status": "declared", "by": "--ai"}
case("'declared' with --ai passes", "", f, expect_ok=True)
def f(h, A, ans): ans[:] = [x for x in ans if x["criterion"] != "exit"]
case("a criterion with no answer is refused", "missing: exit", f)
def f(h, A, ans): ans.append({"criterion": "vibes", "answer": "not settled", "reason": "r"})
case("an answer to no criterion of the list is refused", "names no criterion", f)
def f(h, A, ans): ans[0] = {"criterion": ans[0]["criterion"], "answer": "settled", "kind": "document", "text": "t", "evidence": "outside.txt"}
case("a settled answer whose evidence is outside the evidence folders is refused", "not a non-empty file", f)
def f(h, A, ans): ans[:] = [dict(x, reason=None) if x["answer"] == "not settled" else x for x in ans]
case("'not settled' must say why", "must say why public evidence did not settle it", f)
def f(h, A, ans):
    i = KEYS.index("training-use"); ans[i] = {"criterion": "training-use", "answer": "settled", "kind": "owner", "text": "We were told no.", "evidence": "data/raw/owner/intended-use.txt"}
case("the owner's word never settles a fact about the vendor", "settles only what the organisation decides itself", f)
def f(h, A, ans):
    i = KEYS.index("data-classification"); ans[i] = {"criterion": "data-classification", "answer": "settled", "kind": "owner", "concern": False,
                                                     "text": "The owner would send order records (confidential).", "evidence": "data/raw/owner/intended-use.txt"}
case("the owner's archived statement settles the data the organisation intends to send", "", f, expect_ok=True)
def f(h, A, ans):
    i = KEYS.index("access-scope"); ans[i] = {"criterion": "access-scope", "answer": "settled", "kind": "exposure", "text": "t", "evidence": "data/raw/tenant/apps.json", "concern": True}
case("an exposure of ours needs the vendor found in the environment", "needs the vendor found in the environment", f)
def f(h, A, ans): A["ai-use"]["rating"] = "low"
case("a settled concern cannot leave the AI area low", "cannot be 'low'", f)
def f(h, A, ans): ans[:] = [{"criterion": k, "answer": "not settled", "reason": "r"} for k in KEYS]
case("with nothing settled the AI area must be not assessed", "the AI area is 'not assessed'", f)
def f(h, A, ans): A["ai-use"]["conditions"] = []
case("a medium AI area with no condition that would lower it is refused", "needs at least one condition", f)
def f(h, A, ans): A["ai-use"]["rating"] = "high"
case("high needs a confirmed incident or an exposure of ours, not a vendor page", "'high' needs a confirmed incident", f)

def nf(h, A, ans):
    h["ai"] = {"status": "not found", "evidence": ["data/raw/sources/product.txt"]}; ans[:] = []
    A["ai-use"] = area("ai-use", "not assessed", [], basis=None, reason="No AI found in the vendor's public material; not the same as none.",
                       closes="The vendor's answer to the screening question.", questions=[])
d = case("AI not found: not assessed, no answers, the vendor is asked", "", nf, expect_ok=True)
q = open(os.path.join(d, "vendor-questions.md")).read()
ok = CRIT["screening"] in q and all(c["question"] in q for c in CRIT["criteria"])
print(("ok   " if ok else "FAIL ") + "with AI not found, the screening question and every criterion's question go to the vendor"); bad |= not ok
def f(h, A, ans): nf(h, A, ans); h["ai"]["evidence"] = []
case("'not found' needs what was read in evidence", "the public material that was read must be in evidence", f)
def f(h, A, ans): nf(h, A, ans); ans.append({"criterion": "exit", "answer": "not settled", "reason": "r"})
case("with AI not found there are no answers", "there are no AI answers to give", f)
def f(h, A, ans): nf(h, A, ans); A["ai-use"]["rating"] = "low"; A["ai-use"]["findings"] = [DOC]
case("with AI not found the AI area cannot be rated", "the AI area is 'not assessed'", f)

def sk(h, A, ans): h["ai"] = {"status": "skipped", "flag": "--no-ai"}; ans[:] = []; A.pop("ai-use")
d = case("--no-ai: no AI area, no answers, and the report says it was skipped", "", sk, expect_ok=True)
t, q = open(os.path.join(d, "tpra.md")).read(), open(os.path.join(d, "vendor-questions.md")).read()
ok = "AI in the solution: not assessed in this run (`--no-ai`)." in t and "AI in the solution" not in q
print(("ok   " if ok else "FAIL ") + "with --no-ai the report says so and the vendor gets no AI questions"); bad |= not ok
def f(h, A, ans): h["ai"] = {"status": "skipped", "flag": "--no-ai"}; ans[:] = []
case("--no-ai with an AI area left in is refused", "exactly these, once each", f)
def f(h, A, ans): h["ai"] = {"status": "skipped"}; ans[:] = []; A.pop("ai-use")
case("'skipped' is only for --no-ai", "only for --no-ai", f)
def f(h, A, ans): A.pop("ai-use")
case("an AI part that runs needs its area", "exactly these, once each", f)
sys.exit(bad)
PY

# Part 2: the rules are written down.
flat() { tr '\n' ' ' | tr -s ' '; }
has() { if [ "$(flat < "$2" | grep -cF -- "$1")" -gt 0 ]; then echo "ok   $3"; else echo "FAIL $3"; fail=1; fi; }
S=commands/threats-it.md; R=$T/references/tpra-ai.md
has 'The vendor assessment'"'"'s AI part runs by default' "$S" "the skill runs the AI part by default"
has '`--ai` says the solution uses AI' "$S" "the skill takes --ai"
has '`--no-ai` skips the AI part' "$S" "the skill takes --no-ai"
has 'nor `--no-ai` with `--ai`' "$S" "--ai and --no-ai together are refused"
has '`--ai` and `--no-ai` go only with a vendor assessment' "$S" "--ai without a vendor assessment is refused"
has '[--ai | --no-ai]' "$S" "the command hints the AI flags"
has '`references/tpra-ai.md`' "$S" "phase 5d follows the AI reference"
for doc in README.md docs/overview.md "$S"; do
  has '| `/threats-it --tpra <vendor> --ai` | A vendor assessment with every AI question answered, even when public material does not show AI |' "$doc" "$doc lists --ai"
  has '| `/threats-it <feed> --no-ai` | Everything, with the AI part of the vendor assessment left out |' "$doc" "$doc lists --no-ai"
done
has 'a name is not evidence' "$R" "AI is never found from a name"
has 'Not the same as none' "$R" "AI not found is not AI absent"
has 'Never for a fact about the vendor' "$R" "the owner's word never settles a fact about the vendor"
has 'Training applies to closed models too' "$R" "training is asked of closed models too"
has 'Never low with a concern' "$R" "a concern keeps the AI area off low"
has 'not a published standard' "$R" "the criteria are the skill's own list"
has 'The AI part' "$T/references/tpra.md" "the vendor-assessment reference names the AI part"
has 'For the AI part' "$T/references/fact-check.md" "the fact-check checks the AI part"
has 'Data classification levels' "$T/references/environment-template.md" "the profile records the classification scheme"
python3 -I -c '
import json, sys
keys = [c["key"] for c in json.load(open(sys.argv[1]))["criteria"]]
text = open(sys.argv[2]).read()
missing = [k for k in keys if "`" + k + "`" not in text]
print(("ok   " if not missing else "FAIL ") + "the reference names every criterion" + (": missing " + ", ".join(missing) if missing else ""))
sys.exit(bool(missing))' "$T/references/tpra-ai-criteria.json" "$R" || fail=1
exit $fail
