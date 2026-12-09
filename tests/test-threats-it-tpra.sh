#!/usr/bin/env bash
# /threats-it --tpra <vendor> writes a third-party risk assessment of one vendor (owner, 2026-12-04).
# Part 1: tpra_build.py puts it together from small files; check_tpra.py refuses one that claims more than its
# evidence. Part 2: the build makes the three PDFs. Part 3: the passive lookup never calls a failure "none".
# Part 4: the rules are written down.
set -euo pipefail
cd "$(dirname "$0")/.."
fail=0
T=support
proj="$(mktemp -d)"; trap 'rm -rf "$proj"' EXIT
python3 -I - "$PWD/$T/scripts" "$proj" <<'PY' || fail=1
import copy, json, os, shutil, subprocess, sys
scripts, proj = sys.argv[1:]
bad = 0
FILES = {"data/raw/sources/vendor-notice.txt": "the vendor's own notice of the incident",
         "data/raw/sources/news-1.txt": "a news report", "data/raw/sources/news-2.txt": "another report",
         "data/raw/sources/docs-scripts.txt": "the vendor's page on its script feature",
         "data/raw/sources/subprocessors.txt": "the vendor's subprocessor list",
         "data/raw/vendor/shop.example/lookup.json": "{}", "data/raw/tenant/apps.json": "[1]",
         "data/raw/code/storefront.txt": "script tag", "outside.txt": "not evidence"}
HEAD = {"vendor": "Shop Example", "domains": ["shop.example"], "snapshot": "2026-12-04",
        "environment": {"status": "found", "evidence": ["data/raw/tenant/apps.json"]},
        "instances": [{"id": "U1", "name": "the storefront", "evidence": "data/raw/code/storefront.txt"}],
        "leads": [{"url": "https://news.example/a", "archived": "data/raw/sources/news-1.txt"},
                  {"url": "https://news.example/gone", "archived": None, "failed": "HTTP 404"}],
        "recheck": {"date": "2027-06-04", "triggers": ["a new incident is published"]},
        "ai": {"status": "skipped", "flag": "--no-ai"}}  # the AI part has its own test: test-threats-it-tpra-ai.sh
INCIDENTS = [{"id": "I1", "title": "App breach", "date": "2026-05", "summary": "Shopper data taken through an app.",
              "status": "confirmed", "primary": "data/raw/sources/vendor-notice.txt", "sources": ["data/raw/sources/news-1.txt"]},
             {"id": "I2", "title": "Second report", "date": "2026-08", "summary": "A further exposure was reported.",
              "status": "reported", "primary": None, "sources": ["data/raw/sources/news-2.txt"]}]
def area(key, rating, findings, **more):
    return dict({"area": key, "rating": rating, "basis": "b", "findings": findings, "conditions": [], "questions": []}, **more)
DOC = {"kind": "document", "text": "The vendor documents it.", "evidence": "data/raw/sources/docs-scripts.txt"}
AREAS = [
    area("incident-history", "high", [{"kind": "incident", "incident": "I1", "text": "Confirmed by the vendor."},
                                      {"kind": "incident", "incident": "I2", "text": "Reported only."}],
         conditions=[{"kind": "contract", "text": "Notice of an incident within 72 hours."}]),
    area("data-handling", "medium", [DOC], conditions=[{"kind": "contract", "text": "A data processing agreement."}]),
    area("access-integration", "high", [{"kind": "exposure", "text": "The storefront loads a vendor script on the payment page.",
                                         "evidence": "data/raw/code/storefront.txt"}],
         conditions=[{"kind": "setting", "text": "Restrict who can add scripts."}], questions=["Who can add a script?"]),
    area("fourth-parties", "medium", [{"kind": "document", "text": "Subprocessors are listed.", "evidence": "data/raw/sources/subprocessors.txt"}],
         conditions=[{"kind": "contract", "text": "Notice of a new subprocessor."}]),
    area("platform-exposure", "medium", [DOC], conditions=[{"kind": "setting", "text": "Turn on a content security policy."}]),
    area("resilience", "not assessed", [], basis=None, reason="No public evidence was found.", closes="The vendor's answer.",
         questions=["What is the recovery time objective?"]),
    area("compliance-claims", "low", [{"kind": "lookup", "text": "security.txt is published.", "evidence": "data/raw/vendor/shop.example/lookup.json"}]),
]
def write(d, head, incidents, areas):
    shutil.rmtree(d, ignore_errors=True)
    for rel, text in FILES.items():
        os.makedirs(os.path.dirname(os.path.join(d, rel)) or d, exist_ok=True); open(os.path.join(d, rel), "w").write(text)
    for sub in ("incidents", "areas"): os.makedirs(os.path.join(d, "data/derived/tpra", sub))
    json.dump(head, open(os.path.join(d, "data/derived/tpra-head.json"), "w"))
    for i in incidents: json.dump(i, open(os.path.join(d, "data/derived/tpra/incidents", i["id"] + ".json"), "w"))
    for a in areas: json.dump(a, open(os.path.join(d, "data/derived/tpra/areas", a["area"] + ".json"), "w"))
def run(d):
    b = subprocess.run([sys.executable, "-I", os.path.join(scripts, "tpra_build.py"), d], capture_output=True, text=True)
    if b.returncode: return b.returncode, b.stdout + b.stderr
    c = subprocess.run([sys.executable, "-I", os.path.join(scripts, "check_tpra.py"), d], capture_output=True, text=True)
    return c.returncode, c.stdout + c.stderr
def case(name, want, change=None, expect_ok=False):
    global bad
    h, i, a = copy.deepcopy(HEAD), copy.deepcopy(INCIDENTS), copy.deepcopy(AREAS)
    if change: change(h, i, {x["area"]: x for x in a}, a)
    d = os.path.join(proj, "case"); write(d, h, i, a)
    rc, out = run(d)
    ok = (rc == 0) if expect_ok else (rc != 0 and want in out)
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f"\n     exit {rc}: {out.strip()[-300:]}")); bad |= not ok

case("a complete assessment passes", "", expect_ok=True)
def f(h, i, A, a): A["incident-history"]["findings"] = [x for x in A["incident-history"]["findings"] if x["incident"] != "I1"]; i[:] = [x for x in i if x["id"] != "I1"]
case("a reported incident alone cannot make an area high", "a reported incident alone is not enough", f)
def f(h, i, A, a): i[0]["primary"] = None
case("'confirmed' needs a primary source", "'confirmed' needs a primary source", f)
def f(h, i, A, a): i[0]["primary"] = "outside.txt"
case("a primary source outside the evidence folders does not count", "'confirmed' needs a primary source", f)
def f(h, i, A, a): i[1]["primary"] = "data/raw/sources/vendor-notice.txt"
case("a reported incident with a primary source is refused (it is confirmed)", "with one it is 'confirmed'", f)
def f(h, i, A, a): A["incident-history"]["findings"].pop()
case("an incident left out of incident history is refused", "this one is left out", f)
def f(h, i, A, a): h["environment"] = {"status": "not found", "evidence": ["data/raw/tenant/apps.json"]}; h["instances"] = []
case("an exposure of ours needs the vendor found in the environment", "needs the vendor found in the environment", f)
def f(h, i, A, a): A["access-integration"]["findings"][0]["evidence"] = "data/raw/sources/news-1.txt"
case("an exposure of ours needs evidence from the tenant, AWS or code", "evidence from the tenant, AWS or code", f)
def f(h, i, A, a): h["environment"] = {"status": "not found"}; h["instances"] = []; A["access-integration"].update(rating="medium", findings=[DOC])
case("'not found' needs the search in evidence", "must be in evidence", f)
def f(h, i, A, a): h["environment"] = {"status": "not checked", "reason": "No access to the tenant."}; h["instances"] = []; A["access-integration"].update(rating="medium", findings=[DOC])
case("an environment that was not checked, said so, passes", "", f, expect_ok=True)
def f(h, i, A, a): A["data-handling"]["findings"] = []
case("a rating with no finding is refused", "needs a basis and at least one finding", f)
def f(h, i, A, a): A["data-handling"]["findings"][0]["evidence"] = "data/raw/sources/missing.txt"
case("a finding whose evidence file is missing is refused", "evidence is not a non-empty file", f)
def f(h, i, A, a): A["data-handling"]["conditions"] = []
case("medium with no condition that would lower it is refused", "needs at least one condition", f)
def f(h, i, A, a): A["resilience"]["questions"] = []
case("'not assessed' with no question for the vendor is refused", "ask the vendor at least one question", f)
def f(h, i, A, a): A["resilience"]["rating"] = "none"
case("a rating outside the scale is refused", "rating must be high, medium, low or not assessed", f)
def f(h, i, A, a): a[:] = [x for x in a if x["area"] != "resilience"]
case("a missing area is refused", "exactly these, once each", f)
def f(h, i, A, a): a.append(area("pricing", "low", [DOC]))
case("an area that is not one of the seven is refused", "exactly these, once each", f)
def f(h, i, A, a): h["recheck"]["date"] = "2026-12-01"
case("a re-check date before the snapshot is refused", "date after the snapshot", f)
def f(h, i, A, a): h["leads"][1].pop("failed")
case("a lead neither archived nor said to have failed is refused", "neither archived in evidence nor said to have failed", f)

# the documents are the script's: an edit by hand is caught
d = os.path.join(proj, "good"); write(d, HEAD, INCIDENTS, AREAS); rc, out = run(d)
t = open(os.path.join(d, "tpra.md")).read()
for name, ok in [("the good project builds and passes", rc == 0),
                 ("the report rates each area", "| Access and integration | High | b |" in t),
                 ("a reported incident reads 'Reported, not confirmed'", "| Reported, not confirmed |" in t),
                 ("a lead that could not be fetched is said so", "https://news.example/gone: not archived (HTTP 404)" in t),
                 ("the report names its re-check date", "Run this again by 2027-06-04" in t),
                 ("the report says what it does not show", "## What this does not show" in t),
                 ("the questions document carries the open questions", "1. What is the recovery time objective?" in open(os.path.join(d, "vendor-questions.md")).read()),
                 ("the conditions document splits contract terms from settings", "## Access and integration: Settings to change on our side" in open(os.path.join(d, "conditions.md")).read()
                  and "- [ ] Notice of an incident within 72 hours." in open(os.path.join(d, "conditions.md")).read())]:
    print(("ok   " if ok else "FAIL ") + name); bad |= not ok
open(os.path.join(d, "tpra.md"), "w").write(t.replace("| Data handling | Medium |", "| Data handling | Low |"))
c = subprocess.run([sys.executable, "-I", os.path.join(scripts, "check_tpra.py"), d], capture_output=True, text=True)
ok = c.returncode != 0 and "tpra.md is not what tpra_build.py writes" in c.stdout
print(("ok   " if ok else "FAIL ") + "a rating changed by hand in the report is caught"); bad |= not ok
# a file cut off mid-write: named, and nothing from the earlier run is left
p = os.path.join(d, "data/derived/tpra/areas/resilience.json"); whole = open(p).read(); open(p, "w").write(whole[:30])
b = subprocess.run([sys.executable, "-I", os.path.join(scripts, "tpra_build.py"), d], capture_output=True, text=True)
ok = b.returncode == 1 and "areas/resilience.json is not valid JSON" in b.stderr and not any(os.path.exists(os.path.join(d, x)) for x in ("tpra.md", "vendor-questions.md", "conditions.md", "data/derived/tpra.json"))
print(("ok   " if ok else "FAIL ") + "an area file cut off mid-write is named, and no earlier document is left behind"); bad |= not ok
open(p, "w").write(whole)
sys.exit(bad)
PY
say() { if "${@:2}"; then echo "ok   $1"; else echo "FAIL $1"; fail=1; fi; }

# Part 2: a project with only a vendor assessment builds its three PDFs, with no report pair to check.
g="$proj/good"; mkdir -p "$g/scripts" "$proj/bin"; cp "$T/templates/build.sh" "$g/scripts/build.sh"
printf '%s\n' '#!/bin/sh' 'while [ $# -gt 1 ]; do [ "$1" = "-o" ] && out="$2"; shift; done; echo pdf > "$out"' > "$proj/bin/pandoc"; chmod +x "$proj/bin/pandoc"
rm -f "$g/tpra.md"
python3 -I "tests/stand-in/add_references.py" "$g"  # every report carries its references (tests/stand-in/add_references.py)
python3 -I tests/stand-in/describe_sources.py "$g"   # where a reader finds each stand-in source
say "the build puts the assessment together and makes the three PDFs" sh -c "PATH='$proj/bin':\"\$PATH\" THREATS_IT='$PWD/$T' sh '$g/scripts/build.sh' >/dev/null 2>&1 && [ -s '$g/dist/tpra.pdf' ] && [ -s '$g/dist/vendor-questions.pdf' ] && [ -s '$g/dist/conditions.pdf' ]"
python3 -I -c 'import json,sys; p=sys.argv[1]; a=json.load(open(p)); a["conditions"]=[]; json.dump(a,open(p,"w"))' "$g/data/derived/tpra/areas/data-handling.json"
say "the build fails when the check fails, and leaves no PDF" sh -c "! PATH='$proj/bin':\"\$PATH\" THREATS_IT='$PWD/$T' sh '$g/scripts/build.sh' >/dev/null 2>&1 && [ ! -e '$g/dist/tpra.pdf' ]"

# Part 3: the passive lookup. A name that cannot answer: every query is a named failure, none is an empty result.
L=$T/scripts/vendor_lookup.py
python3 -I "$L" nonexistent.invalid "$proj/lookup" >/dev/null 2>&1 && rc=0 || rc=$?
say "a lookup that gets no answer exits 3" [ "$rc" = 3 ]
say "every query that did not answer is named as failed, never as an empty result" python3 -I -c '
import json, sys
d = json.load(open(sys.argv[1]))
sys.exit(not (len(d["queries"]) == 8 and sorted(d["failed_queries"]) == sorted(d["queries"]) and all(q["ok"] is False and "result" not in q for q in d["queries"].values())))' "$proj/lookup/lookup.json"
python3 -I "$L" "https://shop.example/admin" "$proj/lookup2" >/dev/null 2>&1 && rc=0 || rc=$?
say "anything but a plain host name is refused (exit 2) and nothing is asked or written" sh -c "[ '$rc' = 2 ] && [ ! -e '$proj/lookup2' ]"
say "the lookup follows no redirect and retries nothing" sh -c "grep -q 'return None  # the 3xx itself is the answer' '$L' && grep -q '+tries=1' '$L'"

# Part 4: the rules are written down.
has() { if grep -qF -- "$1" "$2"; then echo "ok   $3"; else echo "FAIL $3"; fail=1; fi; }
F=$T/references/tpra.md
has 'Nothing of the vendor' "$F" "the reference says nothing of the vendor's is scanned or tested"
has 'Reported, not confirmed' "$F" "an unconfirmed incident keeps its label"
has 'never makes an area high' "$F" "a reported incident alone never makes an area high"
has 'a name match alone is not presence' "$F" "the vendor is looked for in the environment, and a name is not enough"
has 'one small file' "$F" "the assessment is written in small files"
has 'A run that stopped' "$F" "a stopped run picks up from the files on disk"
has 'is the owner'"'"'s' "$F" "the decision to use the vendor stays the owner's"
has 'asked every time' "$F" "publishing to Confluence is asked every time"
S=commands/threats-it.md
has '`--tpra <vendor>`' "$S" "the skill takes --tpra <vendor>"
has 'In every threat-feed run unless `--no-tpra` was given' "$S" "a feed run assesses the vendor by default"
has '`--no-tpra` skips the vendor assessment and every lookup of the vendor' "$S" "--no-tpra switches it off, lookups included"
has 'Inside every threat-feed run' "$T/references/tpra.md" "the reference defines the run inside a feed run"
has 'told which vendor' "$T/references/tpra.md" "the user is told which vendor gets the lookups"
has 'tpra_build.py' "$S" "the skill lists the script that puts the assessment together"
has 'check_tpra.py' "$S" "the skill lists the checker"
has 'vendor_lookup.py' "$S" "the skill lists the passive lookup"
has 'check_tpra.py' "$T/templates/build.sh" "the build runs the checker"
has 'tpra.json' "$T/references/fact-check.md" "the fact-check reads the assessment"
has 'tpra.md' "$T/references/report-standard.md" "the report standard names the document"
exit $fail
