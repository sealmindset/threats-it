#!/usr/bin/env bash
# Incident-response answers (owner, 2026-12-09): --ir / --no-ir. ir.md answers references/ir-questions.json with
# YES, NO or NOT PROVEN for a SOC analyst; every YES and NO carries proof that re-runs; NOT PROVEN names what it needs.
# Part 1: ir_build.py and check_ir.py hold the answers to their evidence. Part 2: the rules are written down.
set -euo pipefail
cd "$(dirname "$0")/.."
fail=0
T=support
proj="$(mktemp -d)"; trap 'rm -rf "$proj"' EXIT
python3 -I - "$PWD/$T/scripts" "$PWD/$T/references/ir-questions.json" "$proj" <<'PY' || fail=1
import copy, json, os, shutil, subprocess, sys
scripts, qfile, proj = sys.argv[1:]
QS = [q["id"] for q in json.load(open(qfile))["questions"]]
SHA = "ab" * 32
TECH = ("# Technical\n\n0.63 MB from 2 of 12 projects; 201 records. Incident 77435 is New. Page hash " + SHA +
        ". Records leave on 2026-12-26. Secret ends 2027-03-01.\n")
APPX = "# Appendix\n\n| Account | Name |\n|---|---|\n| account 1 | Pat Example (pat.example@corp.example) |\n\nFile hash " + "ef" * 32 + "\n"
def rec(status, result, request="SigninLogs | where UserId == 'x'"):
    return {"name": "r", "kind": "log_analytics", "request": {"workspace": "ws1", "query": request}, "run_at": "2026-12-09T00:00:00+00:00",
            "http_status": status, "result": result}
FILES = {"data/raw/reads/empty.json": rec(200, []), "data/raw/reads/rows.json": rec(200, [{"a": 1}]),
         "data/raw/reads/denied.json": rec(403, {"error": "denied"}),
         "data/raw/reads/user.json": {"name": "u", "kind": "graph", "request": "GET /users/x", "run_at": "x", "http_status": 200,
                                      "result": {"id": "1111", "userPrincipalName": "pat.example@corp.example", "displayName": "Pat Example"}},
         "data/raw/sources/page.txt": "the vendor's incident page"}
HEAD = {"subject": "Example breach", "as_of": "2026-12-09", "window": ["2026-11-26", "2026-12-01"], "companion": "technical.md",
        "appendix": "appendix.md", "scope": "One workspace, one window.",
        "people": [{"file": "data/raw/reads/user.json", "keys": ["userPrincipalName", "displayName"]}],
        "clocks": [{"evidence": "Sign-in records", "leaves": "2026-12-26", "source": "data/raw/reads/rows.json"}]}
YES = {"answer": "YES", "finding": "0.63 MB from 2 of 12 projects was taken.", "validate": ["Open the page and check its hash."],
       "proof": [{"kind": "file", "path": "data/raw/sources/page.txt", "shows": "The vendor states it."}]}
NOABS = {"answer": "NO", "basis": "absence", "finding": "No indicator matched.", "scope": {"searched": "ws1, whole window", "complete": True},
         "validate": ["Paste the query in ws1."], "proof": [{"kind": "query", "result": "data/raw/reads/empty.json", "where": "ws1",
                                                             "empty": True, "shows": "No row."}]}
NP = {"answer": "NOT PROVEN", "finding": "Reads of the store are not logged.", "why": "The store sends no access logs.",
      "needs": [{"access": "StorageRead diagnostic setting (not retroactive)", "grants": "the subscription owner"}],
      "value": "Proves or rules out a second leak.", "clock": "2026-12-26"}
def answers():
    a = {q: copy.deepcopy(NP) for q in QS}
    a["Q1"] = copy.deepcopy(YES); a["Q5"] = copy.deepcopy(YES); a["Q9"] = copy.deepcopy(NOABS)
    a["Q14"] = {"answer": "YES", "finding": "Sign-in records leave on 2026-12-26.", "validate": ["Read the workspace retention."],
                "proof": [{"kind": "query", "result": "data/raw/reads/rows.json", "where": "ws1", "shows": "Retention setting."}],
                "act": "Export sign-in records before 2026-12-26."}
    a["Q16"] = {"answer": "YES", "finding": "Incident 77435 is New.", "validate": ["Open incident 77435 in Sentinel."],
                "proof": [{"kind": "portal", "where": "Microsoft Sentinel > Incidents", "id": "77435", "shows": "Status New."},
                          {"kind": "evidence", "label": "page image", "location": "evidence drive", "sha256": SHA, "shows": "The page."}]}
    return a
def write(d, head, ans, tech=TECH):
    shutil.rmtree(d, ignore_errors=True)
    for rel, body in FILES.items():
        os.makedirs(os.path.dirname(os.path.join(d, rel)), exist_ok=True)
        with open(os.path.join(d, rel), "w") as f:
            f.write(body if isinstance(body, str) else json.dumps(body))
    os.makedirs(os.path.join(d, "data/derived/ir"))
    open(os.path.join(d, "technical.md"), "w").write(tech); open(os.path.join(d, "appendix.md"), "w").write(APPX)
    json.dump(head, open(os.path.join(d, "data/derived/ir-head.json"), "w"))
    for q, x in ans.items():
        json.dump(dict(x, id=q), open(os.path.join(d, f"data/derived/ir/{q}.json"), "w"))
def run(d, edit=None):
    b = subprocess.run([sys.executable, "-I", os.path.join(scripts, "ir_build.py"), d], capture_output=True, text=True)
    if b.returncode: return b.returncode, b.stdout + b.stderr
    if edit: edit(d)
    c = subprocess.run([sys.executable, "-I", os.path.join(scripts, "check_ir.py"), d], capture_output=True, text=True)
    return c.returncode, c.stdout + c.stderr
bad = 0
def case(name, want, change=None, expect_ok=False, edit=None, tech=TECH):
    global bad
    h, a = copy.deepcopy(HEAD), answers()
    if change: change(h, a)
    d = os.path.join(proj, "p"); write(d, h, a, tech)
    rc, out = run(d, edit)
    ok = (rc == 0) if expect_ok else (rc != 0 and want in out)
    print(("ok  " if ok else "BAD ") + name + ("" if ok else f"\n     rc={rc} out={out.strip()[:600]}"))
    bad += not ok
case("a complete, proven set of answers passes", "", expect_ok=True)
case("a standard question with no answer is refused", "Q3 has no answer", lambda h, a: a.pop("Q3"))
case("an answer that is not YES, NO or NOT PROVEN is refused", "is not YES, NO or NOT PROVEN", lambda h, a: a["Q2"].update(answer="PARTLY"))
case("a YES with no proof is refused", "a YES needs proof", lambda h, a: a["Q1"].pop("proof"))
case("a NO on part of the scope is refused", "scope.complete true", lambda h, a: a["Q9"]["scope"].update(complete=False))
case("a NO with no basis is refused", "a NO needs basis", lambda h, a: a["Q9"].pop("basis"))
case("an empty proof that holds rows is refused", "is marked empty but holds 1 rows",
     lambda h, a: a["Q9"]["proof"][0].update(result="data/raw/reads/rows.json"))
case("a saved read that did not answer is not proof", "did not answer (status 403)",
     lambda h, a: a["Q14"]["proof"][0].update(result="data/raw/reads/denied.json"))
case("a NOT PROVEN without needs is refused", "a NOT PROVEN needs needs", lambda h, a: a["Q7"].pop("needs"))
case("a NOT PROVEN without value is refused", "a NOT PROVEN needs value", lambda h, a: a["Q7"].pop("value"))
case("a grey word is refused", "grey word 'appears'", lambda h, a: a["Q1"].update(finding="Data appears to have been taken."))
case("'may' is refused", "grey word 'may'", lambda h, a: a["Q7"].update(why="The store may not log reads."))
case("an email address in ir.md is refused", "ir.md holds an email address",
     lambda h, a: a["Q2"].update(finding="Used by someone@corp.example."))
case("a person's name in ir.md is refused", "ir.md names a person", lambda h, a: a["Q2"].update(finding="Pat Example holds it."))
case("a figure not in technical.md is refused", "number '999' not found", lambda h, a: a["Q1"].update(finding="999 records were taken."))
case("an evidence hash not in technical.md is refused", "is not in technical.md",
     lambda h, a: a["Q16"]["proof"][1].update(sha256="cd" * 32))
case("a portal id not in technical.md is refused", "portal id '12345'", lambda h, a: a["Q16"]["proof"][0].update(id="12345"))
case("an evidence hash held only by the appendix is accepted", "", lambda h, a: a["Q16"]["proof"][1].update(sha256="ef" * 32),
     expect_ok=True, tech=TECH)
case("Q14 NO with evidence leaving within 30 days is refused", "Q14 is NO",
     lambda h, a: a.__setitem__("Q14", dict(copy.deepcopy(NOABS), finding="Nothing expires.")))
case("an act on a YES with no proof is refused", "act on a YES needs proof",
     lambda h, a: a["Q1"].update(act="Do it.", proof=[]))
case("an act on a NOT PROVEN without a clock is accepted", "", lambda h, a: a["Q7"].update(act="Ask for the access.", clock=None),
     expect_ok=True)
case("a hand-edited ir.md is refused", "differs from what ir_build.py writes",
     edit=lambda d: open(os.path.join(d, "ir.md"), "a").write("\nedited\n"))
case("an answer for a question not in the list is refused", "not a question in the list",
     lambda h, a: a.__setitem__("Q99", copy.deepcopy(NP)))
case("a query keyed on an email address is refused", "names an email address",
     lambda h, a: a["Q9"]["proof"][0].update(text="SigninLogs | where UserPrincipalName == 'pat.example@corp.example'"))
# The builder adds the hash and the read's status; nothing typed
d = os.path.join(proj, "p"); write(d, HEAD, answers()); run(d)
doc = open(os.path.join(d, "ir.md")).read()
import hashlib
want = hashlib.sha256(open(os.path.join(d, "data/raw/sources/page.txt"), "rb").read()).hexdigest()
for label, ok in (("the builder writes the file's SHA-256", want in doc),
                  ("the builder writes the saved read's status and rows", "HTTP 200 · rows 0" in doc),
                  ("the saved query is pasted as it ran", "SigninLogs | where UserId == 'x'" in doc),
                  ("act now leads the document", doc.index("## Act now") < doc.index("## Answers") < doc.index("## Q1.")),
                  ("the NOT PROVEN needs table is there", "## What the NOT PROVEN answers need" in doc),
                  ("the document names the companion", "technical.md, the technical companion" in doc)):
    print(("ok  " if ok else "BAD ") + label); bad += not ok
sys.exit(1 if bad else 0)
PY

# Part 2: the rules are written down where the run reads them
C=commands/threats-it.md
chk() { if grep -qF -- "$2" "$1"; then echo "ok  $3"; else echo "BAD $3"; fail=1; fi; }
chk "$C" '[--ir | --no-ir]' "argument-hint carries --ir / --no-ir"
chk "$C" '--ir <project>' "the command takes --ir <project>"
chk "$C" '**7b — Incident-response answers.**' "phase 7b is in the command"
chk "$C" '| `/threats-it <feed> --no-ir` |' "help lists --no-ir"
chk "$C" '| `/threats-it --ir <project>` |' "help lists --ir <project>"
chk "$C" 'nor `--no-ir` with `--ir`' "--ir and --no-ir conflict"
chk "$T/templates/build.sh" 'ir_build.py' "the build writes ir.md"
chk "$T/templates/build.sh" 'check_ir.py' "the build checks ir.md"
chk "$T/templates/build.sh" 'conditions ir; do' "the build renders dist/ir.pdf"
chk "$T/references/ir.md" '"No evidence of X" is not "NO".' "the reference says no evidence is not NO"
chk "$T/references/fact-check.md" '14. Incident-response answers' "the fact-check reads ir.md"
[ "$(python3 -I -c "import json;print(len(json.load(open('$T/references/ir-questions.json'))['questions']))")" = 16 ] \
  && echo "ok  sixteen questions" || { echo "BAD question count"; fail=1; }
exit $fail
