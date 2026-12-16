#!/usr/bin/env bash
# Incident-response answers (owner, 2026-12-09): --ir / --no-ir. ir.md answers references/ir-questions.json with
# YES, NO or NOT PROVEN for a SOC analyst; every YES and NO carries proof that re-runs; NOT PROVEN names what it needs.
# ir-brief.md (owner, 2026-12-09) gives the same answers in plain English: a cover page, then for each answer what it
# means and why it matters, ahead of the proof; tables show object ids in ir.md and labels in the brief.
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
         "data/raw/sources/page.txt": "the vendor's incident page", "data/raw/sources/notes.txt": "an undescribed note",
         "data/derived/places.json": {"page.txt": "https://vendor.example/incident (read 2026-12-09)"}}
# A read whose saved request is a description, not a call (one Activity Log call per subscription): no url in it
FILES["data/raw/reads/al.json"] = {"name": "al", "kind": "arm", "request": {"subscriptions": 2, "filter": "one provider, 90 days"},
                                   "run_at": "x", "http_status": 200, "result": {"events": [{"id": "e1"}]}}
HEAD = {"subject": "Example breach", "as_of": "2026-12-09", "window": ["2026-11-26", "2026-12-01"], "companion": "technical.md",
        "appendix": "appendix.md", "scope": "One workspace, one window.",
        "people": [{"file": "data/raw/reads/user.json", "keys": ["userPrincipalName", "displayName"]}],
        "clocks": [{"evidence": "Sign-in records", "leaves": "2026-12-26", "source": "data/raw/reads/rows.json"}],
        "brief": {"cover": ["A vendor we use was broken into. Records about 201 of our customers were taken."],
                  "connections": [{"system": "Data platform", "how": "Reads the vendor's export.", "source": "The owner, 2026-12-09"}],
                  "terms": [{"term": "Export", "plain": "A copy of data the vendor sends us."}]},
        "tables": [{"id": "changes", "title": "Access changes", "file": "data/derived/ir-tables/changes.json", "after": "Q16",
                    "columns": [{"header": "Who", "ir": "who_id", "brief": "who_label"}, {"header": "Raised", "ir": "raised", "brief": "raised"}]}]}
ROWS = [{"who_id": "3f2a9c1e-0b7d-4e55-9a61-2c8d4f0e7b13", "who_label": "account A", "raised": True}]
YES = {"answer": "YES", "finding": "0.63 MB from 2 of 12 projects was taken.", "validate": ["Open the page and check its hash."],
       "proof": [{"kind": "file", "path": "data/raw/sources/page.txt", "shows": "The vendor states it."}]}
NOABS = {"answer": "NO", "basis": "absence", "finding": "No indicator matched.", "scope": {"searched": "ws1, whole window", "complete": True},
         "validate": ["Paste the query in ws1."], "proof": [{"kind": "query", "result": "data/raw/reads/empty.json", "where": "ws1",
                                                             "empty": True, "shows": "No row."}]}
NP = {"answer": "NOT PROVEN", "finding": "Reads of the store are not logged.", "why": "The store sends no access logs.",
      "needs": [{"access": "StorageRead diagnostic setting (not retroactive)", "grants": "the subscription owner",
                 "blocked": "rule", "why_not_us": "Adding a setting is a change, and the run only reads."}],
      "value": "Proves or rules out a second leak.", "clock": "2026-12-26"}
PLAINS = {"means": "We cannot yet say whether this happened.", "matters": "It decides whether customers must be told."}
def answers():
    a = {q: copy.deepcopy(NP) for q in QS}
    a["Q1"] = copy.deepcopy(YES); a["Q5"] = copy.deepcopy(YES); a["Q9"] = copy.deepcopy(NOABS)
    a["Q14"] = {"answer": "YES", "finding": "Sign-in records leave on 2026-12-26.", "validate": ["Read the workspace retention."],
                "proof": [{"kind": "query", "result": "data/raw/reads/rows.json", "where": "ws1", "shows": "Retention setting."}],
                "act": "Export sign-in records before 2026-12-26."}
    a["Q16"] = {"answer": "YES", "finding": "Incident 77435 is New.", "validate": ["Open incident 77435 in Sentinel."],
                "proof": [{"kind": "portal", "where": "Microsoft Sentinel > Incidents", "id": "77435", "shows": "Status New."},
                          {"kind": "evidence", "label": "page image", "holder": "the evidence owner", "sha256": SHA, "shows": "The page."}]}
    for x in a.values():
        for k, v in PLAINS.items():
            x.setdefault(k, v)
    return a
def write(d, head, ans, tech=TECH):
    shutil.rmtree(d, ignore_errors=True)
    for rel, body in FILES.items():
        os.makedirs(os.path.dirname(os.path.join(d, rel)), exist_ok=True)
        with open(os.path.join(d, rel), "w") as f:
            f.write(body if isinstance(body, str) else json.dumps(body))
    os.makedirs(os.path.join(d, "data/derived/ir")); os.makedirs(os.path.join(d, "data/derived/ir-tables"))
    json.dump(ROWS, open(os.path.join(d, "data/derived/ir-tables/changes.json"), "w"))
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
case("a need that does not say why the run did not settle it is refused", "say why the run did not settle it itself",
     lambda h, a: a["Q7"]["needs"][0].pop("blocked"))
case("a need with an unknown blocker is refused", "say why the run did not settle it itself",
     lambda h, a: a["Q7"]["needs"][0].update(blocked="busy"))
case("a grey word is refused", "grey word 'appears'", lambda h, a: a["Q1"].update(finding="Data appears to have been taken."))
case("'may' is refused", "grey word 'may'", lambda h, a: a["Q7"].update(why="The store may not log reads."))
case("an email address in ir.md is refused", "ir.md holds an email address",
     lambda h, a: a["Q2"].update(finding="Used by someone@corp.example."))
case("a person's name in ir.md is refused", "ir.md names a person", lambda h, a: a["Q2"].update(finding="Pat Example holds it."))
case("a figure not in technical.md is refused", "number '999' not found", lambda h, a: a["Q1"].update(finding="999 records were taken."))
case("evidence without a holder is refused", "evidence needs label and holder",
     lambda h, a: a["Q16"]["proof"][1].pop("holder"))
case("a portal id not in technical.md is refused", "portal id '12345'", lambda h, a: a["Q16"]["proof"][0].update(id="12345"))
case("a local path in a finding is refused", "local path", lambda h, a: a["Q2"].update(finding="Read from data/raw/reads/rows.json."))
case("a file of the run named in a finding is refused", "a file of the run or the skill 'rows.json'",
     lambda h, a: a["Q2"].update(finding="See rows.json for the sign-ins."))
case("the evidence drive named in a finding is refused", "the evidence drive", lambda h, a: a["Q2"].update(finding="Kept on PRO-BLADE."))
case("a source where.py cannot describe is refused", "could not describe", lambda h, a: a["Q1"]["proof"][0].update(path="data/raw/sources/notes.txt"))
case("Q14 NO with evidence leaving within 30 days is refused", "Q14 is NO",
     lambda h, a: a.__setitem__("Q14", dict(copy.deepcopy(NOABS), finding="Nothing expires.")))
case("an act on a YES with no proof is refused", "act on a YES needs proof",
     lambda h, a: a["Q1"].update(act="Do it.", proof=[]))
# 1.21.2: an api proof whose saved read names no url printed as "GET None"; it is refused, and passes once it gives the call
API = {"kind": "api", "result": "data/raw/reads/al.json", "where": "the Activity Log of each subscription", "shows": "The writes."}
case("an api proof with no url, over a read whose request names none, is refused", "has no url",
     lambda h, a: a["Q14"]["proof"].append(copy.deepcopy(API)))
case("the same proof with its method and url passes", "", expect_ok=True,
     change=lambda h, a: a["Q14"]["proof"].append(dict(API, method="GET",
         url="https://management.azure.com/subscriptions/{subscriptionId}/providers/Microsoft.Insights/eventtypes/management/values")))
# 1.24.1: a run that keeps references defines Q1 to Q17 in ir.md and ir-brief.md, as check_refs.py requires
FILES["data/derived/references-head.json"] = {"method": "references/ir.md", "frameworks": []}
case("with references, the answers still pass", "", expect_ok=True)
del FILES["data/derived/references-head.json"]
md, br = (open(os.path.join(proj, "p", x)).read() for x in ("ir.md", "ir-brief.md"))
line = "Each incident-response question has a label, Q1 to Q16. 'Q' stands for question; the labels are the skill's own numbering"
ok = line in md and line in br
print(("ok  " if ok else "BAD ") + "ir.md and ir-brief.md define Q1 to Q16 when the run keeps references"); bad += not ok
# 1.23.1: ExtraHop's 422 (records kept in RevealX 360) and RevealX 360's 403 (Premium Investigation) are not a lack of rights
case("rights for Premium Investigation is refused", "is not a lack of rights",
     lambda h, a: a["Q7"]["needs"][0].update(blocked="rights", why_not_us="RevealX 360 answered 403: Premium Investigation is not confirmed."))
case("rights for ExtraHop's 422 is refused", "is not a lack of rights",
     lambda h, a: a["Q7"]["needs"][0].update(blocked="rights", why_not_us="The appliance answered 422 to the records query."))
case("licence for Premium Investigation, and elsewhere for the 422, pass", "", expect_ok=True,
     tech=TECH + "\nRevealX 360 answered 403; the appliance answered 422.\n",
     change=lambda h, a: a["Q7"].update(needs=[
         {"access": "RevealX 360 records", "grants": "the ExtraHop administrator", "blocked": "licence",
          "why_not_us": "RevealX 360 answered 403: Premium Investigation is not confirmed."},
         {"access": "Records kept in RevealX 360", "grants": "the ExtraHop administrator", "blocked": "elsewhere",
          "why_not_us": "The appliance answered 422 to the records query."}]))
br = open(os.path.join(proj, "p", "ir-brief.md")).read()
ok = "It needs a licence option we have not confirmed we hold:" in br and "The record is kept somewhere this run does not read:" in br
print(("ok  " if ok else "BAD ") + "the brief says a licence option and a record kept elsewhere, never a lack of rights"); bad += not ok
# 1.23.1: a NO to "Is it contained on our side?" is the finding, never "we searched everywhere and found nothing"
FACTNO = {"answer": "NO", "basis": "fact", "finding": "A credential is still valid.", "validate": ["Open the page and check its hash."],
          "proof": [{"kind": "file", "path": "data/raw/sources/page.txt", "shows": "The credential is valid."}], **PLAINS}
case("a NO on a record to Q12 passes", "", expect_ok=True, change=lambda h, a: a.__setitem__("Q12", copy.deepcopy(FACTNO)))
br = open(os.path.join(proj, "p", "ir-brief.md")).read()
q12 = br.split("## Q12.")[1].split("\n## ")[0]
ok = ("**NO.** No, and that is the finding" in q12 and "found nothing" not in q12
      and "A NO is not always the all-clear." in br and '"Is it contained on our side?"' in br)
print(("ok  " if ok else "BAD ") + f"Q12's NO reads as the finding, and the brief says a NO is not always the all-clear"); bad += not ok
case("an act on a NOT PROVEN without a clock is accepted", "", lambda h, a: a["Q7"].update(act="Ask for the access.", clock=None),
     expect_ok=True)
case("a hand-edited ir.md is refused", "differs from what ir_build.py writes",
     edit=lambda d: open(os.path.join(d, "ir.md"), "a").write("\nedited\n"))
case("an answer for a question not in the list is refused", "not a question in the list",
     lambda h, a: a.__setitem__("Q99", copy.deepcopy(NP)))
case("a query keyed on an email address is refused", "names an email address",
     lambda h, a: a["Q9"]["proof"][0].update(text="SigninLogs | where UserPrincipalName == 'pat.example@corp.example'"))
case("an answer without what it means is refused", "no means", lambda h, a: a["Q3"].pop("means"))
case("an answer without why it matters is refused", "no matters", lambda h, a: a["Q3"].pop("matters"))
case("a grey word in why it matters is refused", "grey word 'probably'",
     lambda h, a: a["Q3"].update(matters="Customers probably need to be told."))
case("a brief with no cover is refused", "brief.cover is missing", lambda h, a: h["brief"].pop("cover"))
case("a hand-edited ir-brief.md is refused", "ir-brief.md differs from what ir_build.py writes",
     edit=lambda d: open(os.path.join(d, "ir-brief.md"), "a").write("\nedited\n"))
case("a person's name in the brief is refused", "ir-brief.md names a person",
     lambda h, a: a["Q2"].update(means="Pat Example holds it."))
case("a figure in the brief not in technical.md is refused", "ir-brief.md number '4242'",
     lambda h, a: a["Q2"].update(matters="4242 customers are affected."))
case("a table whose file is missing is refused", "is missing, not under data/",
     lambda h, a: h["tables"][0].update(file="data/derived/ir-tables/none.json"))
case("a table column with no key in any row is refused", "no row has the key 'who_name'",
     lambda h, a: h["tables"][0]["columns"].append({"header": "Name", "brief": "who_name"}))
# The builder adds the hash and the read's status; nothing typed
d = os.path.join(proj, "p"); write(d, HEAD, answers()); run(d)
doc = open(os.path.join(d, "ir.md")).read()
import hashlib
want = hashlib.sha256(open(os.path.join(d, "data/raw/sources/page.txt"), "rb").read()).hexdigest()
for label, ok in (("ir.md never gives a file's hash", want not in doc and SHA not in doc),
                  ("ir.md never names a saved read or a folder of the run", "data/" not in doc and "empty.json" not in doc and "rows.json" not in doc),
                  ("a public source is given as its URL", "https://vendor.example/incident (read 2026-12-09)" in doc),
                  ("each answer says where to look", "Where to look:" in doc),
                  ("the saved query is pasted as it ran", "SigninLogs | where UserId == 'x'" in doc),
                  ("act now leads the document", doc.index("## Act now") < doc.index("## Answers") < doc.index("## Q1.")),
                  ("the NOT PROVEN needs table is there", "## What the NOT PROVEN answers need" in doc),
                  ("each NOT PROVEN says why it was not settled here", "**Why it was not settled here:**" in doc
                   and "Our own rule stops us" in doc),
                  ("the document names the companion", "technical.md, the technical companion" in doc),
                  ("ir.md shows the table's object ids", "| 3f2a9c1e-0b7d-4e55-9a61-2c8d4f0e7b13 | yes |" in doc and "account A" not in doc)):
    print(("ok  " if ok else "BAD ") + label); bad += not ok
brief = open(os.path.join(d, "ir-brief.md")).read()
q1 = brief[brief.index("## Q1."):brief.index("## Q2.")]
for label, ok in (("the brief opens with what happened", brief.index("## What happened") < brief.index("## The answers at a glance")),
                  ("the brief says how our systems connect", "## How our systems connect to it" in brief and "Reads the vendor's export." in brief),
                  ("the brief puts what it means and why it matters ahead of the proof",
                   q1.index("**What this means:**") < q1.index("**Why it matters:**") < q1.index("Where the security team looks:")),
                  ("the brief names ir.md and technical.md", "ir.md" in brief and "technical.md" in brief),
                  ("the brief says why we could not check a NOT PROVEN ourselves", "**Why we could not check it ourselves:**" in brief
                   and "Our own rule stops us: Adding a setting is a change" in brief),
                  ("the brief shows the table's labels, not object ids", "| account A | yes |" in brief and "3f2a9c1e" not in brief)):
    print(("ok  " if ok else "BAD ") + label); bad += not ok
sys.exit(1 if bad else 0)
PY

# Part 2: the rules are written down where the run reads them
C=commands/threats-it.md
chk() { if grep -qF -- "$2" "$1"; then echo "ok  $3"; else echo "BAD $3"; fail=1; fi; }
chk "$C" '[--no-ir]' "argument-hint carries --no-ir with a feed"
chk "$C" '| --ir <project> [--no-dm] |' "argument-hint carries --ir <project> on its own (but for --no-dm)"
chk "$C" '--ir <project>' "the command takes --ir <project>"
chk "$C" '**7b — Incident-response answers.**' "phase 7b is in the command"
chk "$C" '| `/threats-it <feed> --no-ir` |' "help lists --no-ir"
chk "$C" '| `/threats-it --ir <project>` |' "help lists --ir <project>"
for doc in README.md docs/overview.md "$C"; do   # help, README and overview tell the same story
  chk "$doc" '`ir-brief.md` gives the same answers in plain English' "$doc names the plain-English answers"
  chk "$doc" '**The briefing is the CEO page**' "$doc says the briefing is the CEO page"
  chk "$doc" '**No document points at your machine.**' "$doc says no document names a local file"
  chk "$doc" '/threats-it https://example.com/advisory --no-ir' "$doc shows an example with --no-ir"
done
chk "$C" 'nor `--no-ir` with `--ir`' "--ir and --no-ir conflict"
chk "$T/templates/build.sh" 'ir_build.py' "the build writes ir.md"
chk "$T/templates/build.sh" 'check_ir.py' "the build checks ir.md"
chk "$T/templates/build.sh" 'conditions ir ir-brief dm CSIRT; do' "the build renders dist/ir.pdf and dist/ir-brief.pdf"
chk "$T/references/ir.md" '**What this means**' "the reference describes the plain-English brief"
chk "$T/templates/build.sh" 'check_local.py' "the build refuses local references"
chk "$T/references/report-standard.md" '**No local references**' "the standard forbids local references"
chk "$T/references/report-standard.md" 'the CEO page' "the briefing is the CEO page"
chk "$T/references/fact-check.md" 'Read `ir-brief.md` too' "the fact-check reads ir-brief.md"
chk "$T/references/ir.md" '"No evidence of X" is not "NO".' "the reference says no evidence is not NO"
chk "$T/references/fact-check.md" '14. Incident-response answers' "the fact-check reads ir.md"
[ "$(python3 -I -c "import json;print(len(json.load(open('$T/references/ir-questions.json'))['questions']))")" = 16 ] \
  && echo "ok  sixteen questions" || { echo "BAD question count"; fail=1; }
exit $fail
