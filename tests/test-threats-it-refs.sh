#!/usr/bin/env bash
# Every report defines the identifiers it makes up and says how it relates to published frameworks (owner, 2026-12-04).
# Part 1: refs_build.py computes the references from the derived data; check_refs.py fails each way a report can
# get them wrong. Part 2: fetch_frameworks.sh logs every fetch and exits 3 when one fails. Part 3: the rules are
# written down. The sample project is generic: 3 threats TM-01..TM-03, one VEX statement, 4 rounds.
set -euo pipefail
cd "$(dirname "$0")/.."
fail=0
T=support
proj="$(mktemp -d)"; trap 'rm -rf "$proj"' EXIT
python3 -I - "$PWD/$T/scripts" "$proj" <<'PY' || fail=1
import copy, json, os, shutil, subprocess, sys
scripts, proj = sys.argv[1:]
sys.path.insert(0, scripts)
import refs_build
bad = 0
SRC = "data/raw/frameworks-2026-12-04/sources.txt"
SOURCE = "Versions\nCurrent Version: ATT&CK v20.1\nAn AND node isn't possible unless all children are possible.\n"
HEAD = {"method": "references/threat-model.md", "prefixes": {"X": "example system"},
        "published_versions": {"MITRE ATT&CK": "v20.1", "MITRE ATLAS": "5.6.0"},
        "frameworks": [
            {"name": "MITRE ATT&CK", "version": "v20.1", "relation": "used", "in_this_report": "Technique ids come from it.",
             "source": SRC, "lines": [2], "quote": "ATT&CK v20.1"},
            {"name": "Attack trees", "version": None, "relation": "same_shape", "in_this_report": "A verdict works like an AND node.",
             "limits": "No tree was drawn.", "source": SRC, "lines": [3], "quote": "isn't possible unless all children are possible"},
            {"name": "STRIDE", "version": None, "relation": "not_used", "in_this_report": "Named because a reader may expect it.",
             "source": None, "not_assessed": "its page could not be archived (HTTP 503)"}]}
def threat(tid, techs):
    return {"id": tid, "title": tid, "techniques": [{"id": x} for x in techs], "dependencies": [{"id": "D1", "text": "d"}, {"id": "D2", "text": "e"}]}
MODEL = {"subject": "agents", "instances": [{"id": "X1", "name": "one"}], "rounds": [{"round": n, "new": 0} for n in range(1, 5)],
         "threats": [threat("TM-01", ["T1190", "AML.T0051"]), threat("TM-02", ["T1190", "T1059.001"]), threat("TM-03", [])]}
MHEAD = {}
VEX = [{"id": "V01", "vulnerabilities": ["CVE-2026-0001"]}]
def write(d, head=HEAD, model=MODEL, mhead=MHEAD, source=SOURCE):
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(os.path.join(d, "data/derived")); os.makedirs(os.path.join(d, os.path.dirname(SRC)))
    open(os.path.join(d, SRC), "w").write(source); open(os.path.join(d, "outside.txt"), "w").write(source)
    json.dump({"sources.txt": "https://attack.mitre.org/ (read 2026-12-04)"}, open(os.path.join(d, "data/derived/places.json"), "w"))
    for name, obj in (("references-head.json", head), ("model.json", model), ("model-head.json", mhead), ("vex.json", VEX)):
        if obj is not None: json.dump(obj, open(os.path.join(d, "data/derived", name), "w"))
    texts = refs_build.render(refs_build.compute(d)) if head is not None else {"block": "", "bullet": "", "id_lines": []}
    open(os.path.join(d, "technical.md"), "w").write(f"# Technical\n\n## S0\n\n{refs_build.START}\n{refs_build.END}\n\n## S1\nTM-01 is susceptible on one.\n")
    open(os.path.join(d, "threat-model.md"), "w").write("# Threat model\n\n" + texts["block"] + "\n\n| TM-01 | susceptible |\n")
    open(os.path.join(d, "briefing.md"), "w").write("# Briefing\n\n" + "\n\n".join(texts["id_lines"]) + "\n\nTM-02 and V01 need work. See technical.md.\n\n" + texts["bullet"] + "\n")
    return texts
def py(name, d):
    p = subprocess.run([sys.executable, "-I", os.path.join(scripts, name), d], capture_output=True, text=True)
    return p.returncode, p.stdout + p.stderr
def say(name, ok, detail=""):
    global bad
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f"\n     {str(detail).strip()[-400:]}")); bad |= not ok
def edit(d, rel, old, new):
    p = os.path.join(d, rel); s = open(p).read(); assert old in s, (rel, old); open(p, "w").write(s.replace(old, new))

d = os.path.join(proj, "good"); texts = write(d)
rc, out = py("refs_build.py", d); say("refs_build writes references.json and the text in technical.md", rc == 0 and texts["block"] in open(os.path.join(d, "technical.md")).read(), out)
rc, out = py("check_refs.py", d); say("a report with its identifiers and frameworks passes", rc == 0, out)
R = json.load(open(os.path.join(d, "data/derived/references.json")))
I = {(i["prefix"], i["kind"]): i for i in R["identifiers"]}
say("the threat ids are found: TM-01 to TM-03, standing for threat model", (I[("TM", "threat")]["first"], I[("TM", "threat")]["last"], I[("TM", "threat")]["stands_for"]) == ("TM-01", "TM-03", "threat model"), I)
say("the VEX statement, dependency and instance ids are found too", {("V", "VEX statement"), ("D", "dependency"), ("X", "instance")} <= set(I), list(I))
Pb = {p["scheme"]: (p["ids"], p["items_carrying"], p["version"]) for p in R["published_ids"]}
say("ATT&CK ids are counted by a whole match: 2 ids on 2 threats, not 3 (AML.T0051 is not T0051)", Pb["MITRE ATT&CK"] == (2, 2, "v20.1"), Pb)
say("ATLAS ids are counted by their AML. prefix: 1 id on 1 threat", Pb["MITRE ATLAS"] == (1, 1, "5.6.0"), Pb)
say("a CVE is named as published, with no version", Pb["CVE"] == (1, 0, None), Pb)
# 1.23.1: a card that cites a CVE only in its text carries it; "1 id", "1 threat"; the IR questions' own line
d2 = os.path.join(proj, "cve-in-text"); m2 = copy.deepcopy(MODEL); m2["threats"][2]["description"] = "Exploits CVE-2026-0001 in the server."
write(d2, model=m2)
os.makedirs(os.path.join(d2, "data/derived/ir"))
for q in ("Q1", "Q2", "Q10"):
    json.dump({"id": q, "answer": "NOT PROVEN"}, open(os.path.join(d2, "data/derived/ir", q + ".json"), "w"))
R2 = refs_build.compute(d2); T2 = refs_build.render(R2)
P2 = {p["scheme"]: (p["ids"], p["items_carrying"]) for p in R2["published_ids"]}
say("a CVE cited only in a card's text is on that threat: 1 id on 1 threat", P2["CVE"] == (1, 1) and "CVE: 1 id on 1 threat" in T2["block"]
    and "1 ids" not in T2["block"] and "1 threats" not in T2["block"], (P2, T2["block"][:600]))
say("the incident-response questions get the skill's own numbering line, Q1 to Q10",
    "Each incident-response question has a label, Q1 to Q10. 'Q' stands for question; the labels are the skill's own numbering, "
    "the same in every run, not a published standard's." in T2["block"], T2["block"][:900])
b = texts["block"]
for name, text in [("the id line says the labels are the run's own, on a marked line", "Each threat has a label, TM-01 to TM-03. 'TM' stands for threat model; the labels are this run's own numbering, not a published standard's. <!-- id definition -->"),
                   ("the published ids are given with version and counts", "MITRE ATT&CK v20.1: 2 ids on 2 threats"),
                   ("the method is said to be the skill's own", "The method is the skill's own (references/threat-model.md)."),
                   ("a used row cites where its source is and the quote, never the run's copy", '| MITRE ATT&CK v20.1 | Used | Technique ids come from it. | https://attack.mitre.org/ (read 2026-12-04): "ATT&CK v20.1" |'),
                   ("a same shape row states its limits", "| Attack trees | Same shape | A verdict works like an AND node. Limits: No tree was drawn. |"),
                   ("a source that could not be archived reads not assessed, and the row is kept", "| STRIDE | Not used | Named because a reader may expect it. | not assessed: its page could not be archived (HTTP 503) |")]:
    say(name, text in b, b)
say("the briefing line names only the used framework and points to the companion", "It takes ids or lists from MITRE ATT&CK v20.1. How it relates" in texts["bullet"] and "`technical.md`, under Frameworks" in texts["bullet"] and "Attack trees" not in texts["bullet"], texts["bullet"])

def case(name, want, change=None, head=HEAD, model=MODEL, mhead=MHEAD, source=SOURCE, build=True, expect_ok=False):
    c = os.path.join(proj, "case"); write(c, copy.deepcopy(head), copy.deepcopy(model), copy.deepcopy(mhead), source)
    if build: py("refs_build.py", c)
    if change: change(c)
    rc, out = py("check_refs.py", c)
    say(name, rc == 0 if expect_ok else (rc != 0 and want in out and all(ln.startswith("FAIL ") for ln in out.strip().splitlines())), f"exit {rc}: {out}")
def H(**kw):
    h = copy.deepcopy(HEAD); h.update(kw); return h
def F(n, **kw):
    h = copy.deepcopy(HEAD); h["frameworks"][n].update(kw); return h
case("an older project with no references-head.json fails, and is told what to add", "references-head.json is missing. Add it", lambda c: os.remove(os.path.join(c, "data/derived/references-head.json")))
case("a missing references.json fails", "references.json is missing", lambda c: os.remove(os.path.join(c, "data/derived/references.json")))
case("a references.json that is not what the data gives fails", "is not what the derived data", lambda c: edit(c, "data/derived/references.json", '"ids": 2', '"ids": 3'))
case("an id scheme with no meaning fails", "use the prefix 'X' with no meaning given", head=H(prefixes={}))
# 1.21.2: an instance whose id is its own resource name ("web001", named "web001: Classic Basic") is the organisation's
# naming, not a numbering of the run's: no id line, no "stands for None", and no meaning to give
case("an instance id that is its own resource name is not an id scheme", "", expect_ok=True,
     model=dict(MODEL, instances=[{"id": "X1", "name": "one"}, {"id": "gwprdapi001", "name": "gwprdapi001: Classic Basic, public gateway"}]))
_c = os.path.join(proj, "names"); write(_c, model=dict(MODEL, instances=[{"id": "X1", "name": "one"}, {"id": "web001", "name": "web001: a server"}]))
py("refs_build.py", _c)
_I = {i["prefix"] for i in json.load(open(os.path.join(_c, "data/derived/references.json")))["identifiers"]}
say("and it gets no id line: only the run's own labels do", "X" in _I and "web" not in _I and "stands for None" not in open(os.path.join(_c, "technical.md")).read(), _I)
case("a prefix a published scheme uses fails", "which a published scheme already uses", model=dict(MODEL, instances=[{"id": "T1", "name": "one"}]), head=dict(HEAD, prefixes={"T": "target"}))
case("a threat id that is not TM and a number fails", "every threat id is TM and a number", model=dict(MODEL, threats=[threat("AGT-01", [])]), head=dict(HEAD, prefixes={"X": "example system", "AGT": "agent"}))
case("a versioned published scheme cited with no version fails", "MITRE ATLAS ids are cited with no version", head=H(published_versions={"MITRE ATT&CK": "v20.1"}))
case("no framework row at all fails", "no framework row", head=H(frameworks=[]))
case("a relation outside the four fails", "relation must be one of used, same_shape, comparable, not_used", head=F(0, relation="based_on"))
case("a same shape row with no limits fails", "states its limits", head=F(1, limits=""))
case("a source file that is missing fails", "is missing, empty, or not under data/raw/ or data/curated/", head=F(0, source="data/raw/frameworks-2026-12-04/gone.txt"))
case("a source outside data/raw and data/curated fails", "is missing, empty, or not under data/raw/ or data/curated/", head=F(0, source="outside.txt"))
case("a row with no source and no reason fails", "says why under \"not_assessed\"", head=F(2, not_assessed=""))
case("a cited line that does not exist fails", "a cited line does not exist", head=F(0, lines=[99]))
case("a quote that is not on the cited lines fails", "the quote is not on the cited lines", head=F(0, lines=[1]))
case("a curly apostrophe against a straight one fails", "the quote is not on the cited lines", head=F(1, quote="isn’t possible unless all children are possible"))
FF = "Versions\x0cPage two\nCurrent Version: ATT&CK v20.1\nAn AND node isn't possible unless all children are possible.\n"   # a page break inside line 1
case("lines are counted as grep counts them: a PDF page break is not a new line", "", source=FF, expect_ok=True)
case("a quote that differs only in white space passes", "", head=F(1, quote="isn't   possible unless all\nchildren are possible"), expect_ok=True)
case("a published-id count changed in a document fails", "technical.md lacks the Identifiers and Frameworks text, or it differs", lambda c: edit(c, "technical.md", "2 ids on 2 threats", "3 ids on 3 threats"))
case("a companion without the text fails", "technical.md lacks the Identifiers and Frameworks text", build=False, change=lambda c: shutil.copy(os.path.join(proj, "good/data/derived/references.json"), os.path.join(c, "data/derived/references.json")))
case("a threat model without the text fails", "threat-model.md lacks the Identifiers and Frameworks text", lambda c: open(os.path.join(c, "threat-model.md"), "w").write("# Threat model\n"))
case("a briefing that names an id and does not define it fails", "briefing.md names threat ids (TM-01", lambda c: edit(c, "briefing.md", "Each threat has a label", "Each threat is labelled"))
case("a briefing that does not point to the companion's Frameworks section fails", "briefing.md lacks this line under 'What we are not claiming'", lambda c: edit(c, "briefing.md", "under Frameworks.", "somewhere."))
case("saying a framework that was not used is followed fails", "names Attack trees, which is not a 'used' framework, and says 'follows'", lambda c: open(os.path.join(c, "briefing.md"), "a").write("\nThe verdict rule follows Attack trees.\n"))
case("'based on' a framework that was not used fails", "says 'based on'", lambda c: open(os.path.join(c, "technical.md"), "a").write("\nThe list is based on STRIDE.\n"))
case("'works like' a framework that was not used passes", "", lambda c: open(os.path.join(c, "technical.md"), "a").write("\nThe verdict rule works like Attack trees, with no tree drawn.\n"), expect_ok=True)
case("'three angles' after more than three rounds fails", "says 'three angles', but the model listed threats in 4 rounds", lambda c: open(os.path.join(c, "briefing.md"), "a").write("\nWe looked from three angles.\n"))

# the marked id line never trips the model checker's verdict-word rule
import check_model
line = refs_build.render(R)["id_lines"][0].lower()
say("the generated id line carries the marker check_model.py skips", refs_build.MARK in line)
sys.exit(bad)
PY
say() { if "${@:2}"; then echo "ok   $1"; else echo "FAIL $1"; fail=1; fi; }

# Part 2: the fetch script, with a stand-in curl so the test needs no network.
f="$proj/fetch"; mkdir -p "$f/scripts" "$f/src" "$f/bin"; cp "$T/templates/fetch_frameworks.sh" "$f/scripts/"
printf '<html><body><p>Current Version: v1</p></body></html>' > "$f/src/page.html"; printf 'name: list\n' > "$f/src/list.yaml"
cat > "$f/bin/curl" <<'SH'
#!/bin/sh
# stand-in curl: serves files from $SRC as http://stand-in/<name>, 404 for anything else
out=""; url=""
while [ $# -gt 0 ]; do [ "$1" = -o ] && out="$2"; url="$1"; shift; done
file="$SRC/${url#http://stand-in/}"
if [ -f "$file" ]; then cp "$file" "$out"; printf 200; else printf 404; fi
SH
chmod +x "$f/bin/curl"
printf 'page\thtml\thttp://stand-in/page.html\nlist\tapi\thttp://stand-in/list.yaml\n' > "$f/ok.tsv"
fetch() { PATH="$f/bin:$PATH" SRC="$f/src" THREATS_IT="$PWD/$T" FRAMEWORK_SOURCES="$1" sh "$f/scripts/fetch_frameworks.sh" "$2" 2>&1; }
out="$(fetch "$f/ok.tsv" 2026-12-04)" && rc=0 || rc=$?
o="$f/data/raw/frameworks-2026-12-04"
say "a fetch that gets everything exits 0" [ "$rc" = 0 ]
say "an HTML source is archived raw and as text" sh -c "[ -s '$o/page.html' ] && grep -q 'Current Version: v1' '$o/page.txt'"
say "an API read is saved raw with its request, status and time" sh -c "[ -s '$o/list.raw' ] && grep -q '^GET http://stand-in/list.yaml' '$o/list.request.txt' && grep -q '^asked: 2' '$o/list.request.txt' && grep -q '^status: 200' '$o/list.request.txt'"
say "every fetch has a line in FETCH-LOG.tsv, API reads included" [ "$(wc -l < "$o/FETCH-LOG.tsv" | tr -d ' ')" = 2 ]
printf 'page\thtml\thttp://stand-in/page.html\ngone\tapi\thttp://stand-in/none.yaml\n' > "$f/bad.tsv"
out="$(fetch "$f/bad.tsv" 2026-12-05)" && rc=0 || rc=$?
say "a fetch that fails exits 3" [ "$rc" = 3 ]
say "it names the source that failed and says its row reads not assessed" sh -c "printf '%s' \"\$1\" | grep -q 'NOT ASSESSED (source not archived): gone'" _ "$out"
say "the failed fetch is in the log too, and leaves no file" sh -c "[ \"\$(wc -l < '$f/data/raw/frameworks-2026-12-05/FETCH-LOG.tsv' | tr -d ' ')\" = 2 ] && [ ! -e '$f/data/raw/frameworks-2026-12-05/gone.raw' ]"
np="$proj/np"; ( THREATS_IT_HOME="$np" sh "$T/scripts/new_project.sh" 2026-12-04 refs-test >/dev/null 2>&1 ) || true
say "a new project gets the fetch script" [ -x "$np/2026-12-04-refs-test/scripts/fetch_frameworks.sh" ]

# Part 3: the rules are written down.
has() { if grep -qF -- "$1" "$2"; then echo "ok   $1"; else echo "FAIL $3"; fail=1; fi; }
F=$T/references/frameworks.md
has 'Same shape' "$F" "the reference defines the four relations"
has 'works like' "$F" "the wording rule for same shape rows"
has 'never a pirated copy' "$F" "book sources are legitimate"
has 'lists only the five part titles' "$F" "the Shostack row claims no more than the catalogue shows"
has 'the skill'"'"'s own' "$F" "the tpra areas are said to be the skill's own"
has 'Every threat id is `TM` and a number' "$T/references/threat-model.md" "the threat model reference says ids are TM"
has 'Every threat id is `TM` and a number' "$T/references/frameworks.md" "the frameworks reference says ids are TM"
has 'frameworks.md' "$T/references/tpra.md" "the vendor assessment points to the rules"
has 'references.json' "$T/references/report-standard.md" "the report standard documents references.json"
has 'data/curated/' "$T/references/report-standard.md" "the appendix fingerprints data/curated too"
has '13. Identifiers and frameworks' "$T/references/fact-check.md" "the fact-check has item 13"
has 'Own threat-modeling method pages' "$T/references/environment-template.md" "the profile can name the organisation's own method pages"
has 'check_refs.py' commands/threats-it.md "the skill lists the checker"
has 'check_refs.py' "$T/templates/build.sh" "the build runs the checker"
exit $fail
