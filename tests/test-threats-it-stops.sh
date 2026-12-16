#!/usr/bin/env bash
# /threats-it's PDF build, VEX check, ATT&CK check and tenant-access check stop where the skill says they do (E01-S1).
#   - templates/build.sh: a PDF that comes out empty or not at all stops the build and is not left in dist/; a
#     refused VEX set stops it too, with no openvex.json from an earlier run left behind.
#   - openvex.py: every status carries what references/vex.md says it must, or the whole set is refused and no
#     openvex.json (not even an earlier run's) remains.
#   - attack_ids.py: an ID the site forwards to another (renumbered) technique is listed apart with a warning, and
#     the script fails; so does a missing ID.
#   - tenant_access.py: a token carrying a directory role that is not read-only stops before anything is read from
#     the tenant, until the analyst's go-ahead is passed back, which access.json then records.
# pandoc and az are stubs, and the scripts run against the stand-in on 127.0.0.1 (tests/stand-in/): no real tenant.
set -euo pipefail
export THREATS_IT_PDF=portrait   # pandoc is a stub here: the PDF step builds the old way (layout: test-threats-it-pdf-landscape.sh)
root="$(cd "$(dirname "$0")/.." && pwd)"; cd "$root"
TI="$root/support"
SI="$root/tests/stand-in"
fail=0
check() { local name="$1"; shift; if "$@"; then echo "ok   $name"; else echo "FAIL $name"; fail=1; fi; }
t="$(mktemp -d)"; trap 'rm -rf "$t"' EXIT
mkdir -p "$t/bin"

# --- templates/build.sh ------------------------------------------------------------------------------------------
proj="$t/proj"; mkdir -p "$proj/scripts" "$proj/dist" "$proj/data/derived"; cp "$TI/templates/build.sh" "$proj/scripts/build.sh"
printf '# Briefing\n\nSee technical.md. 3 items.\n' > "$proj/briefing.md"; printf '# Technical\n\n3 items.\n' > "$proj/technical.md"
stub() { cat > "$t/bin/pandoc"; chmod +x "$t/bin/pandoc"; }
build() { python3 -I "$root/tests/stand-in/add_references.py" "$proj"; set +e; PATH="$t/bin:$PATH" THREATS_IT="$TI" sh "$proj/scripts/build.sh" >"$t/build.out" 2>"$t/build.err"; rc=$?; set -e; }
no_pdf() { ! ls "$proj/dist/"*.pdf >/dev/null 2>&1; }
stub <<'SH'
#!/bin/sh
# Stub: a pandoc that fails after writing part of its output.
while [ $# -gt 0 ]; do [ "$1" = -o ] && { out="$2"; shift; }; shift; done
echo partial > "$out"; echo "Error producing PDF." >&2; exit 43
SH
echo "last run" > "$proj/dist/briefing.pdf"; echo "last run" > "$proj/dist/technical.pdf"
build
check "build.sh: a failing pandoc stops the build (exit 1)" [ "$rc" = 1 ]
check "build.sh: a failing pandoc leaves no PDF, not this run's partial one and not last run's" no_pdf
not_built() { ! grep -q "^built" "$t/build.out"; }
check "build.sh: a failing pandoc is not reported as built" not_built
stub <<'SH'
#!/bin/sh
# Stub: a pandoc that exits 0 and leaves an empty PDF.
while [ $# -gt 0 ]; do [ "$1" = -o ] && { out="$2"; shift; }; shift; done
: > "$out"
SH
echo "last run" > "$proj/dist/briefing.pdf"
build
check "build.sh: a PDF that comes out empty stops the build (exit 1)" [ "$rc" = 1 ]
check "build.sh: it says which PDF was not built" grep -q "FAILED: dist/briefing.pdf was not built" "$t/build.err"
check "build.sh: the empty PDF is not left in dist/" no_pdf
stub <<'SH'
#!/bin/sh
# Stub: a pandoc that exits 0 and writes nothing at all.
exit 0
SH
build
check "build.sh: a PDF that was never written stops the build (exit 1)" [ "$rc" = 1 ]
stub <<'SH'
#!/bin/sh
while [ $# -gt 0 ]; do [ "$1" = -o ] && { out="$2"; shift; }; shift; done
echo pdf > "$out"
SH
echo '[{"id": "V01", "item": "x", "product": "p", "status": "fixed"}]' > "$proj/data/derived/vex.json"
echo '{"statements": ["last run"]}' > "$proj/dist/openvex.json"
build
check "build.sh: a refused VEX set stops the build" [ "$rc" != 0 ]
no_vex() { [ "$rc" != 0 ] && [ ! -e "$proj/dist/openvex.json" ]; }
check "build.sh: a refused VEX set leaves no openvex.json from the last run" no_vex
check "build.sh: a refused VEX set leaves no PDF" no_pdf
rm "$proj/data/derived/vex.json"; echo '{"statements": ["last run"]}' > "$proj/dist/openvex.json"
printf '# Briefing\n\nSee technical.md. 4 items.\n' > "$proj/briefing.md"   # the pair check fails
build
check "build.sh: a build that stops for another reason leaves no openvex.json from the last run either" no_vex

# --- openvex.py --------------------------------------------------------------------------------------------------
python3 -I - "$TI/scripts/openvex.py" <<'PY' || fail=1
import copy, json, os, subprocess, sys, tempfile
script, bad = sys.argv[1], 0
GOOD = [
 {"id": "V01", "item": "a", "vulnerabilities": ["CVE-2026-0001"], "product": "p1", "status": "affected", "action_statement": "patch, server team, this week"},
 {"id": "V02", "item": "b", "vulnerabilities": ["CVE-2026-0002"], "product": "p2", "status": "not_affected", "justification": "component_not_present",
  "impact_statement": "No such app in the directory (all service principals, read 2026-12-01)."},
 {"id": "V03", "item": "c", "vulnerabilities": ["CVE-2026-0003"], "product": "p3", "status": "fixed", "evidence": "data/raw/tenant/servers.json: build at or above the fixed build"},
 {"id": "V04", "item": "d", "product": "p4", "status": "under_investigation", "evidence": "no hint in the tenant",
  "action_statement": "the network team confirms the appliance version", "owner": "network team"}]


def run(name, want, change=None, author="A"):
    """want None: the set is rendered. Otherwise: refused with this text, and no openvex.json left, not even an earlier run's."""
    global bad
    doc = copy.deepcopy(GOOD)
    if change: change(doc)
    with tempfile.TemporaryDirectory() as d:
        json.dump(doc, open(d + "/vex.json", "w"))
        open(d + "/openvex.json", "w").write('{"statements": ["an earlier run"]}')
        r = subprocess.run([sys.executable, "-I", script, d + "/vex.json", d + "/openvex.json", "--author", author, "--id-base", "urn:x"], capture_output=True, text=True)
        left = os.path.exists(d + "/openvex.json")
        fresh = left and "an earlier run" not in open(d + "/openvex.json").read()
    ok = (r.returncode == 0 and fresh) if want is None else (r.returncode == 1 and want in r.stderr and "Traceback" not in r.stderr and not left)
    print(("ok   " if ok else "FAIL ") + "openvex.py: " + name + ("" if ok else f"  [exit {r.returncode}, file left: {left}] {r.stderr.strip()[-200:]}"))
    bad |= not ok


V = lambda d, i: d[i]
run("a set where every status carries what it must is rendered", None)
run("a fixed without evidence is refused", "V03: fixed needs evidence", lambda d: V(d, 2).pop("evidence"))
run("a not_affected without an impact statement is refused", "V02: not_affected needs an impact_statement", lambda d: V(d, 1).pop("impact_statement"))
run("a not_affected whose impact statement has no date is refused", "V02: not_affected needs an impact_statement",
    lambda d: V(d, 1).update(impact_statement="No such app in the directory."))
run("an impact statement dated in words is accepted", None, lambda d: V(d, 1).update(impact_statement="No such app in the directory, read 1 December 2026."))
run("an under_investigation without its next check is refused", "V04: under_investigation needs", lambda d: V(d, 3).pop("action_statement"))
run("an under_investigation without an owner is refused", "V04: under_investigation needs", lambda d: V(d, 3).pop("owner"))
run("an under_investigation without evidence is refused", "V04: under_investigation needs", lambda d: V(d, 3).pop("evidence"))
run("a not_affected without a valid justification is still refused", "V02: not_affected needs a valid justification", lambda d: V(d, 1).update(justification="none"))
run("an affected without an action is still refused", "V01: affected needs an action_statement", lambda d: V(d, 0).pop("action_statement"))
# 1.23.1: a placeholder author is never published
for au in ("Your Organisation Information Security", "<Org> Information Security", " Information Security", ""):
    run(f"the author {au!r} is refused", "is not the organisation's name", author=au)
run("an unknown status is still refused", "unknown status", lambda d: V(d, 0).update(status="patched"))
run("a statement with no status is refused, not a crash", "V01: unknown status", lambda d: V(d, 0).pop("status"))
sys.exit(bad)
PY

# --- attack_ids.py and tenant_access.py, run unchanged against the stand-in -----------------------------------------
python3 -I - "$TI" "$SI" <<'PY' || fail=1
import json, os, shutil, subprocess, sys, tempfile, time
TI, SI = sys.argv[1:3]
tmp = tempfile.mkdtemp()
portf, scen = tmp + "/port", tmp + "/scenario.json"
open(scen, "w").write("[]")
srv = subprocess.Popen([sys.executable, "-I", SI + "/server.py", portf, scen])
bad = False


def check(name, cond):
    global bad
    print(("ok   " if cond else "FAIL ") + name)
    bad |= not cond


def run(script, args, **extra):
    od = tempfile.mkdtemp(dir=tmp)
    env = dict(os.environ, PATH=SI + os.pathsep + os.environ["PATH"], **extra)
    p = subprocess.run([sys.executable, "-I", SI + "/run.py", port, f"{TI}/scripts/{script}", *[a.replace("@", od) for a in args]],
                       capture_output=True, text=True, env=env, timeout=180)
    return p.returncode, p.stdout + p.stderr, od


def js(path):
    try:
        return json.load(open(path))
    except (OSError, ValueError):
        return {}


try:
    for _ in range(100):
        if os.path.exists(portf) and open(portf).read().strip():
            break
        time.sleep(0.1)
    port = open(portf).read().strip()

    A = "attack_ids.py"
    rc, out, od = run(A, ["@/a.json", "T1190"])
    check("attack_ids, an ID that is its own technique: exits 0", rc == 0 and "Traceback" not in out)
    rc, out, od = run(A, ["@/a.json", "T1190", "T1086"])
    res = js(od + "/a.json")
    check("attack_ids, a renumbered ID: the script fails (exit 1)", rc == 1 and "Traceback" not in out)
    check("attack_ids, a renumbered ID: a WARNING names it and where it forwards to", any(
        l.startswith("WARNING: ") and "T1086" in l and "T1059.001" in l for l in out.splitlines()))
    check("attack_ids, a renumbered ID: listed apart, with the ID it forwards to", res.get("renumbered") == [{"id": "T1086", "now": "T1059.001"}])
    check("attack_ids, a renumbered ID: not verified, not missing, not a failed query",
          "T1086" not in res.get("techniques", {"T1086": 1}) and not res.get("missing") and not res.get("failed"))
    check("attack_ids, a renumbered ID: the ID beside it is still verified", res.get("techniques", {}).get("T1190") == "Exploit Public-Facing Application")
    rc, out, od = run(A, ["@/a.json", "T1190", "T9999"])
    check("attack_ids, a missing ID: the script fails (exit 1)", rc == 1 and "Traceback" not in out)
    check("attack_ids, a missing ID: listed as missing", [m["id"] for m in js(od + "/a.json").get("missing", [])] == ["T9999"])
    check("attack_ids, a missing ID: the last line says it is not verified", "NOT VERIFIED" in out and "T9999" in out.splitlines()[-1])

    T = "tenant_access.py"
    rc, out, od = run(T, ["@"], STANDIN_AZ="admin")
    check("tenant_access, a token with an administrator role: stops (exit 3)", rc == 3 and "Traceback" not in out)
    check("tenant_access, a token with an administrator role: the role is named in a STOP line",
          any(l.startswith("STOP: ") and "Global Administrator" in l for l in out.splitlines()))
    check("tenant_access, a token with an administrator role: both answers are offered",
          "use a read-only account" in out and "go ahead, recorded in the report" in out and "--privileged-go-ahead" in out)
    check("tenant_access, a token with an administrator role: no answer from the tenant was saved, and there is no access.json for a hunt to start from",
          os.listdir(od) == [])
    rc, out, od = run(T, ["@", "--privileged-go-ahead"], STANDIN_AZ="admin")
    ident = js(od + "/access.json").get("identity", {})
    check("tenant_access, the analyst's go-ahead passed back: the run goes on (exit 0)", rc == 0)
    check("tenant_access, the go-ahead is recorded in access.json with the role",
          ident.get("privileged_go_ahead") is True and ident.get("roles_not_read_only") == ["Global Administrator"])
    check("tenant_access, the go-ahead is said in the output", any(l.startswith("GO-AHEAD RECORDED: ") and "Global Administrator" in l for l in out.splitlines()))
    rc, out, od = run(T, ["@"])
    ident = js(od + "/access.json").get("identity", {})
    check("tenant_access, a token with only a reader role: no stop (exit 0)", rc == 0 and "STOP: " not in out)
    check("tenant_access, a token with only a reader role: access.json records no such role and no go-ahead",
          ident.get("roles_not_read_only") == [] and ident.get("privileged_go_ahead") is False)
    rc, out, od = run(T, ["@", "--privileged-go-ahead"])
    check("tenant_access, a go-ahead nobody needed is not recorded as one", js(od + "/access.json").get("identity", {}).get("privileged_go_ahead") is False)
finally:
    srv.kill()
    shutil.rmtree(tmp, ignore_errors=True)
sys.exit(1 if bad else 0)
PY

# --- the skill and its references say so ----------------------------------------------------------------------------
flat() { tr '\n' ' ' | tr -s ' '; }
has() { if [ "$(flat < "$2" | grep -cF -- "$1")" -gt 0 ]; then echo "ok   $3"; else echo "FAIL $3"; fail=1; fi; }
SK=commands/threats-it.md; RF="$TI/references"
has 'An account that can change the tenant waits for the analyst' "$SK" "skill: the administrator-role stop is there"
has '"use a read-only account"' "$SK" "skill: the first answer"
has '"go ahead, recorded in the report"' "$SK" "skill: the second answer"
has '`--privileged-go-ahead`' "$SK" "skill: how the go-ahead is passed back"
has 'before the first hunt' "$SK" "skill: the stop comes before the first hunt"
has 'privileged_go_ahead' "$RF/report-standard.md" "report-standard: both documents state a go-ahead"
has '`--privileged-go-ahead`' "$RF/tenant-assessment.md" "tenant-assessment: the stop and the go-ahead"
has 'renumbered' "$SK" "skill: a renumbered ATT&CK ID fails the check"
has '`renumbered`' "$RF/fact-check.md" "fact-check: a missing or renumbered ID cited in a document is flagged"
has 'privileged_go_ahead' "$RF/fact-check.md" "fact-check: a go-ahead the documents do not state is flagged"
exit "$fail"
