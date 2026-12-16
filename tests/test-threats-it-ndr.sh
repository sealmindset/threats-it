#!/usr/bin/env bash
# Network detection (ExtraHop) as a part of /threats-it: --ndr runs only it, a threat-feed run does it by default when
# ExtraHop is set up, --no-ndr skips it (owner, 2026-12-10).
#   - ndr_build.py writes ndr.md and ndr-brief.md from what extrahop.py saved, against the stand-in appliance:
#     found (with the records gap named), none found (a clean, whole-window search), not finished (a 500: never
#     "none"), and not set up (never "none found");
#   - check_ndr.py refuses a hand edit, a figure in the brief that is not in ndr.md, and a user or device name printed;
#   - the table of what ran carries the ExtraHop rows, "not set up" included;
#   - build.sh builds an --ndr project (no report pair) with both PDFs;
#   - the command, the README and the overview carry the flags, and the rules that keep them apart.
set -euo pipefail
export THREATS_IT_PDF=portrait   # pandoc is a stub here: the PDF step builds the old way
root="$(cd "$(dirname "$0")/.." && pwd)"; cd "$root"
TI="$root/support"
fail=0
t="$(mktemp -d)"; trap 'rm -rf "$t"' EXIT
mkdir -p "$t/bin"
cat > "$t/bin/pandoc" <<'SH'
#!/bin/sh
in="$1"; while [ $# -gt 0 ]; do [ "$1" = -o ] && { out="$2"; shift; }; shift; done
cp "$in" "$out"
SH
chmod +x "$t/bin/pandoc"

PATH="$t/bin:$PATH" python3 -I - "$TI" "$t" <<'PY' || fail=1
import json, os, shutil, subprocess, sys
TI, T = sys.argv[1], sys.argv[2]
S = os.path.join(TI, "scripts")
sys.dont_write_bytecode = True
sys.path.insert(0, S)
sys.path.insert(0, os.path.join(TI, "..", "tests", "stand-in"))
import extrahop_standin as SI  # noqa: E402
import what_ran  # noqa: E402

bad = 0
def check(name, ok):
    global bad
    print(("ok   " if ok else "FAIL ") + name)
    bad |= not ok

srv = SI.serve()
URL = f"http://127.0.0.1:{srv.server_address[1]}"

def project(name, ioc, mode, url=URL, hunt=True):
    """A project whose ExtraHop part ran against the stand-in in this mode; (project, exit codes)."""
    p = os.path.join(T, name)
    for d in ("data/derived", "data/raw", "scripts", "dist"):
        os.makedirs(os.path.join(p, d), exist_ok=True)
    shutil.copy(os.path.join(TI, "templates", "build.sh"), os.path.join(p, "scripts", "build.sh"))
    shutil.copy(os.path.join(TI, "templates", "pdf.css"), os.path.join(p, "scripts", "pdf.css"))
    iocf = os.path.join(T, name + "-ioc.json")
    json.dump(ioc, open(iocf, "w"))
    raw = os.path.join(p, "data", "raw")
    SI.MODE.clear(); SI.MODE.update(mode)
    codes = [SI.run(S, raw, "ndr-2026-12-10", ["access"], url)[0]]
    if hunt:
        SI.MODE.clear(); SI.MODE.update(mode)
        codes.append(SI.run(S, raw, "ndr-2026-12-10", ["hunt", iocf, "--since", "2026-11-10", "--until", "2026-12-10"], url)[0])
    json.dump({"title": "Stand-in threat", "as_of": "2026-12-10",
               "feed": "the stand-in advisory (https://example.com/advisory, read 2026-12-10)"},
              open(os.path.join(p, "data", "derived", "ndr-head.json"), "w"))
    return p, codes

def tool(p, *args):
    r = subprocess.run([sys.executable, "-I", os.path.join(S, args[0]), p, *args[1:]], capture_output=True, text=True)
    return r.returncode, r.stdout + r.stderr

def docs(p):
    return open(os.path.join(p, "ndr.md")).read(), open(os.path.join(p, "ndr-brief.md")).read()

IOC = {"ips": [SI.IOC_IP], "domains": [SI.DOMAIN]}

# ---- found, with the records kept in RevealX 360 --------------------------------------------------------------
p, codes = project("found", IOC, {})
check(f"found: ExtraHop part ran, records not assessed (exit 4, 4; got {codes})", codes == [4, 4])
rc, out = tool(p, "ndr_build.py")
check(f"found: ndr_build.py writes both (got {rc}: {out.strip()[:120]})", rc == 0)
md, br = docs(p)
check("found: the verdict counts what names an indicator", "**Verdict:** FOUND: 2 detections, 1 device and 0 records name an indicator" in md)
check("found: both detections are listed by id", "| 77 | ti_tcp_outgoing |" in md and "| 1234 | ti_tcp_outgoing |" in md)
check("found: the records gap and what closes it are in section 3", "RevealX 360 REST API" in md.split("## 3. Not assessed")[1].split("## 4.")[0])
check("found: the brief says what was found, plainly", "ExtraHop holds 2 detections that name one of this threat's indicators" in br)
check("found: the brief says a connection with no detection is not ruled out", "could not be searched" in br)
check("found: the brief names its companion", "ndr.md" in br)
check("found: the untriaged count is the companion's", "1,490 of the 1,500 detections" in br and "assigned to no one: 1,490" in md)
check("found: no user name and no device name printed",
      all(x not in md + br for x in ("jdoe", "srv-standin-01", "jdoe-laptop")) and "Participants that carry a user name: 1" in md)
rc, out = tool(p, "check_ndr.py")
check(f"found: check_ndr.py passes (got {rc}: {out.strip()[:200]})", rc == 0)
rows = what_ran.rows(p)
check("what ran: the detections row is found something", rows.get(("ExtraHop detections naming an indicator", "ExtraHop")) == "found something")
check("what ran: the records row is NOT ASSESSED with its reason",
      rows.get(("ExtraHop flow, DNS and HTTP records naming an indicator", "ExtraHop"), "").startswith("NOT ASSESSED (HTTP 422"))

# check_ndr refuses what does not hold
open(os.path.join(p, "ndr-brief.md"), "w").write(br.replace("1,490 of the 1,500", "1,491 of the 1,500"))
rc, out = tool(p, "check_ndr.py")
check("check: a changed figure in the brief fails, as a hand edit and as a figure not in ndr.md",
      rc == 1 and "is not what ndr_build.py writes" in out and "figure '1491'" in out)
open(os.path.join(p, "ndr-brief.md"), "w").write(br)

# ---- terms the search does not take are named as not searched, never as searched ----------------------------
p, codes = project("webterms", dict(IOC, web_terms=["/_sw_rpc", "x-sw-rpc", "/@fs/"], asns=["14956"]), {})
sm = json.load(open(os.path.join(p, "data", "raw", "ndr-2026-12-10", "extrahop-summary.json")))
check("web terms: the summary records what was not searched",
      sm.get("terms_not_searched") == {"asns": 1, "web_terms": 3} and sm["terms"] == {"ips": 1, "ip_prefixes": 0, "other": 1})
rc, out = tool(p, "ndr_build.py")
md, br = docs(p)
check("web terms: ndr.md counts only what was searched, and names the rest as not searched",
      "**Indicators:** 2 in all" in md
      and "**Not searched:** 1 network numbers (ASNs) and 3 web request terms (paths, parameters or user agents) from the indicator file" in md
      and "web request terms" in md.split("## 3. Not assessed")[1].split("## 4.")[0])
check("web terms: the brief says they were not searched",
      "3 web request terms (paths, parameters or user agents) were not searched" in br)
rc, out = tool(p, "check_ndr.py")
check(f"web terms: check_ndr.py passes (got {rc}: {out.strip()[:200]})", rc == 0)

# a summary from before 1.23.1 has no terms_not_searched: the project's ioc.json says, when it is what was searched
smp = os.path.join(p, "data", "raw", "ndr-2026-12-10", "extrahop-summary.json")
old = {k: v for k, v in sm.items() if k != "terms_not_searched"}
json.dump(old, open(smp, "w"))
WT = dict(IOC, web_terms=["/_sw_rpc", "x-sw-rpc", "/@fs/"], asns=["14956"])
json.dump(WT, open(os.path.join(p, "data", "derived", "ioc.json"), "w"))
rc, out = tool(p, "ndr_build.py")
md2, br2 = docs(p)
check(f"old summary: the kinds not searched come from a matching ioc.json (got {rc}: {out.strip()[:200]})",
      rc == 0 and "**Not searched:** 1 network numbers (ASNs) and 3 web request terms" in md2
      and "3 web request terms (paths, parameters or user agents) were not searched" in br2)
json.dump(dict(WT, domains=[SI.DOMAIN, "other.example"]), open(os.path.join(p, "data", "derived", "ioc.json"), "w"))
rc, out = tool(p, "ndr_build.py")
check("old summary: an ioc.json that is not what was searched stops the build",
      rc != 0 and "does not record which indicator kinds were not searched" in out)
os.remove(os.path.join(p, "data", "derived", "ioc.json"))
rc, out = tool(p, "ndr_build.py")
check("old summary: no ioc.json stops the build", rc != 0 and "ioc.json is missing" in out)
json.dump(sm, open(smp, "w"))
rc, out = tool(p, "ndr_build.py")
md, br = docs(p)
open(os.path.join(p, "ndr.md"), "w").write(md + "\nSee jdoe.smith.\n")
rc, out = tool(p, "check_ndr.py")
check("check: a user name printed fails", rc == 1 and "user or device name" in out)
open(os.path.join(p, "ndr.md"), "w").write(md + "\nThe saved read is in data/raw/ndr-2026-12-10.\n")
rc, out = tool(p, "check_ndr.py")
check("check: a local path fails", rc == 1 and "local path" in out)
open(os.path.join(p, "ndr.md"), "w").write(md)

# ---- build.sh: an --ndr project, no report pair -----------------------------------------------------------------
r = subprocess.run(["sh", "scripts/build.sh"], cwd=p, capture_output=True, text=True, env=dict(os.environ, THREATS_IT=TI))
out = r.stdout + r.stderr
check(f"build: an --ndr project builds, with no pair to check, and passes the NDR check (exit {r.returncode})",
      r.returncode == 0 and "no report pair to check" in out and "ndr check passed" in out)
check("build: both PDFs are written", all(os.path.isfile(os.path.join(p, "dist", d)) and os.path.getsize(os.path.join(p, "dist", d)) > 0
                                          for d in ("ndr.pdf", "ndr-brief.pdf")))
if r.returncode:
    print("\n".join("     " + x for x in out.splitlines()[-15:]))

# ---- none found: a whole-window search, records on the appliance ---------------------------------------------------
p, codes = project("clean", {"ips": ["198.51.100.77"]}, {"records": [{"ipaddr": "10.9.9.9"}]})
check(f"clean: everything answered (exit 0, 0; got {codes})", codes == [0, 0])
tool(p, "ndr_build.py")
md, br = docs(p)
check("clean: the verdict is none found, scoped to the detections", "**Verdict:** NONE FOUND in the detections: none of the 1,500 detections" in md)
check("clean: the brief says none of the 1,500, and nothing about a records gap",
      "None of the 1,500 detections ExtraHop raised in that time" in br and "could not be searched" not in br)
check("clean: the brief still says no evidence is not no connection", "No evidence of a connection is not the same as no connection." in br)
check("clean: check_ndr.py passes", tool(p, "check_ndr.py")[0] == 0)

# ---- not finished: a 500 on the detections ------------------------------------------------------------------------
p, codes = project("broken", IOC, {"det_status": 500})
check(f"broken: the hunt failed (exit 3; got {codes})", codes[1] == 3)
tool(p, "ndr_build.py")
md, br = docs(p)
check("broken: never 'none found'", "NONE FOUND" not in md and "None of the" not in br)
check("broken: the brief says the search did not finish", "The search did not finish" in br and "not a clean result" in br)
check("broken: the failed read is named in section 3", "FAILED (HTTP 500)" in md)
check("broken: what ran says not assessed", what_ran.rows(p).get(("ExtraHop detections naming an indicator", "ExtraHop"), "").startswith("NOT ASSESSED"))
check("broken: check_ndr.py passes (the documents say what happened)", tool(p, "check_ndr.py")[0] == 0)

# ---- not set up --------------------------------------------------------------------------------------------------
p, codes = project("off", IOC, {}, url="", hunt=False)
acc = json.load(open(os.path.join(p, "data", "raw", "ndr-2026-12-10", "extrahop-access.json")))
check(f"off: not set up exits 2 and is recorded (got {codes}, {acc})", codes == [2] and acc.get("set_up") is False and "EXTRAHOP_URL" in acc["why"])
tool(p, "ndr_build.py")
md, br = docs(p)
check("off: the documents say not assessed, not searched", "NOT ASSESSED: ExtraHop is not set up" in md and "not searched" in br.lower())
check("off: what ran says not set up", what_ran.rows(p).get(("ExtraHop network detection", "ExtraHop"), "").startswith("NOT ASSESSED (not set up"))
check("off: check_ndr.py passes", tool(p, "check_ndr.py")[0] == 0)
srv.shutdown()
sys.exit(bad)
PY

# ---- the flags are written down where the run and the reader look ------------------------------------------------
C=commands/threats-it.md
chk() { if grep -qF -- "$2" "$1"; then echo "ok   $3"; else echo "FAIL $3"; fail=1; fi; }
chk "$C" '[--no-ndr]' "argument-hint carries --no-ndr with a feed"
chk "$C" '| --ndr <project> |' "argument-hint carries --ndr <project>"
chk "$C" '<feed> --ndr' "the command takes <feed> --ndr"
chk "$C" '**Network detection (ExtraHop) runs by default when it is set up**' "the command says ExtraHop is searched by default"
chk "$C" 'nor `--no-ndr` with `--ndr`' "--ndr and --no-ndr conflict"
chk "$C" '**5e — Network detection (ExtraHop).**' "phase 5e is in the command"
chk "$C" '<step name="ndr">' "the --ndr step is in the command"
for doc in README.md docs/overview.md "$C"; do   # the same rows in all three
  chk "$doc" '| `/threats-it <feed> --ndr` | Only the ExtraHop network detection search, for the indicators in the feed |' "$doc lists <feed> --ndr"
  chk "$doc" '| `/threats-it --ndr <project>` | Only the ExtraHop network detection search, for an earlier project'"'"'s indicators |' "$doc lists --ndr <project>"
  chk "$doc" '| `/threats-it <feed> --no-ndr` | Everything, without the ExtraHop network detection search |' "$doc lists --no-ndr"
  chk "$doc" '**ExtraHop is searched when it is set up.**' "$doc says ExtraHop is searched when set up"
done
chk "$TI/templates/build.sh" 'ndr_build.py' "the build writes ndr.md"
chk "$TI/templates/build.sh" 'check_ndr.py' "the build checks ndr.md"
chk "$TI/templates/build.sh" 'leverage-appendix ndr ndr-brief tpra' "the build renders dist/ndr.pdf and dist/ndr-brief.pdf"
chk "$TI/references/fact-check.md" '16. Network detection (ExtraHop)' "the fact-check reads ndr.md"
chk "$TI/references/report-standard.md" '`ndr.md`' "the report standard defines the NDR pair"
exit $fail
