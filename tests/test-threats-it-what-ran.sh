#!/usr/bin/env bash
# /threats-it's technical companion carries ONE table of what ran (E01-S2): one row per search, where it ran, and
# its result: found something / found nothing / FAILED / NOT ASSESSED with the reason.
#   Part 1: the scripts run, unchanged, against the stand-in on 127.0.0.1 (tests/stand-in/), with one search that
#           fails and one workspace the reader has no access to. build.sh then writes the table into technical.md
#           from the files that run left, and the PDF is built from it.
#   Part 2: the contract. check_pair.py fails a companion whose table lost a search that ran, shows a failed search
#           as found nothing, was removed, or is there twice; a report with no run files needs no table.
# No real tenant, no real az; pandoc is a stub that copies the Markdown, so the "PDF" can be read back.
set -euo pipefail
export THREATS_IT_PDF=portrait   # pandoc is a stub here: the PDF step builds the old way (layout: test-threats-it-pdf-landscape.sh)
root="$(cd "$(dirname "$0")/.." && pwd)"; cd "$root"
TI="$root/support"
SI="$root/tests/stand-in"
fail=0
t="$(mktemp -d)"; trap 'rm -rf "$t"' EXIT
mkdir -p "$t/bin"
cat > "$t/bin/pandoc" <<'SH'
#!/bin/sh
in="$1"; while [ $# -gt 0 ]; do [ "$1" = -o ] && { out="$2"; shift; }; shift; done
cp "$in" "$out"
SH
chmod +x "$t/bin/pandoc"

PATH="$t/bin:$PATH" python3 -I - "$TI" "$SI" <<'PY' || fail=1
import json, os, re, shutil, subprocess, sys, tempfile, time
TI, SI = sys.argv[1:3]
tmp = tempfile.mkdtemp()
portf, scen = tmp + "/port", tmp + "/scenario.json"
# ws-b: the reader has no access. ws-a: the audit sweep fails, the sign-in hunt answers in part.
json.dump([{"when": ["cid-ws-b"], "status": 403}, {"when": ["cid-ws-a", "InitiatedBy.app"], "status": 500},
           {"when": ["cid-ws-a", "withsource=Table"], "mode": "partial_empty"}], open(scen, "w"))
srv = subprocess.Popen([sys.executable, "-I", SI + "/server.py", portf, scen])
bad = False
proj = tmp + "/proj"
od = proj + "/data/raw/tenant-2026-12-01"
START = "<!-- what ran: generated from the run's records, do not edit by hand -->"
END = "<!-- end of what ran -->"


def check(name, cond):
    global bad
    print(("ok   " if cond else "FAIL ") + name)
    bad |= not cond


def script(name, *args):
    env = dict(os.environ, PATH=SI + os.pathsep + os.environ["PATH"])
    p = subprocess.run([sys.executable, "-I", SI + "/run.py", port, f"{TI}/scripts/{name}", *args], capture_output=True, text=True, env=env, timeout=180)
    return p.returncode


def tool(*cmd):
    p = subprocess.run(cmd, capture_output=True, text=True, cwd=proj, env=dict(os.environ, THREATS_IT=TI))
    return p.returncode, p.stdout + p.stderr


def pair(text):
    """check_pair.py on the project with this as its technical.md."""
    open(proj + "/technical.md", "w").write(text)
    return tool(sys.executable, "-I", TI + "/scripts/check_pair.py", "briefing.md", "technical.md")


try:
    for _ in range(100):
        if os.path.exists(portf) and open(portf).read().strip():
            break
        time.sleep(0.1)
    port = open(portf).read().strip()
    for d in ("scripts", "dist", "data/curated", "data/raw/tenant-2026-11-01"):   # an older snapshot is not the run
        os.makedirs(f"{proj}/{d}")
    json.dump({"workspaces": {"ws-old": {"queries": {"signin_ioc": {"status": 200, "rows": 9, "total": 9}}, "not_run": []}}},
              open(proj + "/data/raw/tenant-2026-11-01/hunt-summary.json", "w"))
    shutil.copy(TI + "/templates/build.sh", proj + "/scripts/build.sh")
    ioc, pres, fix = tmp + "/ioc.json", tmp + "/presence.json", tmp + "/fix.json"
    json.dump({"name": "t", "ips": ["203.0.113.9"], "domains": ["evil.example"], "window_start": "2026-10-10"}, open(ioc, "w"))
    json.dump({"Palo Alto PAN-OS": {"app_names": "vendor backup", "arm_publisher": "paloalto"}, "Name | only": {"arm_offer": "nothing-like-this"}}, open(pres, "w"))
    json.dump({"CVE-2026-0001": {"fixed_builds": {"Windows Server 2022": ["KB1 10.0.20348.500"]}}}, open(fix, "w"))
    codes = [script("tenant_access.py", od), script("hunt.py", od, ioc), script("hunt_web.py", od, ioc),
             script("exposure.py", od, pres, "--fixmap", fix, "--cve", "CVE-2026-0001"), script("sentinel_coverage.py", od),
             script("attack_ids.py", proj + "/data/curated/attack-ids.json", "T1190", "T1086", "T9999")]
    check("the stand-in run ended as set up: no access (4), a failed hunt (3), no access (4, 4, 4), a wrong ID (1)", codes == [4, 3, 4, 4, 4, 1])
    open(proj + "/briefing.md", "w").write("# Briefing\n\nSee technical.md.\n")
    TECH = f"# Technical\n\n## S0 Method\n\n{START}\n{END}\n\n## S1 Chains\n"
    open(proj + "/technical.md", "w").write(TECH)

    # ---- Part 1: the build writes the table, from the run's files only ---------------------------------------------
    subprocess.run([sys.executable, "-I", TI + "/../tests/stand-in/add_references.py", proj], check=True)  # every report carries its references
    rc, out = tool("sh", "scripts/build.sh")
    check("build.sh: builds with the table written and the pair check passing (exit 0)", rc == 0 and "pair check passed" in out)
    tech = open(proj + "/technical.md").read()
    check("the table is in technical.md, once, between its two lines, and the rest of the document is untouched",
          tech.count("| What ran | Where | Result |") == 1 and tech.startswith(TECH[:TECH.index(START)]) and tech.split("\n<!-- identifiers and frameworks")[0].endswith(TECH[TECH.index(END):]))  # the references text follows, in its own two lines
    body = tech[tech.index(START):tech.index(END)].splitlines()[3:]
    cells = [tuple(c.strip() for c in re.split(r"(?<!\\)\|", r)[1:-1]) for r in body]
    table = {(c[0], c[1]): c[2] for c in cells}
    check("every row has what ran, where, and a result", all(len(c) == 3 and all(c) for c in cells))
    check("one row per search: no search in a place is listed twice", len(table) == len(cells))
    check("every result is one of the four", all(re.match(r"found something$|found nothing$|FAILED \(.+\)$|NOT ASSESSED \(.+\)", r) for r in table.values()))
    hunt, web = (json.load(open(f"{od}/{f}")) for f in ("hunt-summary.json", "web-hunt-summary.json"))
    ran = [(q, ws) for ws, s in hunt["workspaces"].items() for q in s["queries"]]
    check("the stand-in run did hunt in ws-a", len(ran) >= 6)
    check("every hunt that ran has its row", all(k in table for k in ran))
    check("every web search that ran has its row", all((n, "ws-a") in table for n in ("web tables (Usage)", "IOC search (web_ioc)", "large uploads (big_post)", "crash signals (crash_signals)")))
    for what, where, want in (
            ("graph_appwrites", "ws-a", "found something"), ("graph_ioc", "ws-a", "found nothing"),
            ("audit_sweep", "ws-a", "FAILED (HTTP 500)"),
            ("signin_ioc", "ws-a", "NOT ASSESSED (partial answer: the rows that came are not all of them)"),
            ("workspace (reading its tables)", "ws-b", "NOT ASSESSED (no access): HTTP 403"),
            ("network_ioc", "ws-a", "NOT ASSESSED (not run: the workspace has no table for it, or the threat has no indicator of that kind)"),
            ("tables (Usage)", "ws-a", "found something"), ("licences (subscribedSkus)", "Microsoft Graph", "found something"),
            ("IOC search (web_ioc)", "ws-a", "found something"),
            ("outside apps with takeover permissions", "Microsoft Graph", "found something"), ("own apps with takeover permissions", "Microsoft Graph", "found nothing"),
            ("Palo Alto PAN-OS: Azure resources", "Resource Graph", "found something"), ("Palo Alto PAN-OS: sign-ins", "ws-a", "found something"),
            ("Name \\| only: Azure resources", "Resource Graph", "found something"),
            ("servers: arc Windows machines", "Resource Graph", "found something"),
            ("analytics rules", "ws-a", "found something"), ("ingestion (Usage)", "ws-a", "found something"),
            ("ATT&CK ID T1190", "attack.mitre.org", "found something"), ("ATT&CK ID T9999", "attack.mitre.org", "found nothing"),
            ("ATT&CK ID T1086", "attack.mitre.org", "FAILED (renumbered: the site forwards it to T1059.001)")):
        check(f"{what} in {where}: {want}", table.get((what, where)) == want)
    check("a search that did not run has no row: the product with no app-name pattern has no enterprise-apps or sign-ins row",
          not any(k[0].startswith("Name \\| only: enterprise") or k[0].startswith("Name \\| only: sign-ins") for k in table))
    check("the workspace with no access has one row, and nothing there reads found something or found nothing",
          [r for k, r in table.items() if k[1] == "ws-b"] == ["NOT ASSESSED (no access): HTTP 403"])
    check("only the newest tenant snapshot is listed", not any(k[1] == "ws-old" for k in table))
    block = "\n".join(body)
    check("no time, no account and no version in the table", not re.search(r"\d{4}-\d\d-\d\dT|analyst@|Stand-in CLI|v18\.0", block))
    check("no tenant id in the table", "00000000-aaaa-4bbb-8ccc-00000000dddd" not in block)
    check("the PDF is built from the companion that holds the table", "| audit_sweep | ws-a | FAILED (HTTP 500) |" in open(proj + "/dist/technical.pdf").read())
    subprocess.run([sys.executable, "-I", TI + "/../tests/stand-in/add_references.py", proj], check=True)  # every report carries its references
    rc, out = tool("sh", "scripts/build.sh")
    check("a second build leaves the same table (nothing is added twice)", rc == 0 and open(proj + "/technical.md").read() == tech)
    OLD = "<!-- what ran: written by what_ran.py from the run's files, do not edit -->"
    open(proj + "/technical.md", "w").write(tech.replace(START, OLD))   # a companion written before the marker was renamed
    rc, out = tool(sys.executable, "-I", TI + "/scripts/what_ran.py", ".")
    now = open(proj + "/technical.md").read()
    check("what_ran.py: the old marker alone is replaced and written, so check_pair finds the table", rc == 0 and OLD not in now and now == tech)

    # ---- Part 2: the contract check_pair.py holds the table to ------------------------------------------------------
    row = "| audit_sweep | ws-a | FAILED (HTTP 500) |\n"
    check("check_pair: the table as built passes", pair(tech)[0] == 0)
    rc, out = pair(tech.replace(row, ""))
    check("check_pair: a search that ran and is missing from the table fails, and is named", rc == 1 and "table of what ran" in out and "audit_sweep" in out)
    rc, out = pair(tech.replace(row, "| audit_sweep | ws-a | found nothing |\n"))
    check("check_pair: a failed search shown as found nothing fails", rc == 1 and "table of what ran" in out and "FAILED (HTTP 500)" in out)
    rc, out = pair(tech.replace("| workspace (reading its tables) | ws-b | NOT ASSESSED (no access): HTTP 403 |", "| signin_ioc | ws-b | found nothing |"))
    check("check_pair: a workspace with no access shown as searched and clean fails", rc == 1 and "table of what ran" in out)
    check("check_pair: a row for a search that never ran fails", pair(tech.replace(row, row + "| endpoint_ioc | ws-z | found nothing |\n"))[0] == 1)
    check("check_pair: a companion with no table fails", pair("# Technical\n")[0] == 1)
    check("check_pair: the table there twice fails", pair(tech + "\n" + tech[tech.index(START):tech.index(END) + len(END)] + "\n")[0] == 1)
    rc, out = tool(sys.executable, "-I", TI + "/scripts/what_ran.py", ".")   # technical.md has no marker lines now
    check("what_ran.py: with run files and no place for the table it stops and gives the two lines", rc == 1 and START in out and END in out)
    shutil.rmtree(proj + "/data")
    check("check_pair: a report with no run files needs no table", pair("# Technical\n")[0] == 0)
    rc, out = tool(sys.executable, "-I", TI + "/scripts/what_ran.py", ".")
    check("what_ran.py: with no run files it writes nothing and says so (exit 0)", rc == 0 and "no table" in out and open(proj + "/technical.md").read() == "# Technical\n")
finally:
    srv.kill()
    shutil.rmtree(tmp, ignore_errors=True)
sys.exit(1 if bad else 0)
PY

# --- the skill and its references say so ----------------------------------------------------------------------------
flat() { tr '\n' ' ' | tr -s ' '; }
has() { if [ "$(flat < "$2" | grep -cF -- "$1")" -gt 0 ]; then echo "ok   $3"; else echo "FAIL $3"; fail=1; fi; }
SK=commands/threats-it.md; RF="$TI/references"
has '| `what_ran.py <project>` |' "$SK" "skill: the tool table lists what_ran.py"
has 'one table of what ran' "$SK" "skill: the reports phase and Done means name the table"
has '<!-- end of what ran -->' "$SK" "skill: the reports phase gives the two lines that mark where the table goes"
has 'what_ran.py' "$TI/templates/build.sh" "the build writes the table"
has 'What ran' "$RF/report-standard.md" "report-standard: the companion's sections include the table"
has 'what_ran.py' "$RF/report-standard.md" "report-standard: the build order names it"
exit "$fail"
