#!/usr/bin/env bash
# Where each AI agent identity came from (owner, 2026-12-05): a person, a product, a platform or unknown, decided only
# by a record and never by a name. People's names go in the appendix only. Run against the stand-in tenant.
set -uo pipefail
cd "$(dirname "$0")/.."
fail=0
python3 -I - "$PWD/support" "$PWD/tests/stand-in" <<'PY' || fail=1
import json, os, subprocess, sys, tempfile, time
TI, SI = sys.argv[1:3]
tmp = tempfile.mkdtemp()
portf, scen = tmp + "/port", tmp + "/scenario.json"
open(scen, "w").write("[]")
srv = subprocess.Popen([sys.executable, "-I", SI + "/server.py", portf, scen])
bad = False
def check(name, cond, detail=""):
    global bad
    print(("ok   " if cond else "FAIL ") + name + ("" if cond else f"\n     {str(detail)[-600:]}")); bad |= not cond
def run(rules, *args):
    open(scen, "w").write(json.dumps(rules))
    od = tempfile.mkdtemp(dir=tmp)
    env = dict(os.environ, PATH=SI + os.pathsep + os.environ["PATH"])
    p = subprocess.run([sys.executable, "-I", SI + "/run.py", port, f"{TI}/scripts/agent_origins.py", od, *args], capture_output=True, text=True, env=env, timeout=180)
    try:
        res = json.load(open(od + "/agent-origins.json"))
    except (OSError, ValueError):
        res = {}
    return p.returncode, p.stdout + p.stderr, res, od
def one(res, i):
    return next((x for x in res.get("identities") or [] if x["id"] == i), {})
try:
    for _ in range(100):
        if os.path.exists(portf) and open(portf).read().strip():
            break
        time.sleep(0.1)
    port = open(portf).read().strip()

    rc, out, res, od = run([])
    check("every read answers: exit 0, no traceback", rc == 0 and "Traceback" not in out, out)
    check("ten identities, each with one origin", res.get("summary", {}).get("by_origin") == {"person": 2, "product": 6, "platform": 1, "unknown": 1}, res.get("summary"))
    p = one(res, "ag-person")
    check("made by a person: the inventory names who, and it is not in a managed solution", p.get("origin") == "person" and p["person"]["id"] == "user-1" and "not part of a managed solution" in " ".join(p["evidence"]), p)
    check("the person's name is read once and kept with the identity", p.get("person", {}).get("name") == "Alex Example", p)
    q = one(res, "ag-prod-3")
    check("came with a product: the inventory says managed solution", q.get("origin") == "product" and q["person"] is None and "isManaged true" in " ".join(q["evidence"]), q)
    check("the platform that made it is named beside the origin", q.get("platform") == "Copilot Studio" and p.get("platform") == "Copilot Studio", q)
    check("how many share its name is given as a pattern", q.get("repeats") == 6 and p.get("repeats") == 1 and res["summary"]["names_shared_by_5_or_more"] == 1 and res["summary"]["identities_under_those_names"] == 6, res.get("summary"))
    f = one(res, "ag-foundry")
    check("made through a blueprint with no person on record: platform, with what would settle it", f.get("origin") == "platform" and "proj-AgentIdentityBlueprint" in f["platform"] and any("audit log has no" in s for s in f["settles"]), f)
    a = one(res, "ag-audit")
    check("the audit log names the person who added it", a.get("origin") == "person" and a["person"] == {"id": "user-2", "name": "Sam Example"}, a)
    n = one(res, "ag-none")
    check("nothing says: unknown, with both reads that would settle it", n.get("origin") == "unknown" and n["platform"] is None and len(n["settles"]) == 2 and "has no row for it" in n["settles"][0], n)
    check("the tenant id is never printed", "00000000-aaaa-4bbb-8ccc-00000000dddd" not in out, out)

    # a name is never a reason: with the inventory refused, the six repeated product names are NOT called a product
    rc, out, res, od = run([{"when": ["ResourceGraph", "copilotstudio"], "status": 403}])
    q = one(res, "ag-prod-3")
    check("inventory refused: the script stops and asks (exit 3) and names the read", rc == 3 and "FAILED: copilot_studio_inventory in Azure Resource Graph (HTTP 403)" in out, out)
    check("inventory refused: a repeated product name is not called a product", q.get("origin") == "platform" and res["summary"]["by_origin"]["product"] == 0, res.get("summary"))
    check("inventory refused: it says that read would settle it, and still shows the pattern", "the Copilot Studio inventory was not read" in q["settles"] and q["repeats"] == 6, q)
    check("inventory refused: the failed read is listed in the file", any(x["query"] == "copilot_studio_inventory" for x in res.get("failed_queries") or []), res.get("failed_queries"))

    rc, out, res, od = run([{"when": ["directoryAudits"], "status": 403}])
    a = one(res, "ag-audit")
    check("audit log refused: exit 3, and the identity it would have settled is platform, not person", rc == 3 and a.get("origin") == "platform" and "the directory audit log was not read" in a["settles"], a)

    rc, out, res, od = run([{"when": ["microsoft.graph.agentIdentity"], "status": 403}])
    check("agent identities refused: not assessed, never a zero", rc == 3 and isinstance(res.get("summary"), str) and "NOT ASSESSED" in res["summary"], res.get("summary"))

    rc, out, res, od = run([{"when": ["/users/user-1"], "status": 403}])
    p = one(res, "ag-person")
    check("a person's name not read: the origin and id stay, the name is not guessed, and the run says so", rc == 3 and p.get("origin") == "person" and p["person"] == {"id": "user-1", "name": None} and "person's name" in out, p)

    # names go in the appendix only
    rc, out, res, od = run([])
    proj = tempfile.mkdtemp(dir=tmp); os.makedirs(proj + "/data/raw/tenant-x")
    os.rename(od + "/agent-origins.json", proj + "/data/raw/tenant-x/agent-origins.json")
    open(proj + "/appendix.md", "w").write("| Frontline Bot | person | Alex Example |\n")
    open(proj + "/threat-model.md", "w").write("Two identities were made by a person.\n")
    def names():
        r = subprocess.run([sys.executable, "-I", f"{TI}/scripts/agent_origins.py", "--names-outside", proj], capture_output=True, text=True)
        return r.returncode, r.stdout + r.stderr
    rc, out = names(); check("names in the appendix only: passes", rc == 0, out)
    open(proj + "/threat-model.md", "a").write("Sam Example made one.\n")
    rc, out = names(); check("a person's name in another document is refused, and the document is named", rc == 1 and "FAIL threat-model.md names a person" in out and "Sam Example" not in out, out)
finally:
    srv.terminate()
sys.exit(bad)
PY
has() { if grep -qF -- "$1" "$2"; then echo "ok   $3"; else echo "FAIL $3"; fail=1; fi; }
S=commands/threats-it.md; R=support/references/ai-systems.md
has 'agent_origins.py' "$S" "the skill lists the script"
has '## 1a. Where each agent identity came from' "$R" "the reference has the trace"
has 'never on its name' "$R" "an origin never rests on a name"
has "A person's name goes in \`appendix.md\` only" "$R" "names go in the appendix only"
has 'agent_origins.py' support/templates/build.sh "the build checks no name is outside the appendix"
exit $fail
