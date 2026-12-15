#!/usr/bin/env bash
# The in-scope gate (owner, 2026-12-10): no asset or indicator counts in a finding, a headline, a VEX statement, an
# incident-response answer or a message unless it passed both checks with the evidence saved.
#   - in_scope.py classifies a stand-in ledger: a live host on an affected version with its service running is
#     CONFIRMED; a dead host, a stale host, an installed-not-running service, a failed connection, an attempted-only
#     connection and a parked indicator are not, and none may be counted;
#   - check_scope.py fails the build when a VEX statement, a headline figure, an IR answer, a message or a sentence
#     counts any of them, when the classified ledger or scope.md was edited by hand, and when there is no ledger;
#   - a destination state from anything but our DNS, our proxy or the feed's own tag is refused;
#   - the build runs both, and the command, the references, the README and the overview say so.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"; cd "$root"
TI="$root/support"
fail=0
t="$(mktemp -d)"; trap 'rm -rf "$t"' EXIT

python3 -I - "$TI" "$t" <<'PY' || fail=1
import copy, json, os, subprocess, sys
TI, T = sys.argv[1], sys.argv[2]
S = os.path.join(TI, "scripts")
sys.dont_write_bytecode = True
bad = 0
def check(name, ok):
    global bad
    print(("ok   " if ok else "FAIL ") + name)
    bad |= not ok

P = os.path.join(T, "proj")
for d in ("data/derived/ir", "data/derived/dm", "data/raw/tenant"):
    os.makedirs(os.path.join(P, d), exist_ok=True)
for r in ("devices", "software", "processes", "listening", "network", "dns", "feed", "arg", "directory", "vendor"):
    json.dump({"name": r, "result": []}, open(os.path.join(P, "data", "raw", "tenant", r + ".json"), "w"))
R = lambda r: f"data/raw/tenant/{r}.json"
AT = "2026-12-10T11:00:00Z"
def c(src, read, **kw):
    return dict(source=src, read=R(read), read_at=AT, **kw)
INV = c("Defender device inventory", "devices", record="dev")
VER = c("Defender software inventory", "software", value="4.8.4645", affected=True, how="software inventory")
SEEN = c("Defender DeviceInfo", "devices", last_seen="2026-12-10T08:00:00Z")
ON = c("Defender sensor health", "devices", state="on")
RUN = c("Defender DeviceProcessEvents", "processes", kind="process", state="running", at="2026-12-09T14:00:00Z", detail="w3wp.exe started")
def host(i, label, **over):
    it = {"id": f"dev-{i}", "label": label, "kind": "asset", "sets": ["hosts"], "inventory": INV, "version": VER,
          "seen": SEEN, "power": ON, "service": RUN}
    it.update(over)
    return {k: v for k, v in it.items() if v is not None}
def ind(i, label, conn, dest):
    return {"id": f"198.51.100.{i}", "label": label, "kind": "indicator", "sets": ["contacted"], "connection": conn, "destination": dest}
DONE = c("Defender DeviceNetworkEvents", "network", state="completed", at="2026-12-01T09:00:00Z", detail="ConnectionSuccess")
# identities, credentials and grants (owner, 2026-12-11): in a directory read, tied by a record, live at the read
ID_INV = c("Entra ID directory", "directory", record="obj")
TIE = c("the vendor's own list of affected credentials", "vendor", how="vendor record", value="listed", matches=True)
THEN = c("the vendor's breach notice", "vendor", at="2026-11-20T00:00:00Z", detail="in the exported data")
def ident(i, label, typ, st, **over):
    it = {"id": f"obj-{i}", "label": label, "kind": "identity", "type": typ, "sets": ["ids"], "inventory": ID_INV,
          "tie": TIE, "state": c("Entra ID directory", "directory", state=st)}
    it.update(over)
    return {k: v for k, v in it.items() if v is not None}
ACTIVE = c("our DNS server log", "dns", state="active", **{"from": "dns"})
L = {"as_of": "2026-12-10T12:00:00Z", "window": ["2026-11-10T00:00:00Z", "2026-12-10T12:00:00Z"], "last_seen_days": 7,
     "threat": {"product": "Stand-in web stack", "affected": "below 4.8.9300", "component": "application", "reach": "network"},
     "sets": {"hosts": "hosts on an affected build", "kernel": "machines on an affected kernel", "contacted": "indicators reached",
              "ids": "identities tied to the vendor"},
     "items": [
        host(1, "WEB-LIVE"),
        host(2, "WEB-DEAD", power=c("Azure Resource Graph", "arg", state="deallocated")),
        host(3, "WEB-STALE", seen=c("Defender DeviceInfo", "devices", last_seen="2026-11-20T08:00:00Z"), service=None),
        host(4, "WEB-INSTALLED", service=c("Defender DeviceProcessEvents", "processes", kind="process", state="installed only")),
        host(5, "WEB-NAMEONLY", version=c("host name", "devices", value="4.8", affected=True, how="name")),
        host(6, "WEB-NOINV", inventory={"status": "absent", "closes": "onboard it to Defender"}),
        host(7, "WEB-FIXED", version=c("Defender software inventory", "software", value="4.8.9300", affected=False, how="software inventory")),
        host(8, "LNX-KERNEL-ONLY", sets=["kernel"], component="kernel",
             version=c("Arc", "arg", value="5.15.0-1", affected=True, how="running kernel"),
             service=c("Arc", "arg", kind="running-kernel", state="running", at="2026-12-10T09:00:00Z")),
        host(9, "LNX-LISTENING", sets=["kernel"], component="kernel",
             version=c("Arc", "arg", value="5.15.0-1", affected=True, how="running kernel"),
             service=c("Defender DeviceNetworkEvents", "listening", kind="listening", state="listening", at="2026-12-10T09:00:00Z", detail="port 22")),
        ind(1, "IND-DONE", DONE, ACTIVE),
        ind(2, "IND-FAILED", c("Defender DeviceNetworkEvents", "network", state="failed", at="2026-12-01T09:00:00Z", detail="ConnectionFailed"), ACTIVE),
        ind(3, "IND-ATTEMPT", c("Defender DeviceNetworkEvents", "network", state="attempted", at="2026-12-01T09:00:00Z", detail="ConnectionRequest"), ACTIVE),
        ind(4, "IND-PARKED", DONE, c("the feed's own record", "feed", state="parked", **{"from": "feed"})),
        ind(5, "IND-NODEST", DONE, {"status": "not read", "closes": "our DNS server log for the window"}),
        ident(1, "ID-LIVE", "service principal", "valid"),
        ident(2, "ID-REVOKED", "credential", "revoked", exposed_then=THEN),
        ident(3, "ID-NOCRED", "service principal", "no credential", exposed_then=THEN),
        ident(4, "ID-DISABLED", "user", "disabled"),
        ident(5, "ID-STALE", "user", "enabled", state=dict(c("Entra ID directory", "directory", state="enabled"), read_at="2026-11-25T00:00:00Z")),
        ident(6, "ID-TAGGED", "service principal", "valid", tie=c("a tag on the app", "directory", how="tag", value="vendor-x", matches=True)),
        ident(7, "ID-NOTTIED", "service principal", "valid", tie=dict(TIE, matches=False)),
     ]}
want = {"WEB-LIVE": "CONFIRMED", "WEB-DEAD": "NOT IN SCOPE", "WEB-STALE": "LISTED, NOT CONFIRMED",
        "WEB-INSTALLED": "LISTED, NOT CONFIRMED", "WEB-NAMEONLY": "NOT ASSESSED", "WEB-NOINV": "NOT ASSESSED",
        "WEB-FIXED": "NOT IN SCOPE", "LNX-KERNEL-ONLY": "LISTED, NOT CONFIRMED", "LNX-LISTENING": "CONFIRMED",
        "IND-DONE": "CONFIRMED", "IND-FAILED": "LISTED, NOT CONFIRMED", "IND-ATTEMPT": "LISTED, NOT CONFIRMED",
        "IND-PARKED": "NOT IN SCOPE", "IND-NODEST": "NOT ASSESSED",
        "ID-LIVE": "CONFIRMED", "ID-REVOKED": "NOT IN SCOPE", "ID-NOCRED": "NOT IN SCOPE", "ID-DISABLED": "LISTED, NOT CONFIRMED",
        "ID-STALE": "LISTED, NOT CONFIRMED", "ID-TAGGED": "NOT ASSESSED", "ID-NOTTIED": "NOT IN SCOPE"}

def write(name, obj, sub="data/derived"):
    json.dump(obj, open(os.path.join(P, sub, name), "w"), indent=1)
def tool(script, *args):
    r = subprocess.run([sys.executable, "-I", os.path.join(S, script), P, *args], capture_output=True, text=True)
    return r.returncode, r.stdout + r.stderr

VEX = [{"id": "V01", "item": "x", "vulnerabilities": ["CVE-2026-0001"], "product": "Stand-in web stack", "status": "affected",
        "action_statement": "Update", "assets": ["dev-1"]},
       {"id": "V02", "item": "x", "vulnerabilities": ["CVE-2026-0001"], "product": "Stand-in kernel", "status": "affected",
        "action_statement": "Update", "assets": ["LNX-LISTENING"]},
       {"id": "V03", "item": "x", "vulnerabilities": ["CVE-2026-0001"], "product": "Not confirmed web hosts", "status": "under_investigation",
        "evidence": "e", "action_statement": "a", "owner": "o", "assets": ["dev-3", "dev-4", "dev-5"]}]
HEAD = [{"label": "Hosts on an affected build", "value": "1", "in_brief": True, "counts": {"set": "hosts", "class": "CONFIRMED"}},
        {"label": "Hosts listed, not confirmed", "value": "2", "in_brief": False, "counts": {"set": "hosts", "class": "LISTED, NOT CONFIRMED"}}]
Q2 = {"id": "Q2", "answer": "YES", "finding": "f", "assets": ["dev-1", "LNX-LISTENING"]}
Q9 = {"id": "Q9", "answer": "YES", "finding": "f", "indicators": ["198.51.100.1"]}
Q7 = {"id": "Q7", "answer": "YES", "finding": "f", "exposed_then": ["ID-REVOKED", "obj-3"]}
MSG = {"id": "m1", "text": "t", "raises": ["Q2"], "assets": ["WEB-LIVE"]}
BRIEF = ("# Brief\n\n1 host is affected and running the affected build. 2 hosts are listed, not confirmed. "
         "1 indicator was contacted. 0 servers are exposed to the internet. Of 7 hosts, none is fixed.\n")
def reset():
    for sub in ("data/derived/ir", "data/derived/dm"):  # what one case wrote is not left for the next
        for f in os.listdir(os.path.join(P, sub)):
            os.remove(os.path.join(P, sub, f))
    write("scope.json", L); write("vex.json", VEX); write("headline.json", HEAD)
    write("Q2.json", Q2, "data/derived/ir"); write("Q9.json", Q9, "data/derived/ir"); write("m1.json", MSG, "data/derived/dm")
    write("Q7.json", Q7, "data/derived/ir")
    open(os.path.join(P, "briefing.md"), "w").write(BRIEF)
    open(os.path.join(P, "technical.md"), "w").write("# Technical\n\nSee briefing.md.\n")
    return tool("in_scope.py")

rc, out = reset()
check(f"in_scope.py classifies the stand-in ledger (got {rc}: {out.strip()[:160]})", rc == 0)
got = {r["label"]: r["class"] for r in json.load(open(os.path.join(P, "data/derived/scope-classified.json")))["items"]}
for k, v in want.items():
    check(f"class of {k} is {v} (got {got.get(k)})", got.get(k) == v)
check("no revoked, credential-less, disabled, stale, tag-tied or untied identity is CONFIRMED",
      all(got[k] != "CONFIRMED" for k in ("ID-REVOKED", "ID-NOCRED", "ID-DISABLED", "ID-STALE", "ID-TAGGED", "ID-NOTTIED")))
check("none of the dead host, the installed-not-running service, the failed connection or the parked indicator is CONFIRMED",
      all(got[k] != "CONFIRMED" for k in ("WEB-DEAD", "WEB-INSTALLED", "IND-FAILED", "IND-PARKED")))
sets = json.load(open(os.path.join(P, "data/derived/scope-classified.json")))["sets"]
check(f"counts: hosts 1 CONFIRMED of 7, kernel 1 of 2, contacted 1 of 5 (got {[(k, v['CONFIRMED'], v['total']) for k, v in sets.items()]})",
      (sets["hosts"]["CONFIRMED"], sets["hosts"]["total"], sets["kernel"]["CONFIRMED"], sets["contacted"]["CONFIRMED"], sets["contacted"]["total"]) == (1, 7, 1, 1, 5))
check(f"identities: 1 CONFIRMED of 7, 2 exposed then (got {sets['ids']['CONFIRMED']}, {sets['ids']['total']}, {sets['ids'].get('exposed_then')})",
      (sets["ids"]["CONFIRMED"], sets["ids"]["total"], sets["ids"].get("exposed_then")) == (1, 7, 2))
md = open(os.path.join(P, "scope.md")).read()
check("scope.md: identities have their own table, and exposed then is stated and never counted",
      "| Identity | Id | Type | Directory | Tie to the threat |" in md and "never counted as live" in md
      and "Exposed then (not counted)" in md and "tie to the threat not read (only tag)" in md)
check("scope.md: every row carries its source and read time, and the kernel row why", "Defender DeviceInfo, read 2026-12-10" in md
      and "needs listening or ndr" in md and "installed is not running" in md)
check("scope.md names no saved read of the run", "data/raw" not in md and "data/derived" not in md)
check("scope.md says what closes each NOT ASSESSED", "## What closes each NOT ASSESSED" in md and "onboard it to Defender" in md)
rc, out = tool("check_local.py")
check(f"scope.md names no local file: check_local.py passes (got {rc}: {out.strip()[:200]})", rc == 0)
L3 = copy.deepcopy(L); L3["items"][0]["seen"] = dict(SEEN, source="devices.json"); write("scope.json", L3); tool("in_scope.py")
rc, out = tool("check_local.py")
check(f"a source that names a saved read of the run is caught in scope.md (got {rc})", rc == 1 and "scope.md" in out)
reset()
rc, out = tool("check_scope.py")
check(f"check_scope.py passes when every count holds to the ledger (got {rc}: {out.strip()[:300]})", rc == 0)

def refused(name, mutate, needle):
    reset()
    mutate()
    rc, out = tool("check_scope.py")
    check(f"{name} (got {rc}: {out.strip()[:220]})", rc == 1 and needle in out)

V = lambda ids: (lambda: write("vex.json", [dict(VEX[0], assets=ids)] + VEX[1:]))
refused("a dead host in an affected VEX statement is refused", V(["dev-2"]), "WEB-DEAD, which is NOT IN SCOPE")
refused("an installed-not-running service in an affected VEX statement is refused", V(["WEB-INSTALLED"]), "installed is not running")
refused("a stale host in an affected VEX statement is refused", V(["dev-3"]), "LISTED, NOT CONFIRMED")
refused("a host whose version came from its name is refused", V(["dev-5"]), "NOT ASSESSED")
refused("a kernel flaw reached over the network, running kernel only, is refused", V(["dev-8"]), "needs listening or ndr")
refused("an affected VEX statement with no asset is refused", V([]), "names no asset from the ledger")
refused("an asset not in the ledger is refused", V(["dev-99"]), "dev-99 is not in the ledger")
refused("a failed connection counted in an IR answer is refused",
        lambda: write("Q9.json", dict(Q9, indicators=["198.51.100.2"]), "data/derived/ir"), "IND-FAILED, which is LISTED, NOT CONFIRMED")
refused("a parked indicator counted in an IR answer is refused",
        lambda: write("Q9.json", dict(Q9, indicators=["198.51.100.4"]), "data/derived/ir"), "IND-PARKED, which is NOT IN SCOPE")
refused("an attempted-only connection counted in a message is refused",
        lambda: write("m1.json", dict(MSG, assets=[], indicators=["IND-ATTEMPT"]), "data/derived/dm"), "message m1: counts IND-ATTEMPT")
refused("a YES to a gated question with nothing listed is refused",
        lambda: write("Q2.json", {"id": "Q2", "answer": "YES", "finding": "f"}, "data/derived/ir"), "IR Q2: YES counts assets and lists none")
refused("a headline figure that is not the ledger's count is refused",
        lambda: write("headline.json", [dict(HEAD[0], value="7")] + HEAD[1:]), "is not the ledger's CONFIRMED count of hosts (1)")
refused("a headline figure counting another class must say so",
        lambda: write("headline.json", HEAD[:1] + [dict(HEAD[1], label="Hosts at risk")]), "counts LISTED, NOT CONFIRMED items")
refused("a headline figure counting affected hosts with no counts is refused",
        lambda: write("headline.json", HEAD + [{"label": "Hosts affected", "value": "7", "in_brief": True}]), "give it counts from the ledger")
refused("a sentence that counts listed hosts as affected is refused",
        lambda: open(os.path.join(P, "briefing.md"), "a").write("\n7 servers are affected.\n"), "counts '7 servers' as 'affected'")
refused("a sentence counting the parked and failed indicators as contacted is refused",
        lambda: open(os.path.join(P, "technical.md"), "a").write("\n3 indicators were contacted by our devices.\n"), "counts '3 indicators'")
refused("a revoked credential in an affected VEX statement is refused",
        lambda: write("vex.json", VEX + [dict(VEX[0], id="V04", assets=[], identities=["obj-2"])]), "ID-REVOKED, which is NOT IN SCOPE")
refused("a disabled account counted in a gated IR YES is refused",
        lambda: write("Q4.json", {"id": "Q4", "answer": "YES", "finding": "f", "identities": ["ID-DISABLED"]}, "data/derived/ir"),
        "ID-DISABLED, which is LISTED, NOT CONFIRMED")
refused("an identity stated as exposed then without the evidence is refused",
        lambda: write("Q7.json", dict(Q7, exposed_then=["ID-LIVE"]), "data/derived/ir"), "holds no exposed_then evidence")
refused("a YES that secrets were exposed with nothing listed is refused",
        lambda: write("Q7.json", {"id": "Q7", "answer": "YES", "finding": "f"}, "data/derived/ir"), "YES states exposure and lists nothing")
refused("a message that counts an identity tied only by a tag is refused",
        lambda: write("m1.json", dict(MSG, identities=["ID-TAGGED"]), "data/derived/dm"), "ID-TAGGED, which is NOT ASSESSED")
refused("a sentence that counts accounts as affected is refused",
        lambda: open(os.path.join(P, "briefing.md"), "a").write("\n6 accounts are affected.\n"), "counts '6 accounts'")
refused("a sentence that counts more credentials as exposed than the ledger holds is refused",
        lambda: open(os.path.join(P, "briefing.md"), "a").write("\n5 credentials were exposed.\n"), "counts '5 credentials'")
reset()
open(os.path.join(P, "briefing.md"), "a").write("\n2 credentials were exposed inside the window, and neither is live now.\n")
rc, out = tool("check_scope.py")
check(f"a sentence stating the exposed-then count passes (got {rc}: {out.strip()[:200]})", rc == 0)
refused("the exposed-then count is not a count of credentials compromised",
        lambda: open(os.path.join(P, "briefing.md"), "a").write("\n2 credentials were compromised.\n"), "counts '2 credentials'")
refused("nor of credentials exposed and compromised",
        lambda: open(os.path.join(P, "briefing.md"), "a").write("\n2 credentials were exposed and compromised.\n"), "counts '2 credentials'")
reset()
open(os.path.join(P, "briefing.md"), "a").write("\n3 machines may be affected: they are listed, not confirmed.\n")
rc, out = tool("check_scope.py")
check(f"a sentence that names the class it counts passes (got {rc}: {out.strip()[:200]})", rc == 0)

def hand(fn, needle, name):
    reset()
    fn()
    rc, out = tool("check_scope.py")
    check(f"{name} (got {rc})", rc == 1 and needle in out)
def edit_classified():
    p = os.path.join(P, "data/derived/scope-classified.json"); d = json.load(open(p))
    for r in d["items"]:
        if r["label"] == "WEB-DEAD":
            r["class"] = "CONFIRMED"
    json.dump(d, open(p, "w"))
hand(edit_classified, "is not what in_scope.py works out", "a hand edit of the classified ledger is refused")
hand(lambda: open(os.path.join(P, "scope.md"), "a").write("\nedited\n"), "scope.md is not what in_scope.py writes", "a hand edit of scope.md is refused")

def ledger_fault(name, mutate, needle):
    reset()
    L2 = copy.deepcopy(L); mutate(L2); write("scope.json", L2)
    rc, out = tool("in_scope.py")
    check(f"{name} (got {rc}: {out.strip()[:200]})", rc == 1 and needle in out and not os.path.exists(os.path.join(P, "scope.md")))
def probe(L2):
    L2["items"][9]["destination"] = c("a lookup of the address", "dns", state="active", **{"from": "probe"})
ledger_fault("a destination state learned by probing is refused, and nothing is written", probe, "passive sources only")
ledger_fault("a last-seen window longer than 7 days is refused, reason or not",
             lambda L2: L2.update(last_seen_days=30, last_seen_why="x"), "only a shorter window may be")
ledger_fault("a shorter last-seen window needs its reason", lambda L2: L2.update(last_seen_days=5), "give last_seen_why")
def missing(L2):
    L2["items"][0]["inventory"] = dict(INV, read="data/raw/tenant/nowhere.json")
ledger_fault("a check whose saved read is not on disk is refused", missing, "is not a saved read under data/")
def unclosed(L2):
    L2["items"][0]["version"] = {"status": "not read"}
ledger_fault("a check not read must say what closes it", unclosed, "say what closes it")
def it_(L2, label):
    return next(i for i in L2["items"] if i["label"] == label)
ledger_fault("a system's own status stored as a check's status is refused, by name",
             lambda L2: it_(L2, "WEB-LIVE")["power"].update(status="Connected"), "'status' is the gate's marker")
ledger_fault("decommissioned in the inventory needs its evidence",
             lambda L2: it_(L2, "WEB-DEAD").update(inventory={"status": "decommissioned"}), "inventory needs source")
ledger_fault("a service principal is valid or not, never only enabled",
             lambda L2: it_(L2, "ID-LIVE")["state"].update(state="enabled"), "signs in with its own secret or certificate")
ledger_fault("exposed then outside the window is refused",
             lambda L2: it_(L2, "ID-REVOKED").update(exposed_then=dict(THEN, at="2026-10-01T00:00:00Z")), "is outside the window")
ledger_fault("exposed then on a machine is refused",
             lambda L2: it_(L2, "WEB-LIVE").update(exposed_then=THEN), "exposed_then is for identities")

# ---- the independent review (2026-12-11): each way a count got past the gate, or a legitimate one was refused ----
def doc(name, text, needle=None, docname="briefing.md"):
    reset()
    open(os.path.join(P, docname), "a").write("\n" + text + "\n")
    rc, out = tool("check_scope.py")
    if needle is None:
        check(f"passes: {name} (got {rc}: {out.strip()[:200]})", rc == 0)
    else:
        check(f"refused: {name} (got {rc}: {out.strip()[:200]})", rc == 1 and needle in out)
    if docname != "briefing.md":
        os.remove(os.path.join(P, docname))
doc("a count in bold", "**7** hosts are affected.", "of 7")
doc("a count in code", "`7` hosts are affected.", "of 7")
doc("a count with a plus", "7+ hosts are affected.", "of 7")
doc("a count in words", "Seven hosts are affected.", "of 7")
doc("a count after its noun", "Hosts affected: 7.", "of 7")
doc("a count in a table row", "| Set | Count |\n|---|---|\n| Affected hosts | 7 |", "of 7")
doc("a count across a wrapped line", "We found that 7 IIS servers\nare affected by the flaw.", "of 7")
doc("exploited", "7 hosts were exploited.", "of 7")
doc("impacted", "7 servers are impacted.", "of 7")
doc("leaked keys", "5 keys were leaked.", "of 5")
doc("compromised users", "4 users were compromised.", "of 4")
doc("affected assets", "7 assets are affected.", "of 7")
doc("a number held to its own kind: 3 is the identities' NOT IN SCOPE count, not the hosts'",
    "3 hosts may be affected: they are not in scope.", "of 3")
doc("the same number for the kind it counts", "3 accounts may be affected: they are not in scope.")
doc("a denominator with no numerator", "All of 7 hosts are affected.", "of 7")
doc("a denominator with its numerator", "Of the 7 hosts we read, 1 is affected.")
doc("a class word in another clause", "3 machines are affected; the rest are listed, not confirmed.", "of 3")
doc("a class word in the same clause", "3 machines may be affected: they are listed, not confirmed.")
doc("labels that are not live called affected", "WEB-DEAD and WEB-STALE are affected.", "calls WEB-DEAD 'affected'")
doc("a live label called affected", "WEB-LIVE is affected.")
doc("a product number is part of its name", "Windows 11 devices are affected; 1 host is confirmed.")
doc("a contraction is a negation", "3 hosts aren't affected.")
doc("a table of classes holds each column to its class",
    "| Set | CONFIRMED | NOT ASSESSED |\n|---|---|---|\n| Affected hosts | 7 | 2 |", "under 'CONFIRMED'")
doc("a table of classes with the ledger's counts", "| Set | CONFIRMED | NOT ASSESSED |\n|---|---|---|\n| Affected hosts | 1 | 2 |")
doc("a threat-model document is read too", "7 servers are affected.", "threats-and-verdicts.md", docname="threats-and-verdicts.md")
doc("the vendor assessment's own incidents are not ours", "The vendor reported that 7 servers were compromised.", docname="tpra.md")
refused("a host listed under the older name in an affected statement is checked too",
        lambda: write("vex.json", [dict(VEX[0], assets=["dev-1"], hosts=["dev-2"])] + VEX[1:]), "WEB-DEAD, which is NOT IN SCOPE")
refused("a statement's text is read like a document's",
        lambda: write("vex.json", [dict(VEX[0], action_statement="Patch the 7 affected IIS servers")] + VEX[1:]), "VEX V01 action_statement")
def extra():
    write("ir-head.json", {"extra": [{"id": "Q17", "key": "x-hosts", "gate": "asset"}]})
    write("Q17.json", {"id": "Q17", "answer": "YES", "finding": "f"}, "data/derived/ir")
refused("an extra question with a gate is gated", extra, "IR Q17: YES counts assets and lists none")
os.remove(os.path.join(P, "data/derived/ir-head.json"))
refused("every list a YES carries is checked, not only the gate's",
        lambda: write("Q3.json", {"id": "Q3", "answer": "YES", "finding": "f", "assets": ["dev-1"], "indicators": ["IND-FAILED"]},
                      "data/derived/ir"), "IND-FAILED, which is LISTED")
refused("a YES that secrets were used lists what was exposed then",
        lambda: write("Q8.json", {"id": "Q8", "answer": "YES", "finding": "f", "identities": ["ID-DISABLED"]}, "data/derived/ir"),
        "IR Q8: YES states exposure and lists nothing")
refused("an item listed twice is refused",
        lambda: write("Q2.json", dict(Q2, assets=["dev-1", "dev-1"]), "data/derived/ir"), "dev-1 is listed twice")
# ---- the second review round (2026-12-11) ----
doc("a count cut from its verb by a dash", "We found 7 IIS hosts — all of them affected.", "of 7")
doc("a count cut from its verb by a semicolon", "We read 7 more IIS hosts; all are affected.", "of 7")
doc("a column whose header counts affected hosts, beside a class column",
    "| Product | Affected hosts | CONFIRMED |\n|---|---|---|\n| IIS | 30 | 1 |", "of 30")
doc("a column whose header counts affected hosts", "| Product | Affected hosts |\n|---|---|\n| IIS | 7 |", "of 7")
doc("a numerator with no noun", "Of 7 IIS hosts, 1 is confirmed, and 5 are affected.", "of 5")
doc("a capitalised word that is not a product", "Yesterday 7 hosts were exploited.", "of 7")
doc("a source named before the count", "Per Defender 7 hosts are affected.", "of 7")
doc("affects as a verb", "The flaw affects 7 hosts.", "of 7")
doc("infected", "7 hosts were infected.", "of 7")
doc("the rest after a comma", "3 machines are affected, and the rest are listed, not confirmed.", "of 3")
doc("the threat in the world", "The campaign compromised 400 servers worldwide.")
doc("what the vendor said about its customers", "The vendor said 4,000 customer credentials were exposed across its customers.")
doc("an attacker's hypothetical", "An attacker who compromised 5 accounts could reach 3 apps.")
doc("a port column is not a count", "| Host | Role | Port | Status |\n|---|---|---|---|\n| WEB-LIVE | web server | 443 | affected |")
doc("a label in a table row is still read", "| Host | Role | Port | Status |\n|---|---|---|---|\n| WEB-DEAD | web server | 443 | affected |",
    "calls WEB-DEAD 'affected'")
doc("projects that use the affected app count no app", "2 of 12 projects use the affected app.")
doc("a live label beside another that is not, after unlike", "WEB-LIVE is affected, unlike WEB-DEAD, which was last seen in November.")
doc("an unpublished note is not a published document", "30 hosts affected, 23 confirmed.", docname="handoff.md")
def extras(gates):
    def f():
        write("ir-head.json", {"extra": [dict({"id": q}, **({"gate": g} if g else {})) for q, g in gates]})
    return f
reset(); extras([("Q17", "asset"), ("Q18", None)])()
write("Q18.json", {"id": "Q18", "answer": "YES", "finding": "f"}, "data/derived/ir")
rc, out = tool("check_scope.py")
check(f"an extra question with no gate is not gated by another's (got {rc}: {out.strip()[:200]})", rc == 0)
reset(); extras([("Q17", "indicator"), ("Q18", "asset")])()
write("Q17.json", {"id": "Q17", "answer": "YES", "finding": "f", "indicators": ["198.51.100.1"]}, "data/derived/ir")
rc, out = tool("check_scope.py")
check(f"each extra question keeps its own gate (got {rc}: {out.strip()[:200]})", rc == 0)
os.remove(os.path.join(P, "data/derived/ir-head.json"))
refused("one item listed by its id and its label is listed twice",
        lambda: write("vex.json", [dict(VEX[0], assets=["dev-1", "WEB-LIVE"])] + VEX[1:]), "the same item, listed twice")
refused("an answer's hosts are read like its assets",
        lambda: write("Q2.json", dict(Q2, hosts=["WEB-DEAD"]), "data/derived/ir"), "WEB-DEAD, which is NOT IN SCOPE")
def classed(mutate, label):
    reset()
    L2 = copy.deepcopy(L); mutate(L2); write("scope.json", L2)
    rc, out = tool("in_scope.py")
    if rc:
        return "FAULT: " + out
    return {r["label"]: r["class"] for r in json.load(open(os.path.join(P, "data/derived/scope-classified.json")))["items"]}.get(label)
got = classed(lambda L2: it_(L2, "WEB-LIVE").update(component="client", service=dict(RUN, kind="service")), "WEB-LIVE")
check(f"client software counts only once the program started (got {got})", got == "LISTED, NOT CONFIRMED")
ledger_fault("a threat reach written another way is refused", lambda L2: L2["threat"].update(reach="Network"), "threat reach Network")
ledger_fault("a component written another way is refused", lambda L2: it_(L2, "LNX-KERNEL-ONLY").update(component="Kernel"), "component Kernel")
ledger_fault("an item may not widen what counts as running",
             lambda L2: it_(L2, "LNX-KERNEL-ONLY").update(reach="local"), "never widen it")
ledger_fault("a service shown running needs the time it ran",
             lambda L2: it_(L2, "WEB-LIVE")["service"].pop("at"), "needs the time it was seen so")
ledger_fault("a time that is not a time is a fault, not a crash",
             lambda L2: it_(L2, "WEB-LIVE")["service"].update(at="12/09/2026 2:00 PM"), "needs the time it was seen so")
ledger_fault("a read after the run's read time is refused",
             lambda L2: it_(L2, "WEB-LIVE")["seen"].update(read_at="2027-01-20T00:00:00Z"), "after the run's read time")
ledger_fault("a last seen after its own read is refused",
             lambda L2: it_(L2, "WEB-LIVE")["seen"].update(last_seen="2027-06-01T00:00:00Z"), "is after its read")
ledger_fault("an identity names its type", lambda L2: it_(L2, "ID-LIVE").pop("type"), "type None is not one of")
ledger_fault("a window of dates alone is refused", lambda L2: L2.update(window=["2026-11-10", "2026-12-10"]), "a date alone")

# ---- code (owner, 2026-12-15): a lockfile at the default branch head, read within 7 days, is affected in code ----------
GH = c("GitHub: the repository read", "software", record="org/app@abc1234")
LOCK = c("GitHub: the lockfile at the head of main", "software", value="vite 6.4.5", affected=True, how="lockfile", ref="main@abc1234")
def repo(i, label, **over):
    it = {"id": f"https://github.com/org/app{i}", "label": label, "kind": "asset", "component": "code", "sets": ["repos"],
          "inventory": GH, "version": LOCK, "seen": {"status": "not read", "closes": "where it is checked out"},
          "service": {"status": "not read", "closes": "where it runs"}}
    it.update(over)
    return {k: v for k, v in it.items() if v is not None}
def with_code(L2):
    L2["sets"]["repos"] = "repositories whose lockfile holds an affected release"
    L2["items"] += [repo(1, "REPO-AFFECTED"), repo(2, "REPO-FIXED", version=dict(LOCK, value="vite 6.4.6", affected=False)),
                    repo(3, "REPO-STALE", version=dict(LOCK, read_at="2026-11-20T00:00:00Z")),
                    repo(4, "REPO-NOLOCK", version={"status": "not read", "closes": "the owner commits a lockfile"}),
                    repo(5, "REPO-ARCHIVED", inventory=dict(GH, archived=True))]
for label, want_cls in (("REPO-AFFECTED", "CONFIRMED"), ("REPO-FIXED", "NOT IN SCOPE"), ("REPO-STALE", "LISTED, NOT CONFIRMED"),
                        ("REPO-NOLOCK", "NOT ASSESSED"), ("REPO-ARCHIVED", "LISTED, NOT CONFIRMED")):
    got = classed(with_code, label)
    check(f"code: {label} is {want_cls} (got {got})", got == want_cls)
reset(); L3 = copy.deepcopy(L); with_code(L3); write("scope.json", L3); tool("in_scope.py")
rows = {r["label"]: r for r in json.load(open(os.path.join(P, "data/derived/scope-classified.json")))["items"]}
sm = open(os.path.join(P, "scope.md")).read()
check("code: its rows are kind code, said to be affected in code and not shown running, apart from running assets",
      rows["REPO-AFFECTED"]["kind"] == "code" and "affected in code, not shown running" in rows["REPO-AFFECTED"]["why"][0]
      and "| Code | Repository | Lockfile | Why |" in sm and "never called exposed" in sm)
def code_doc(name, text, needle=None):
    write("scope.json", L3); tool("in_scope.py")
    open(os.path.join(P, "briefing.md"), "w").write(BRIEF + "\n" + text + "\n")
    rc, out = tool("check_scope.py")
    if needle is None:
        check(f"code passes: {name} (got {rc}: {out.strip()[:200]})", rc == 0)
    else:
        check(f"code refused: {name} (got {rc}: {out.strip()[:200]})", rc == 1 and needle in out)
code_doc("1 repository affected in code", "1 repository is affected: its lockfile holds an affected vite.")
code_doc("2 repositories affected, when 1 is CONFIRMED", "2 repositories are affected.", "of 2")
code_doc("a repository called exposed", "1 repository is exposed.", "affected in code, never exposed")
code_doc("the repository count is not the hosts' count", "1 host is affected. 1 repository is affected.")
code_doc("repositories where the classifier looked are not a clear-text count",
         "The 67 committed files in 15 repositories were read through the classifier too: 0 readable in clear text.")
ledger_fault("code: a set that mixes code with running assets is refused",
             lambda L2: (with_code(L2), it_(L2, "REPO-AFFECTED").update(sets=["hosts"])), "mixes code items")
ledger_fault("code: a code item's version is read from its lockfile",
             lambda L2: (with_code(L2), it_(L2, "REPO-AFFECTED").update(version=dict(LOCK, how="package list"))), "how: lockfile")

reset()
for f in ("scope.json", "scope-classified.json"):
    os.remove(os.path.join(P, "data/derived", f))
os.remove(os.path.join(P, "scope.md"))
rc, out = tool("check_scope.py")
check(f"no ledger: an affected VEX statement, a gated YES and a counted sentence fail (got {rc})",
      rc == 1 and "counted items lack gate evidence" in out and "VEX V01" in out and "IR Q2" in out)
for f in ("vex.json", "headline.json", "ir/Q2.json", "ir/Q9.json", "ir/Q7.json", "dm/m1.json"):
    os.remove(os.path.join(P, "data/derived", f))
open(os.path.join(P, "briefing.md"), "w").write("# Brief\n\nNothing here counts a host.\n")
rc, out = tool("check_scope.py")
check(f"no ledger and nothing counted passes (got {rc}: {out.strip()[:120]})", rc == 0)
sys.exit(bad)
PY

# ---- the gate is wired in and written down where the run and the reader look -------------------------------------
C=commands/threats-it.md
chk() { if grep -qF -- "$2" "$1"; then echo "ok   $3"; else echo "FAIL $3"; fail=1; fi; }
chk "$TI/templates/build.sh" 'in_scope.py' "the build classifies the ledger"
chk "$TI/templates/build.sh" 'check_scope.py' "the build holds every count to the ledger"
chk "$TI/templates/build.sh" ' scope ' "the build renders dist/scope.pdf"
if awk '/check_scope.py/{c=NR} /openvex.py/{o=NR} END{exit !(c && o && c < o)}' "$TI/templates/build.sh"; then
  echo "ok   the build writes dist/openvex.json only after the scope check passed"
else echo "FAIL the build writes dist/openvex.json before the scope check"; fail=1; fi
chk "$TI/references/fact-check.md" '17. The in-scope gate' "the fact-check reads the ledger"
chk "$TI/references/in-scope.md" '"kind": "identity"' "the gate reference shows an identity in the ledger"
chk "$TI/references/in-scope.md" 'exposed_then' "the gate reference says what exposed then is"
chk "$TI/references/ir-questions.json" '"key": "secrets-exposed", "gate": "exposed"' "a YES to secrets exposed lists what was exposed then"
chk "$TI/references/vex.md" 'references/in-scope.md' "the VEX reference points at the gate"
chk "$TI/references/ir.md" 'references/in-scope.md' "the IR reference points at the gate"
chk "$TI/references/dm.md" 'references/in-scope.md' "the DM reference points at the gate"
chk "$TI/references/report-standard.md" 'references/in-scope.md' "the report standard points at the gate"
chk "$C" '**5f — The in-scope gate.**' "phase 5f is in the command"
for doc in README.md docs/overview.md "$C"; do
  chk "$doc" '**Only what is live and in scope counts.**' "$doc says only CONFIRMED items count"
done
exit $fail
