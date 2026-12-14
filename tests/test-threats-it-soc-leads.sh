#!/usr/bin/env bash
# Related alerts are one lead, and every blind stage gets a draft (1.23.0, owner, 2026-12-14):
#   - alert_groups.py groups the alerts and incidents already read by a shared account, device or host, file hash, IP
#     address or app id; each group is one lead under Q16 and one flag message, never one per alert; time to triage is
#     measured where the records keep it and "not measured", with the access that closes it, where they do not;
#   - detection_build.py writes a draft for each stage no live rule covers, keyed on behaviour, and check_detections.py
#     fails the build on a draft without "NOT TESTED; never deployed by the skill" or one called live or deployed.
# Offline, against fixtures: no tenant, nothing changed anywhere. Part 1 and 2: the scripts. Part 3: the rules are written down.
set -euo pipefail
cd "$(dirname "$0")/.."
fail=0
T=support
proj="$(mktemp -d)"; trap 'rm -rf "$proj"' EXIT
python3 -I - "$PWD/$T/scripts" "$PWD/$T/references/ir-questions.json" "$proj" <<'PY' || fail=1
import copy, json, os, shutil, subprocess, sys
scripts, qfile, proj = sys.argv[1:]
QS = [q["id"] for q in json.load(open(qfile))["questions"]]
OID = "3f2a9c1e-0b7d-4e55-9a61-2c8d4f0e7b13"
DEV = "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678"
OWNER = "9999aaaa-0000-0000-0000-000000000001"
bad = 0


def say(name, ok, out=""):
    global bad
    print(("ok  " if ok else "BAD ") + name + ("" if ok else f"\n     {str(out).strip()[:700]}"))
    bad += not ok


def rec(rows, query, status=200):
    return {"name": "r", "kind": "log_analytics", "request": {"workspace": "ws1", "query": query},
            "run_at": "2026-12-09T00:00:00+00:00", "http_status": status, "result": rows}


# A spray from one address, an odd sign-in on one account, a new process on the same account's server: one group.
# An unrelated incident on its own address: a group of one. Incident 77436 was taken after 42 minutes.
INC = [
    {"TimeGenerated": "2026-12-01T10:00:00Z", "IncidentNumber": 77435, "Title": "Odd sign-in", "Severity": "Medium", "Status": "New",
     "Owner": {"objectId": None}, "CreatedTime": "2026-12-01T10:00:00Z", "AlertIds": json.dumps(["al-1"])},
    {"TimeGenerated": "2026-12-01T09:00:00Z", "IncidentNumber": 77436, "Title": "New process", "Severity": "High", "Status": "New",
     "Owner": {}, "CreatedTime": "2026-12-01T09:00:00Z", "AlertIds": ["al-2"]},
    {"TimeGenerated": "2026-12-01T09:42:00.1234567Z", "IncidentNumber": 77436, "Title": "New process", "Severity": "High", "Status": "Active",
     "Owner": {"objectId": OWNER, "assignedTo": "Pat Example", "email": "pat.example@corp.example"}, "CreatedTime": "2026-12-01T09:00:00Z",
     "AlertIds": ["al-2"]},
    {"TimeGenerated": "2026-11-20T08:00:00Z", "IncidentNumber": 70001, "Title": "Unrelated", "Severity": "Low", "Status": "New",
     "Owner": {}, "CreatedTime": "2026-11-20T08:00:00Z", "AlertIds": ["al-9"]}]
ALERTS = [
    {"TimeGenerated": "2026-12-01T10:00:00Z", "SystemAlertId": "al-1", "AlertName": "Odd sign-in", "Status": "New",
     "Entities": json.dumps([{"$id": "2", "Type": "account", "AadUserId": OID, "Name": "pat"}, {"$id": "3", "Type": "ip", "Address": "203.0.113.7"}])},
    {"TimeGenerated": "2026-12-01T09:00:00Z", "SystemAlertId": "al-2", "AlertName": "New process", "Status": "New",
     "Entities": json.dumps([{"$id": "2", "Type": "host", "HostName": "SRV01", "MdatpDeviceId": DEV}, {"$id": "3", "Type": "account", "AadUserId": OID}])},
    {"TimeGenerated": "2026-12-02T09:00:00Z", "SystemAlertId": "al-3", "AlertName": "Password spray", "Status": "New",
     "Entities": json.dumps([{"$id": "2", "Type": "ip", "Address": "203.0.113.7"}])},
    {"TimeGenerated": "2026-11-20T08:00:00Z", "SystemAlertId": "al-9", "AlertName": "Unrelated", "Status": "New",
     "Entities": json.dumps([{"$id": "2", "Type": "ip", "Address": "198.51.100.1"}])}]
GRAPH = {"name": "g", "kind": "graph", "request": "GET https://graph.microsoft.com/v1.0/security/alerts_v2", "run_at": "x",
         "http_status": 200, "result": {"value": [
             {"id": "da-1", "title": "Odd app sign-in", "severity": "medium", "status": "new", "createdDateTime": "2026-12-01T11:00:00Z",
              "classification": None, "incidentId": "", "assignedTo": "pat.example@corp.example", "alertWebUrl": "https://security.microsoft.com/x",
              "evidence": [{"@odata.type": "#microsoft.graph.security.userEvidence", "userAccount": {"azureAdUserId": OID}},
                           {"@odata.type": "#microsoft.graph.security.oauthApplicationEvidence", "appId": "11112222-3333-4444-5555-666677778888"}]}]}}
NP = {"answer": "NOT PROVEN", "finding": "Not settled.", "why": "No log.", "value": "Settles it.", "means": "m", "matters": "m",
      "needs": [{"access": "a log", "grants": "its owner", "blocked": "rights", "why_not_us": "The reader lacks the right."}]}
Q16 = {"answer": "YES", "finding": "Incident 77435 is New.", "means": "m", "matters": "m", "validate": ["Open it."],
       "proof": [{"kind": "query", "result": "data/raw/r/inc.json", "where": "ws1", "shows": "The incidents."}]}
IRHEAD = {"subject": "Example", "as_of": "2026-12-09", "window": ["2026-11-20", "2026-12-02"], "companion": "technical.md",
          "appendix": "appendix.md", "scope": "One workspace.", "brief": {"cover": ["A thing happened."]}}
COV = {"since": "2026-11-09", "workspaces": {"ws1": {"ingested": ["SigninLogs", "AuditLogs"], "rules_total": 3},
                                             "ws2": {"ingested": "NOT ASSESSED"}}}
LABEL = "NOT TESTED; never deployed by the skill"
STAGES = [{"chain": "Chain A", "stage": 1, "behaviour": "Sign-in from a new country", "technique": "T1078", "state": "live"},
          {"chain": "Chain A", "stage": 2, "behaviour": "A new secret added to an app", "technique": "T1098.001", "state": "blind"}]
DRAFT = {"id": "a2-new-app-secret", "chain": "Chain A", "stage": 2, "technique": "T1098.001",
         "behaviour": "A credential added to an app or service principal by anyone but its pipeline", "table": "AuditLogs",
         "query": "AuditLogs\n| where OperationName in (\"Add service principal credentials\", \"Update application – Certificates and secrets management\")\n"
                  "| extend Actor = tostring(InitiatedBy.user.id)\n| where isnotempty(Actor)",
         "label": LABEL}


def w(root, rel, obj):
    p = os.path.join(root, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8") as f:
        f.write(obj if isinstance(obj, str) else json.dumps(obj, indent=1))


def make(name, reads=("inc", "al"), head_extra=None, ans=None, drafts=(DRAFT,), stages=STAGES, dets=True, dm=None):
    root = os.path.join(proj, name)
    shutil.rmtree(root, ignore_errors=True)
    w(root, "technical.md", "# Technical\n\nThe window opens 2026-11-20 and closes 2026-12-02.\n")
    w(root, "appendix.md", "# Appendix\n")
    w(root, "data/raw/r/inc.json", rec(INC, "SecurityIncident | where CreatedTime >= datetime(2026-11-20)"))
    w(root, "data/raw/r/al.json", rec(ALERTS, "SecurityAlert | where TimeGenerated >= datetime(2026-11-20)"))
    w(root, "data/raw/r/graph.json", GRAPH)
    w(root, "data/raw/r/denied.json", rec({"error": "denied"}, "SecurityIncident | take 1", 403))
    if reads is not None:
        w(root, "data/derived/alert-groups-head.json", dict({"reads": [f"data/raw/r/{r}.json" for r in reads]}, **(head_extra or {})))
    w(root, "data/derived/ir-head.json", IRHEAD)
    a = {q: dict(NP, id=q) for q in QS}
    a["Q16"] = dict(Q16, id="Q16")
    for q, x in (ans or {}).items():
        a[q] = dict(x, id=q)
    for q, x in a.items():
        w(root, f"data/derived/ir/{q}.json", x)
    if dets:
        w(root, "data/raw/t/sentinel-coverage.json", COV)
        w(root, "data/derived/detections-head.json", {"coverage": "data/raw/t/sentinel-coverage.json", "stages": stages})
        for d in drafts:
            w(root, f"data/derived/detections/{d['id']}.json", d)
    if dm is not None:
        w(root, "data/derived/dm-head.json", {"title": "Example", "subject": "the example review", "channel": "the CSIRT channel",
                                              "as_of": "2026-12-09"})
        for m in dm:
            w(root, f"data/derived/dm/{m['id']}.json", m)
    return root


def run(root, *steps):
    out, rc = "", 0
    for s in steps:
        r = subprocess.run([sys.executable, "-I", os.path.join(scripts, s), root], capture_output=True, text=True)
        out += r.stdout + r.stderr
        if r.returncode:
            return r.returncode, out
    return rc, out


BUILD = ("alert_groups.py", "detection_build.py", "ir_build.py")
CHECK = ("check_ir.py", "check_detections.py")

# --- Part 1: related alerts, grouped ------------------------------------------------------------------------------
root = make("p")
rc, out = run(root, *BUILD, *CHECK)
say("a grouped, drafted project builds and passes check_ir and check_detections", rc == 0, out)
ag = json.load(open(os.path.join(root, "data/derived/alert-groups.json")))
g = {x["id"]: x for x in ag["groups"]}
say("the spray, the odd sign-in and the new process on one account are one group",
    [i["id"] for i in g["G1"]["items"]] == ["incident 77436", "incident 77435", "alert al-3"], g.get("G1"))
say("what they share is the account and the address, by id",
    {(s["type"], s["value"]) for s in g["G1"]["shared"]} == {("account", OID), ("ip", "203.0.113.7")}, g["G1"]["shared"])
say("an alert inside an incident counts with the incident, not on its own",
    not any(i["id"] in ("alert al-1", "alert al-2", "alert al-9") for x in ag["groups"] for i in x["items"]), ag)
say("the unrelated incident is a group of its own", [i["id"] for i in g["G2"]["items"]] == ["incident 70001"], g.get("G2"))
say("time to triage: 42 minutes from creation to the first owner or status change",
    g["G1"]["items"][0]["minutes"] == 42 and g["G1"]["triage"]["median_minutes"] == 42, g["G1"]["items"][0])
say("open and untriaged are counted per group", (g["G1"]["untriaged"], g["G2"]["untriaged"], ag["totals"]["untriaged_groups"]) == (2, 1, 2), ag["totals"])
blob = open(os.path.join(root, "data/derived/alert-groups.json")).read() + open(os.path.join(root, "ir.md")).read() + \
    open(os.path.join(root, "technical.md")).read()
say("no owner's name or address is kept: object ids only", "Pat Example" not in blob and "pat.example" not in blob and OWNER in blob)
irmd = open(os.path.join(root, "ir.md")).read()
q16 = irmd[irmd.index("## Q16."):]
say("each group is one numbered lead under Q16", "1. **G1**" in q16 and "2. **G2**" in q16 and "3. **G" not in q16, q16[:900])
say("each lead carries a query keyed on incident numbers and alert ids",
    "| where IncidentNumber in (77435, 77436)" in q16 and '"al-3"' in q16, q16[:1500])
say("Q16's act, written when it had none, triages each untriaged group as one incident",
    "triages each of the 2 groups under Q16 that hold untriaged items as one incident: G1, G2" in irmd[:irmd.index("## Answers")], irmd[:600])
brief = open(os.path.join(root, "ir-brief.md")).read()
say("the brief says it in plain words", "share the same account and the same internet address" in brief, brief[-900:])
tech = open(os.path.join(root, "technical.md")).read()
say("the technical companion holds the groups' figures, between their markers",
    "<!-- alert groups: written from the run's records, do not edit -->" in tech and "| G1 |" in tech and "data/raw" not in tech)

root = make("graph", reads=("graph",), dets=False, ans={"Q16": dict(Q16, finding="A Defender alert on the account is new.")})
rc, out = run(root, "alert_groups.py", "ir_build.py", "check_ir.py")
ag = json.load(open(os.path.join(root, "data/derived/alert-groups.json")))
say("a Graph-only read is grouped and passes", rc == 0 and ag["totals"]["items"] == 1, out)
say("Graph keeps only the last update: time to triage is not measured, with the access that closes it",
    ag["not_measured"] and "Microsoft Sentinel Reader" in ag["not_measured"]["access"] and ag["groups"][0]["triage"]["median_minutes"] is None, ag)
say("a Graph alert's assignee is never kept", "pat.example" not in json.dumps(ag), ag)

root = make("scope", head_extra={"in_scope": {"account": [OID]}}, dets=False)
rc, out = run(root, "alert_groups.py")
ag = json.load(open(os.path.join(root, "data/derived/alert-groups.json")))
say("with ids in scope, an item sharing none of them is left out, and counted",
    ag["left_out_not_in_scope"] == 2 and [i["id"] for i in ag["groups"][0]["items"]] == ["incident 77436", "incident 77435"], ag["totals"])

root = make("q16no", ans={"Q16": dict(NP)}, dets=False)
root = make("q16no", ans={"Q16": {"answer": "NO", "basis": "fact", "finding": "Nothing is open.", "means": "m", "matters": "m",
                                  "validate": ["Open it."], "proof": [{"kind": "query", "result": "data/raw/r/inc.json", "where": "ws1",
                                                                       "shows": "The incidents."}]}}, dets=False)
rc, out = run(root, "alert_groups.py", "ir_build.py", "check_ir.py")
say("a Q16 NO while related alerts are open and untriaged is refused", rc and "Q16 is NO, but 3 related alerts" in out, out)
root = make("edited", dets=False)
rc, out = run(root, "alert_groups.py", "ir_build.py")
p = os.path.join(root, "data/derived/alert-groups.json"); ag = json.load(open(p)); ag["groups"][0]["untriaged"] = 0
json.dump(ag, open(p, "w"))
rc, out = run(root, "ir_build.py", "check_ir.py")
say("a hand-edited grouping is refused", rc and "is not what alert_groups.py computes" in out, out)
root = make("partial", reads=("inc", "al", "denied"), dets=False)
rc, out = run(root, "alert_groups.py")
ag = json.load(open(os.path.join(root, "data/derived/alert-groups.json")))
say("a read that did not answer makes the listing partial", ag["listed"] is False and "NOT ASSESSED in part" in
    open(os.path.join(root, "technical.md")).read(), ag["reads"])

# One flag message per group, never one per alert
def msg(i, group=None, text=None):
    m = {"id": i, "topic": "related alerts", "area": "attack", "kind": "flag", "raises": ["Q16"],
         "text": text or "Same account and address - have open alerts. Should be triaged to answer whether they are one intrusion.",
         "record": "Incident 77435 is New."}
    if group:
        m["group"] = group
    return m
for name, msgs, want in (
        ("one message per group passes", [msg("g-one", "G1"), msg("g-two", "G2")], None),
        ("a Q16 flag with no group is refused", [msg("g-one", "G1"), msg("g-two", "G2"), msg("per-alert")], "names its group of related alerts"),
        ("two messages for one group are refused", [msg("g-one", "G1"), msg("g-one-again", "G1"), msg("g-two", "G2")], "already has a message"),
        ("an untriaged group with no message is refused", [msg("g-one", "G1")], "group G2 of related alerts holds 1 untriaged and has no message"),
        ("a group that is not one is refused", [msg("g-one", "G1"), msg("g-two", "G2"), msg("g-nine", "G9")], "is not a group of related alerts")):
    root = make("dm", dm=msgs, dets=False)
    rc, out = run(root, "alert_groups.py", "ir_build.py", "dm_build.py", "check_dm.py")
    say(name, (rc == 0) if want is None else (rc != 0 and want in out), out)

# --- Part 2: detection drafts -------------------------------------------------------------------------------------
root = make("d")
rc, out = run(root, *BUILD, *CHECK)
tech = open(os.path.join(root, "technical.md")).read()
say("the drafts section is in the technical companion, with the label", "## Detection drafts for blind stages" in tech and
    f"- **Label:** {LABEL}" in tech and "Stages: 2; needing a draft: 1; drafts: 1" in tech, tech[-1500:])
say("a collected table says where", "collected: yes (ws1)" in tech, tech[-900:])
irmd = open(os.path.join(root, "ir.md")).read()
say("Q15's act names the drafts", 'reviews the 1 detection drafts in technical.md, "Detection drafts for blind stages"' in irmd, irmd[:900])

def det(name, want, drafts=(DRAFT,), stages=STAGES, ans=None, edit=None):
    root = make("d-" + name.replace(" ", "-")[:30], drafts=drafts, stages=stages, ans=ans)
    rc, out = run(root, *BUILD)
    if not rc and edit:
        edit(root)
    if not rc:
        rc, out = run(root, *CHECK)
    say(name, (rc == 0) if want is None else (rc != 0 and want in out), out)
det("a draft without NOT TESTED is refused", "no NOT TESTED label", drafts=[dict(DRAFT, label="draft")])
det("a draft with no label at all is refused", "no NOT TESTED label", drafts=[{k: v for k, v in DRAFT.items() if k != "label"}])
det("the label is word for word", "word for word", drafts=[dict(DRAFT, label="NOT TESTED")])
det("a draft called deployed is refused", "calls it 'Deployed'", drafts=[dict(DRAFT, behaviour="Deployed rule for new app secrets")])
det("a draft called live is refused", "calls it 'live'", drafts=[dict(DRAFT, notes="This one is live in ws1.")])
det("a draft keyed on an IP address is refused", "keyed on an indicator",
    drafts=[dict(DRAFT, query="AuditLogs\n| where tostring(InitiatedBy.user.ipAddress) == \"203.0.113.7\"")])
det("a draft keyed on a hash is refused", "keyed on an indicator", drafts=[dict(DRAFT, query="AuditLogs\n| where x == \"" + "ab" * 32 + "\"")])
det("a blind stage with no draft is refused", "it has no draft", drafts=[])
det("a partial stage needs one too", "its standing detection is partial", stages=STAGES + [dict(STAGES[0], stage=3, state="partial")])
det("a table nobody collects needs the log source to turn on", "name the log source to turn on first",
    drafts=[dict(DRAFT, table="DeviceProcessEvents", query="DeviceProcessEvents\n| where InitiatingProcessFileName =~ \"node\"")])
det("with the log source named it passes", None,
    drafts=[dict(DRAFT, table="DeviceProcessEvents", query="DeviceProcessEvents\n| where InitiatingProcessFileName =~ \"node\"",
                 log_source="Microsoft Defender XDR connector, DeviceProcessEvents")])
det("a query that does not read its table is refused", "does not read its table", drafts=[dict(DRAFT, table="SigninLogs")])
det("a technique that is not an ATT&CK id is refused", "is not an ATT&CK id", drafts=[dict(DRAFT, technique="Persistence")])
det("a hand-edited section is refused", "is not what detection_build.py writes",
    edit=lambda r: (lambda p, s: open(p, "w").write(s.replace("drafts: 1", "drafts: 2")))(
        os.path.join(r, "technical.md"), open(os.path.join(r, "technical.md")).read()))
det("a Q15 act that does not name the drafts is refused", "Q15's act does not name the drafts",
    ans={"Q15": dict(NP, act="Ask the SOC for rules.")})
root = make("d-turnon", drafts=[dict(DRAFT, table="DeviceProcessEvents", query="DeviceProcessEvents\n| where InitiatingProcessFileName =~ \"node\"",
                                     log_source="Microsoft Defender XDR connector, DeviceProcessEvents")])
rc, out = run(root, *BUILD, *CHECK)
tech = open(os.path.join(root, "technical.md")).read()
irmd = open(os.path.join(root, "ir.md")).read()
say("a table not known to be collected says so, and what to turn on first",
    "not known: ingestion not read in ws2; turn on first: Microsoft Defender XDR connector, DeviceProcessEvents" in tech, tech[-1200:])
say("Q15's act says to turn the log source on first", "and turns on Microsoft Defender XDR connector, DeviceProcessEvents first" in irmd, irmd[:900])
sys.exit(1 if bad else 0)
PY

# --- Part 3: the rules are written down where the run reads them -------------------------------------------------
C=commands/threats-it.md
chk() { if grep -qF -- "$2" "$1"; then echo "ok  $3"; else echo "BAD $3"; fail=1; fi; }
chk "$T/references/detections.md" 'NOT TESTED; never deployed by the skill' "references/detections.md gives the label"
chk "$T/references/detections.md" 'never creates, enables or changes a rule' "the drafts reference says no rule is changed"
chk "$T/references/ir.md" '## Related alerts, grouped (Q16)' "references/ir.md describes the alert groups"
chk "$T/references/ir.md" '"not measured"' "references/ir.md says when time to triage is not measured"
chk "$T/references/dm.md" '`group` (a flag that raises Q16' "references/dm.md gives a message its group"
chk "$T/references/attack-chains.md" 'references/detections.md' "the stage table points at the drafts"
chk "$T/references/tenant-assessment.md" 'alert_groups.py' "the tenant assessment saves the records the groups need"
chk "$T/templates/build.sh" 'alert_groups.py" .' "the build groups the alerts"
chk "$T/templates/build.sh" 'detection_build.py" .' "the build writes the drafts"
chk "$T/templates/build.sh" 'check_detections.py" .' "the build checks the drafts"
if awk '/alert_groups.py/{a=NR} /detection_build.py/{d=NR} /ir_build.py/{i=NR} END{exit !(a && d && i && a < i && d < i)}' "$T/templates/build.sh"; then
  echo "ok  the groups and drafts are written before the answers"; else echo "BAD the groups and drafts are written before the answers"; fail=1; fi
chk "$C" '| `check_detections.py <project>` |' "the command lists check_detections.py"
chk "$C" '| `alert_groups.py <project>` |' "the command lists alert_groups.py"
for doc in README.md docs/overview.md "$C"; do
  chk "$doc" '**Related alerts are one lead, and every blind stage gets a draft.**' "$doc says what 1.23.0 adds"
  chk "$doc" 'never deployed by the skill' "$doc says no draft is deployed"
done
if grep -qE 'disable_account|revokeSignInSessions|isolate' "$T/scripts/alert_groups.py" "$T/scripts/detection_build.py" "$T/scripts/check_detections.py"; then
  echo "BAD no new script contains a containment call"; fail=1; else echo "ok  no new script contains a containment call"; fi
exit $fail
