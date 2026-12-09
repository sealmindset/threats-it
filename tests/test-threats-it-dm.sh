#!/usr/bin/env bash
# Messages for the CSIRT channel (owner, 2026-12-09): dm.md is drafted by default from the incident-response answers,
# --no-dm skips it. One thing per message, a flag or a precaution, opened by a lead-in counted from the messages;
# evidence clocks are never a message; CSIRT.md once the analyst records what was posted. The skill never posts.
# Part 1: dm_build.py and check_dm.py hold the messages to the records. Part 2: the rules are written down.
set -euo pipefail
cd "$(dirname "$0")/.."
fail=0
T=support
proj="$(mktemp -d)"; trap 'rm -rf "$proj"' EXIT
python3 -I - "$PWD/$T/scripts" "$PWD/$T/references/ir-questions.json" "$proj" <<'PY' || fail=1
import copy, json, os, shutil, subprocess, sys
scripts, qfile, proj = sys.argv[1:]
QS = [q["id"] for q in json.load(open(qfile))["questions"]]
TECH = ("# Technical\n\n3 Sentinel incidents are New: 11111 (2026-09-19), 22222 (2026-10-15) and 33333 (2026-10-21), all before "
        "the window. The export key signs in from 12 addresses. Records leave on 2026-12-26.\n")
APPX = "# Appendix\n\n| Account | Name |\n|---|---|\n| account 1 | Pat Example (pat.example@corp.example) |\n"
def rec(status, result):
    return {"name": "r", "kind": "log_analytics", "request": {"workspace": "ws1", "query": "SecurityIncident | take 1"},
            "run_at": "2026-12-09T00:00:00+00:00", "http_status": status, "result": result}
FILES = {"data/raw/reads/rows.json": rec(200, [{"a": 1}]),
         "data/raw/reads/user.json": {"name": "u", "kind": "graph", "request": "GET /users/x", "run_at": "x", "http_status": 200,
                                      "result": {"id": "1111", "userPrincipalName": "pat.example@corp.example", "displayName": "Pat Example"}}}
IRHEAD = {"subject": "Example breach", "as_of": "2026-12-09", "window": ["2026-11-26", "2026-12-01"], "companion": "technical.md",
          "appendix": "appendix.md", "scope": "One workspace, one window.",
          "people": [{"file": "data/raw/reads/user.json", "keys": ["userPrincipalName", "displayName"]}],
          "clocks": [{"evidence": "Sign-in records", "leaves": "2026-12-26", "where": "Log Analytics workspace ws1"}]}
NP = {"answer": "NOT PROVEN", "finding": "Not settled.", "why": "No log.", "value": "Settles it.", "means": "m", "matters": "m",
      "needs": [{"access": "a log", "grants": "its owner", "blocked": "rights", "why_not_us": "The reader lacks the right."}]}
ANS = {q: dict(NP, id=q) for q in QS}
ANS["Q16"] = {"id": "Q16", "answer": "YES", "finding": "Incident 11111 is New.", "means": "m", "matters": "m",
              "validate": ["Open it."], "proof": [{"kind": "portal", "where": "Microsoft Sentinel > Incidents", "id": "11111",
                                                    "shows": "Status New.", "expect": "Status New"}]}
ANS["Q14"] = {"id": "Q14", "answer": "YES", "finding": "Sign-in records leave on 2026-12-26.", "means": "m", "matters": "m",
              "act": "Export sign-in records before 2026-12-26."}
ANS["Q12"] = dict(NP, id="Q12", act="Ask the platform owner to confirm the export store is closed.",
                  act_plain="The platform owner confirms the export store is closed.")
ANS["Q13"] = dict(NP, id="Q13", act="Ask the vendor whether its own access is closed.",
                  act_plain="The vendor confirms its side is closed.")
DMHEAD = {"title": "Example breach", "subject": "the example review", "channel": "the CSIRT channel", "as_of": "2026-12-09",
          "who": [{"label": "account 1", "id": "3f2a9c1e-0b7d-4e55-9a61-2c8d4f0e7b13"}]}
INC = {"id": "incidents", "topic": "3 open incidents on the same two people", "area": "attack", "kind": "flag", "raises": ["Q16"],
       "text": ("Same two people, whose sessions the attacker used - have 3 Sentinel incidents from before the attack, all still open:\n\n"
                "11111 \"Rare application consent\" (2026-09-19),\n22222 \"Odd sign-in\" (2026-10-15) and\n33333 \"New ASN\" (2026-10-21).\n\n"
                "Does not appear to be a part of this attack. Should be triaged to answer were either account already in someone else's hands."),
       "record": "Sentinel incidents 11111, 22222 and 33333 are New, all before the window.",
       "limits": ["\"used\": the vendor's page says the sessions were obtained; use is not proven."]}
KEY = {"id": "export-key", "topic": "The export key: rotate as a precaution", "area": "open", "kind": "precaution", "raises": ["Q12"],
       "text": ("Also discovered - EXPORT-KEY - a key used from 12 cloud addresses that can read the export store - should be rotated "
                "as a precaution, in case the attacker had access to it."),
       "record": "The export key signs in from 12 addresses."}
def w(root, rel, obj):
    p = os.path.join(root, rel); os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8") as f:
        f.write(obj if isinstance(obj, str) else json.dumps(obj, indent=1))
def make(root, items=(INC, KEY), sent=None, head=DMHEAD):
    if os.path.exists(root):
        shutil.rmtree(root)
    w(root, "technical.md", TECH); w(root, "appendix.md", APPX)
    for rel, obj in FILES.items():
        w(root, rel, obj)
    w(root, "data/derived/ir-head.json", IRHEAD)
    for q, a in ANS.items():
        w(root, f"data/derived/ir/{q}.json", a)
    w(root, "data/derived/dm-head.json", head)
    for x in items:
        w(root, f"data/derived/dm/{x['id']}.json", x)
    if sent is not None:
        w(root, "data/curated/dm-sent.json", {"messages": sent})
def run(script, root):
    return subprocess.run([sys.executable, "-I", os.path.join(scripts, script), root], capture_output=True, text=True)
def build_check(root):
    b = run("dm_build.py", root)
    c = run("check_dm.py", root)
    return b, c
bad = 0
def ok(cond, msg):
    global bad
    print(("ok   " if cond else "BAD  ") + msg)
    if not cond:
        bad = 1

# 1. Drafts only: dm.md with the lead-in, the drafts, the visibility section; no CSIRT.md; the section in technical.md
r = os.path.join(proj, "p1"); make(r)
b, c = build_check(r)
ok(b.returncode == 0 and c.returncode == 0, "drafts build and pass the check" + ("" if c.returncode == 0 else ": " + b.stderr[-300:] + c.stdout[-600:]))
dm = open(os.path.join(r, "dm.md")).read() if os.path.exists(os.path.join(r, "dm.md")) else ""
ok("Found 2 top areas from the example review that we should take a closer look into - 1 that could tell us more about the attack "
   "and 1 that still leaves us open. Each one below is a lead for the team that owns it." in dm, "the lead-in is counted from the drafts")
ok("Should be triaged to answer" in dm and "as a precaution, in case" in dm, "both drafts are in dm.md")
ok("Sign-in records | 2026-12-26" in dm and "security operations team's job" in dm, "evidence clocks are for visibility, not a message")
ok("The vendor confirms its side is closed. (Q13)" in dm, "a decision no message raises is listed for visibility")
ok("The platform owner confirms" not in dm, "a decision raised by a message is not listed again")
ok(not os.path.exists(os.path.join(r, "CSIRT.md")), "no CSIRT.md before anything is recorded as posted")
t = open(os.path.join(r, "technical.md")).read()
ok(t.count("## Behind each message to the CSIRT channel") == 1, "technical.md gets the section once")
run("dm_build.py", r)
ok(open(os.path.join(r, "technical.md")).read().count("## Behind each message") == 1, "a rebuild replaces the section, never adds a second")
ok("Pat Example" not in dm and "@" not in dm, "no person is named in dm.md")

# 2. Posted: CSIRT.md with the record, where to look, who is who; the lead-in as posted
LEAD = ("Found 2 top areas from the example review that we should take a closer look into - 1 that could tell us more about the "
        "attack and 1 that still leaves us open. Each one below is a lead for the team that owns it.")
SENT = [{"sent": "2026-12-09", "to": "the CSIRT channel", "lead": LEAD,
         "parts": [{"item": "incidents", "text": INC["text"]}, {"item": "export-key", "text": KEY["text"]}]}]
r = os.path.join(proj, "p2"); make(r, sent=SENT)
b, c = build_check(r)
ok(c.returncode == 0, "posted messages pass the check" + ("" if c.returncode == 0 else ": " + c.stdout[-600:]))
cs = open(os.path.join(r, "CSIRT.md")).read() if os.path.exists(os.path.join(r, "CSIRT.md")) else ""
ok("**The record:** Sentinel incidents 11111" in cs and "Microsoft Sentinel > Incidents" in cs, "CSIRT.md gives the record and where to look")
ok("3f2a9c1e-0b7d-4e55-9a61-2c8d4f0e7b13" in cs and "Pat Example" not in cs, "CSIRT.md gives labels and object ids, never a name")
ok("What to preserve: Export sign-in records before 2026-12-26." in cs, "CSIRT.md tells the team what to preserve")
ok("None: every message has been posted" in open(os.path.join(r, "dm.md")).read(), "dm.md has no drafts left")

# 3. What the check refuses
def refuses(label, want, items=None, sent=None, after=None, head=DMHEAD):
    r = os.path.join(proj, "neg"); make(r, items=items or (INC, KEY), sent=sent, head=head)
    run("dm_build.py", r)
    if after:
        after(r)
    c = run("check_dm.py", r)
    ok(c.returncode == 1 and want in c.stdout, f"refuses {label}" + ("" if want in c.stdout else ": " + c.stdout[-500:]))
ch = lambda **k: [dict(INC, **k), KEY]
refuses("an area that is not one of the three", "is not one of attack, hygiene, open", ch(area="other"))
refuses("a flag without the question it answers", "a flag closes with", ch(text="3 Sentinel incidents are New. Should be triaged."))
refuses("a precaution without its form", "a precaution says", [INC, dict(KEY, text="EXPORT-KEY reads the store from 12 addresses. Rotate it.")])
refuses("an evidence clock as a message", "evidence clocks and preservation",
        [INC, dict(KEY, raises=["Q14"], kind="flag", text="Records leave on 2026-12-26 - should be preserved. Should be exported to answer what happened.")])
refuses("markdown in a message", "markdown in a message", ch(text="**3 incidents** open. Should be triaged to answer who."))
refuses("a label for a person", "a label", ch(text="user B has 3 Sentinel incidents. Should be triaged to answer who."))
refuses("a person's name", "names a person", ch(text="Pat Example has 3 Sentinel incidents. Should be triaged to answer who."))
refuses("an email address", "email address", ch(text="pat.example@corp.example has 3 Sentinel incidents. Should be triaged to answer who."))
refuses("a figure that is not in technical.md", "'44' not found", ch(text="44 Sentinel incidents. Should be triaged to answer who."))
refuses("a grey word in the record", "grey word 'likely'", ch(record="Sentinel incidents 11111 are likely related."))
refuses("a raise with no answer", "which has no answer", ch(raises=["Q99"]))
refuses("a lead-in typed with the wrong count", "count from the parts", sent=[dict(SENT[0], lead=LEAD.replace("Found 2", "Found 3"))])
refuses("a posted part with no message file", "has no file", sent=[dict(SENT[0], parts=[{"item": "gone", "text": "x"}])])
refuses("a local path in a message", "local path", ch(text="3 Sentinel incidents, see data/raw/reads/rows.json. Should be triaged to answer who."))
refuses("dm.md edited by hand", "never edit it by hand", after=lambda r: open(os.path.join(r, "dm.md"), "a").write("\nedited\n"))
refuses("a CSIRT.md left from an earlier run", "nothing is recorded as posted", after=lambda r: open(os.path.join(r, "CSIRT.md"), "w").write("old"))
refuses("a head with no subject", "dm-head.json has no subject", head={k: v for k, v in DMHEAD.items() if k != "subject"})

# 4. A cut-off file: nothing written, no dm.md from an earlier run left
r = os.path.join(proj, "p4"); make(r); run("dm_build.py", r)
open(os.path.join(r, "data/derived/dm/incidents.json"), "w").write('{"id": "incidents", "topic": ')
b = run("dm_build.py", r)
ok(b.returncode == 1 and not os.path.exists(os.path.join(r, "dm.md")), "a cut-off message file stops the build and leaves no dm.md")
sys.exit(bad)
PY

# Part 2: the rules are written down where the run reads them
C=commands/threats-it.md
chk() { if grep -qF -- "$2" "$1"; then echo "ok   $3"; else echo "BAD  $3"; fail=1; fi; }
chk "$C" '--no-dm' "the command takes --no-dm"
chk "$C" '**7c — Messages for the CSIRT channel.**' "phase 7c is in the command"
chk "$C" '| `/threats-it <feed> --no-dm` | Everything, without the messages for the CSIRT channel |' "help lists --no-dm"
chk "$C" 'dm_build.py' "the command lists the builder"
chk "$C" 'check_dm.py' "the command lists the checker"
chk "$T/templates/build.sh" 'dm_build.py' "the build drafts the messages"
chk "$T/templates/build.sh" 'check_dm.py' "the build checks the messages"
chk "$T/scripts/check_local.py" '"dm", "CSIRT"' "no local reference in dm.md or CSIRT.md"
chk "$T/references/dm.md" 'never posts' "the reference says the skill never posts"
chk "$T/references/dm.md" 'Found N top areas' "the reference gives the lead-in"
chk "$T/references/dm.md" 'as a precaution, in case' "the reference gives the precaution form"
for doc in README.md docs/overview.md "$C"; do
  chk "$doc" '**Messages for the CSIRT channel are drafted, never posted.**' "$doc describes the messages"
  chk "$doc" '| `/threats-it <feed> --no-dm` | Everything, without the messages for the CSIRT channel |' "$doc lists --no-dm"
done
exit $fail
