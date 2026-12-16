"""Render VEX statements as OpenVEX v0.2.0.

  python3 -I openvex.py <vex.json> <out.openvex.json> --author "<Org> Information Security" --id-base https://<org-domain>/vex/<slug>

vex.json is a list of statements:
  {"id": "V01", "item": "...", "vulnerabilities": ["CVE-..."], "product": "...", "status": "affected|not_affected|fixed|under_investigation",
   "justification": "component_not_present|vulnerable_code_not_present|vulnerable_code_not_in_execute_path|vulnerable_code_cannot_be_controlled_by_adversary|inline_mitigations_already_exist",
   "impact_statement": "...", "action_statement": "...", "evidence": "...", "owner": "...", "priority": "..."}
Rules enforced (references/vex.md; fail loudly): not_affected needs a justification from the list above and an
impact_statement that carries the date of the evidence (YYYY-MM-DD or "1 December 2026"); affected needs an
action_statement; fixed needs evidence; under_investigation needs evidence, an action_statement (the check that
resolves it) and an owner. One statement refused refuses the set: nothing is written, and an <out.openvex.json> from
an earlier run is removed, so no file is left looking like this set's result. Items with no CVE get a NOCVE-<id> name.
"""
import argparse
import datetime as dt
import json
import os
import re
import sys

DATED = r"\b\d{4}-\d{2}-\d{2}\b|\b\d{1,2} (?:January|February|March|April|May|June|July|August|September|October|November|December) \d{4}\b"
JUST = {"component_not_present", "vulnerable_code_not_present", "vulnerable_code_not_in_execute_path",
        "vulnerable_code_cannot_be_controlled_by_adversary", "inline_mitigations_already_exist"}
def skill_version():
    """The /threats-it version running: VERSION in the support folder once installed, at the repo root in a clone."""
    here = os.path.dirname(os.path.abspath(__file__))
    for p in (os.path.join(here, "..", "VERSION"), os.path.join(here, "..", "..", "VERSION")):
        if os.path.isfile(p):
            return open(p, encoding="utf-8").read().strip()
    return "version unknown"


ap = argparse.ArgumentParser()
ap.add_argument("vex")
ap.add_argument("out")
ap.add_argument("--author", required=True)
ap.add_argument("--id-base", required=True)
ap.add_argument("--tooling", default=None, help="the tool that wrote it (default: threats-it and its version)")
a = ap.parse_args()
if os.path.exists(a.out):  # an earlier run's file: whatever happens below, it is not this set's result
    os.remove(a.out)
if not a.author.strip() or re.search(r"<Org>|Your Organi[sz]ation|^\s*Information Security\s*$", a.author):
    sys.exit(f"openvex.py: the author {a.author!r} is not the organisation's name: set THREATS_IT_ORG (or VEX_AUTHOR), or the "
             "profile's 'Organisation name' line; a placeholder author is never published")
V = json.load(open(a.vex))
errors = []
for v in V:
    status = v.get("status")
    if status == "not_affected" and v.get("justification") not in JUST:
        errors.append(f"{v['id']}: not_affected needs a valid justification")
    if status == "not_affected" and not re.search(DATED, v.get("impact_statement") or ""):
        errors.append(f"{v['id']}: not_affected needs an impact_statement with the evidence scope and its date")
    if status == "affected" and not v.get("action_statement"):
        errors.append(f"{v['id']}: affected needs an action_statement")
    if status == "fixed" and not v.get("evidence"):
        errors.append(f"{v['id']}: fixed needs evidence")
    if status == "under_investigation" and not (v.get("evidence") and v.get("action_statement") and v.get("owner")):
        errors.append(f"{v['id']}: under_investigation needs evidence, an action_statement (the check that resolves it) and an owner")
    if status not in ("affected", "not_affected", "fixed", "under_investigation"):
        errors.append(f"{v['id']}: unknown status {status}")
if errors:
    sys.exit("VEX validation failed:\n  " + "\n  ".join(errors))
now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
doc = {"@context": "https://openvex.dev/ns/v0.2.0", "@id": f"{a.id_base}/{now[:10]}", "author": a.author, "timestamp": now, "version": 1,
       "tooling": a.tooling or f"threats-it {skill_version()}", "statements": []}
for v in V:
    for cve in v.get("vulnerabilities") or [f"NOCVE-{v['id']}"]:
        st = {"vulnerability": {"name": cve}, "products": [{"@id": v["product"]}], "status": v["status"]}
        if v["status"] == "not_affected":
            st["justification"], st["impact_statement"] = v["justification"], v.get("impact_statement")
        elif v["status"] == "affected":
            st["action_statement"] = v["action_statement"]
        elif v["status"] == "under_investigation":
            st["status_notes"] = f"{v['evidence']} Next: {v['action_statement']} Owner: {v['owner']}."
        doc["statements"].append(st)
json.dump(doc, open(a.out, "w"), indent=1, ensure_ascii=False)
print(f"wrote {a.out}: {len(doc['statements'])} statements from {len(V)} items")
