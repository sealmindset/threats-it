"""Where each AI agent identity came from: a person, a product, a platform, or unknown. Read-only.

  python3 -I agent_origins.py <outdir> [--days 30]
  python3 -I agent_origins.py --names-outside <project>

Every Microsoft Entra agent identity is sorted into one origin, and only on a record that says so, never on its name:
  person    a person made it: the Copilot Studio inventory names who created an agent that is not part of a managed
            solution, or the directory audit log names the person who added it
  product   it came with a product: the inventory says it is part of a managed solution, or the audit log says
            Microsoft or a subscription provisioned it
  platform  a platform made it and no record read says for whom: its blueprint (Copilot Studio, a Foundry project) or
            the application that created it is known, the person is not
  unknown   nothing read says
"platform" and "unknown" each carry what would settle them. How many identities share a display name is given as
"repeats": a pattern to look at, never a reason for an origin.

Reads, each a GET or a query POST (references/ai-systems.md, section 1a, has the documentation behind each):
  Graph    agent identities; agent identity blueprint principals; the directory audit log's "Add service principal"
           events of the last --days days; the name of each person found (one read per person)
  Resource Graph   PowerPlatformResources of type microsoft.copilotstudio/agents (the Copilot Studio inventory)
Writes <outdir>/agent-origins.json. People's names are in that file for the appendix and nowhere else:
--names-outside <project> fails (exit 1) when a name from it appears in a document other than appendix.md.
A read that failed is printed as FAILED and listed under "failed_queries", and the script exits 3; the identities it
would have settled read "platform" or "unknown" with that read named, never "product" or "person" on a guess.
"""
import argparse
import collections
import datetime as dt
import glob
import json
import os
import sys
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _common import GRAPH, MICROSOFT_OWNER_TENANTS, arg, failed, failures, finish, graph_cached, http, save  # noqa: E402

# "Microsoft Copilot Studio agent identity blueprint": every agent Copilot Studio makes uses it (Microsoft Learn,
# microsoft-copilot-studio/admin-use-entra-agent-identities). It says which platform, not who or why.
COPILOT_STUDIO_BLUEPRINT = "25664c89-cea5-4ab6-b924-a54fd8a19ae0"
BY_MICROSOFT = ("defaultmicrosoft", "subscription")   # audit log ServicePrincipalProvisioningType values
INVENTORY = "PowerPlatformResources | where type =~ 'microsoft.copilotstudio/agents' | project name, properties"


def detail(audit, key):
    """One of an audit event's additionalDetails, by key."""
    return next((d.get("value") for d in audit.get("additionalDetails") or [] if str(d.get("key")).lower() == key.lower()), None)


def classify(identities, blueprints, inventory, audits, days=30):
    """[{id, name, origin, platform, person, evidence, settles, repeats}] for every identity. inventory and audits are
    None when that read failed, which is not the same as a read that answered with no row for an identity."""
    by_blueprint = {b.get("appId"): b for b in blueprints or []}
    rows = {}
    for r in inventory or []:
        p = r.get("properties") or {}
        for key in (p.get("entraAgentId"), p.get("entraAppId")):
            if key:
                rows[str(key).lower()] = p
    added = {}
    for a in audits or []:
        for t in a.get("targetResources") or []:
            if t.get("id"):
                added[str(t["id"]).lower()] = a
    repeats = collections.Counter(i.get("displayName") for i in identities)
    out = []
    for i in identities:
        bp_id = i.get("agentIdentityBlueprintId")
        bp = by_blueprint.get(bp_id) or {}
        if bp_id == COPILOT_STUDIO_BLUEPRINT:
            platform = "Copilot Studio"
        elif bp:
            platform = f"blueprint {bp.get('displayName')}" + (" (Microsoft's)" if bp.get("appOwnerOrganizationId") in MICROSOFT_OWNER_TENANTS else "")
        elif i.get("createdByAppId"):
            platform = f"application {i['createdByAppId']}"
        else:
            platform = None
        inv = rows.get(str(i.get("id")).lower()) or rows.get(str(i.get("appId")).lower())
        aud = added.get(str(i.get("id")).lower())
        who = ((aud or {}).get("initiatedBy") or {}).get("user") or {}
        provisioned = str(detail(aud or {}, "ServicePrincipalProvisioningType") or "").lower()
        origin, person, evidence = "unknown", None, []
        if inv and inv.get("isManaged") is True:
            origin = "product"
            evidence.append("inventory: part of a managed solution (isManaged true)")
        elif provisioned in BY_MICROSOFT:
            origin = "product"
            evidence.append(f"audit log: provisioned as {provisioned}")
        elif inv and inv.get("isManaged") is False and inv.get("createdBy"):
            origin, person = "person", {"id": inv["createdBy"]}
            evidence.append("inventory: created by a person, not part of a managed solution")
        elif who.get("id"):
            origin, person = "person", {"id": who["id"], "name": who.get("displayName") or who.get("userPrincipalName")}
            evidence.append("audit log: added by a person")
        elif platform:
            origin = "platform"
        if platform:
            evidence.append(f"made through {platform}")
        settles = []
        if origin in ("platform", "unknown"):
            if platform == "Copilot Studio" or not platform:
                settles.append("the Copilot Studio inventory was not read" if inventory is None else "the Copilot Studio inventory has no row for it")
            settles.append("the directory audit log was not read" if audits is None
                           else f"the directory audit log has no 'Add service principal' event for it in the last {days} days")
        out.append({"id": i.get("id"), "name": i.get("displayName"), "origin": origin, "platform": platform, "person": person,
                    "evidence": evidence, "settles": settles, "repeats": repeats[i.get("displayName")]})
    return out


def summary(found):
    by = collections.Counter(f["origin"] for f in found)
    repeated = collections.Counter(f["name"] for f in found if f["repeats"] >= 5)
    return {"identities": len(found), "by_origin": {k: by.get(k, 0) for k in ("person", "product", "platform", "unknown")},
            "by_platform": dict(collections.Counter(f["platform"] or "none read" for f in found)),
            "names_shared_by_5_or_more": len(repeated), "identities_under_those_names": sum(repeated.values())}


def names_outside(project):
    """Documents other than appendix.md that hold a person's name from agent-origins.json."""
    names = set()
    for path in glob.glob(os.path.join(project, "data", "raw", "*", "agent-origins.json")):
        with open(path, encoding="utf-8") as f:
            names |= {(i.get("person") or {}).get("name") for i in json.load(f).get("identities") or []}
    names = {n for n in names if n and len(n) > 3}
    out = []
    for path in sorted(glob.glob(os.path.join(project, "*.md"))):
        if os.path.basename(path) == "appendix.md":
            continue
        with open(path, encoding="utf-8") as f:
            text = f.read()
        if any(n in text for n in names):
            out.append(os.path.basename(path))
    return out


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("outdir", nargs="?")
    ap.add_argument("--days", type=int, default=30)
    ap.add_argument("--names-outside")
    a = ap.parse_args()
    if a.names_outside:
        held = names_outside(a.names_outside)
        for name in held:
            print(f"FAIL {name} names a person from agent-origins.json: a person's name goes in appendix.md only, counts elsewhere")
        sys.exit(1 if held else 0)
    if not a.outdir:
        ap.error("give the output folder")
    v = f"{GRAPH}/v1.0"
    ids = graph_cached(a.outdir, "agentid_agent_identities", f"{v}/servicePrincipals/microsoft.graph.agentIdentity")
    bps = graph_cached(a.outdir, "agentid_blueprint_principals", f"{v}/servicePrincipals/microsoft.graph.agentIdentityBlueprintPrincipal")
    status, inv = arg(INVENTORY)
    save(a.outdir, "copilot_studio_inventory", "resource graph", INVENTORY, status, inv)
    if status != 200:
        failed("copilot_studio_inventory", "Azure Resource Graph", status)
        inv = None
    since = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=a.days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    audits = graph_cached(a.outdir, "audit_add_service_principal",
                          f"{v}/auditLogs/directoryAudits?$filter=" + urllib.parse.quote(f"activityDisplayName eq 'Add service principal' and activityDateTime ge {since}"))
    found = classify(ids or [], bps, inv, audits, a.days)
    for person in {f["person"]["id"]: f["person"] for f in found if f["person"] and not f["person"].get("name")}.values():
        status, user = http("GET", f"{v}/users/{person['id']}?$select=displayName,userPrincipalName", GRAPH)
        if status == 200 and isinstance(user, dict):
            person["name"] = user.get("displayName") or user.get("userPrincipalName")
        else:  # the id stays; a name not read is said, never guessed
            failed("person's name", "Microsoft Graph", status)
    for f in found:  # the same person dict may be shared: copy the name onto every identity of theirs
        if f["person"] and not f["person"].get("name"):
            f["person"]["name"] = next((g["person"].get("name") for g in found if g["person"] and g["person"]["id"] == f["person"]["id"] and g["person"].get("name")), None)
    result = {"summary": "NOT ASSESSED (the agent identities were not read)" if ids is None else summary(found),
              "identities": found, "days_of_audit_log": a.days, "failed_queries": failures(),
              "note": "An origin rests on a record, never on a name. 'repeats' is how many identities share the display name: a pattern, not proof."}
    with open(os.path.join(a.outdir, "agent-origins.json"), "w", encoding="utf-8") as f:
        json.dump(result, f, indent=1, ensure_ascii=False)
    print(json.dumps(result["summary"], indent=1))
    finish()
