"""Map what the signed-in identity can see, before any hunting. Read-only.

  python3 -I tenant_access.py <outdir> [--workspaces name1,name2] [--privileged-go-ahead]

Before anything is read from the tenant, the directory roles in the token (wids) are compared with the read-only
roles below. A role that is not one of them may be able to change the tenant: the script names it and exits 3 with
nothing read and nothing written. The analyst picks: "use a read-only account" (sign in with one, run this again) or "go
ahead, recorded in the report" (run this again with --privileged-go-ahead; access.json then carries
identity.roles_not_read_only and identity.privileged_go_ahead for the report to state). Every request stays a read
either way. The token lists active directory roles only: not Azure resource roles, and not a role held but not activated.

Writes to <outdir>/ (one JSON per call) and <outdir>/access.json:
  - decoded Graph token claims (no token stored): roles (wids), scopes, client app
  - probes: Graph sign-in/audit APIs, Intune, Security API, Entra diagnostic settings (status + a short reason
    code; never the error text itself, which can repeat a token)
  - licences: SKUs and service plans (Entra P1/P2, Workload ID Premium, Defender Experts, E5)
  - Log Analytics workspaces (Resource Graph), retention, Sentinel onboarding, and per-workspace
    ingestion by data type over the last 30 days (Usage table) -> which hold identity/security tables
Workspaces holding none of the security tables are listed but not queried further by hunt.py.
A query that failed is printed as FAILED and listed in access.json under "failed_queries", and the script exits 3
(stop and ask): licences read NOT ASSESSED (not "false"), Sentinel onboarding reads FAILED (null in the JSON, not
"false"), a workspace list that was not read reads NOT ASSESSED (not an empty list). A workspace the reader has no
access to (401/403) is named "NOT ASSESSED (no access)" and the run continues (exit 4), unless no workspace at all
could be read (exit 3). A probe answering 401/403/404 is the probe's finding, not a failure.
"""
import argparse
import datetime as dt
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _common import GRAPH, ARM, arg, claims, failed, failures, finish, graph_all, http, la, save, workspace_unread  # noqa: E402

# Directory roles that cannot change the tenant, by role template id (the same in every tenant). Any other role in
# the token is treated as one that can, so a role this list does not know stops the run instead of passing unseen.
READ_ONLY_ROLES = {"f2ef992c-3afb-46b9-b7cf-a126ee74c451",  # Global Reader
                   "5d6b6bb7-de71-4623-b4af-96380a352509",  # Security Reader
                   "88d8e3e3-8f55-4a1e-953a-9b9898b8876b",  # Directory Readers
                   "4a5d8f65-41da-4de4-8968-e035b65339cf",  # Reports Reader
                   "790c1fb9-7f7d-4f88-86a1-ef1f95c05c1b",  # Message Center Reader
                   "75934031-6c7e-415a-99d7-48dbd49e875e",  # Usage Summary Reports Reader
                   "b79fbf4d-3ef9-4689-8143-76b194e85509"}  # not a role: the marker every member account's token carries
ROLE_NAMES = {"62e90394-69f5-4237-9190-012177145e10": "Global Administrator", "e8611ab8-c189-46e8-94e1-60213ab1f814": "Privileged Role Administrator",
              "194ae4cb-b126-40b2-bd5b-6091b380977d": "Security Administrator", "9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3": "Application Administrator",
              "158c047a-c907-4556-b7ef-446551a6b5f7": "Cloud Application Administrator", "fe930be7-5e62-47db-91af-98c3a49a38b1": "User Administrator",
              "9360feb5-f418-4baa-8175-e2a00bac4301": "Directory Writers"}

SECURITY_TABLES = ["SigninLogs", "AADNonInteractiveUserSignInLogs", "AADServicePrincipalSignInLogs", "AADManagedIdentitySignInLogs",
                   "AuditLogs", "MicrosoftGraphActivityLogs", "OfficeActivity", "CommonSecurityLog", "DnsEvents", "ASimDnsActivityLogs",
                   "AZFWNetworkRule", "AZFWApplicationRule", "AZFWDnsQuery", "DeviceNetworkEvents", "DeviceProcessEvents", "DeviceEvents",
                   "DeviceFileEvents", "DeviceImageLoadEvents", "DeviceTvmSoftwareInventory", "DeviceTvmSoftwareVulnerabilities",
                   "SecurityEvent", "Syslog", "W3CIISLog", "AzureDiagnostics", "AWSCloudTrail", "EmailEvents", "CloudAppEvents"]

ap = argparse.ArgumentParser()
ap.add_argument("outdir")
ap.add_argument("--workspaces", default="")
ap.add_argument("--privileged-go-ahead", action="store_true")
a = ap.parse_args()
od = a.outdir
gb = f"{GRAPH}/v1.0"

c = claims()
privileged = sorted(ROLE_NAMES.get(r, f"role id {r}") for r in c.get("wids") or [] if r not in READ_ONLY_ROLES)
if privileged and not a.privileged_go_ahead:
    print(f"STOP: the signed-in account holds a directory role this script does not know as read-only: {', '.join(privileged)}. "
          "Such an account may be able to change the tenant. Nothing was read from the tenant and nothing was written (exit 3).")
    print('Ask the analyst, as a select: "use a read-only account" (sign in with one, then run this script again) or '
          '"go ahead, recorded in the report" (run this script again with --privileged-go-ahead).')
    sys.exit(3)
save(od, "probe_token_claims", "probe", "decoded Graph access-token claims (no signature, no token)", 200, c)
probes = {}
for name, url in {"graph_signins": f"{gb}/auditLogs/signIns?$top=1", "graph_directory_audits": f"{gb}/auditLogs/directoryAudits?$top=1",
                  "graph_intune_devices": f"{gb}/deviceManagement/managedDevices?$top=1&$select=id",
                  "graph_security_alerts": f"{gb}/security/alerts_v2?$top=1"}.items():
    status, res = http("GET", url, GRAPH)
    err = (res.get("error") or {}) if status != 200 and isinstance(res, dict) else {}
    why = "; ".join(filter(None, (err.get("code"), err.get("hint"))))  # a reason code, never the error text
    save(od, f"probe_{name}", "probe", url, status, {"ok": status == 200, "reason": why})
    probes[name] = {"status": status, "reason": why}
    if status not in (200, 400, 401, 403, 404):  # no answer about access at all (429, 5xx, a timeout)
        failed(f"probe {name}", "Microsoft Graph", status)
status, res = http("GET", f"{ARM}/providers/microsoft.aadiam/diagnosticSettings?api-version=2017-04-01-preview", ARM)
probes["arm_entra_diagnostic_settings"] = {"status": status, "settings": res.get("value") if status == 200 and isinstance(res, dict) else None}
save(od, "probe_arm_entra_diagnostic_settings", "probe", "aadiam diagnosticSettings", status, res)
if status not in (200, 400, 401, 403, 404):
    failed("probe arm_entra_diagnostic_settings", "Azure Resource Manager", status)

status, skus = graph_all(f"{gb}/subscribedSkus?$select=skuPartNumber,consumedUnits,prepaidUnits,servicePlans")
save(od, "graph_skus", "graph", "subscribedSkus", status, skus)
licences_read = status == 200
if not licences_read:
    failed("licences (subscribedSkus)", "Microsoft Graph", status)
    skus = []
plans = {p["servicePlanName"] for s in skus for p in s.get("servicePlans", [])}
status, org = graph_all(f"{gb}/organization?$select=id,displayName")
save(od, "graph_org", "graph", "organization", status, org)
if status != 200:  # without the tenant id, hunt.py and exposure.py cannot tell own apps from outside ones
    failed("tenant (organization)", "Microsoft Graph", status, later="tenant")
    org = []

status, ws = arg("""resources | where type =~ 'microsoft.operationalinsights/workspaces'
| project id, name, resourceGroup, subscriptionId, customerId=tostring(properties.customerId), retentionInDays=toint(properties.retentionInDays)""")
save(od, "arg_workspaces", "resource_graph", "workspaces", status, ws)
listed = status
if listed != 200:
    failed("workspace list", "Resource Graph", listed, later="workspaces")
    ws = []
status, sent = arg("""resources | where type =~ 'microsoft.operationsmanagement/solutions' and name startswith 'SecurityInsights'
| project workspaceId=tolower(tostring(properties.workspaceResourceId))""")
sentinel_read = status == 200
if not sentinel_read:
    failed("Sentinel onboarding", "Resource Graph", status, later="sentinel")
    sent = []
sentinel_ids = {r["workspaceId"] for r in sent}
wanted = set(filter(None, a.workspaces.split(",")))
since = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=30)).strftime("%Y-%m-%d")
summary = []
for w in ws:
    if wanted and w["name"] not in wanted:
        continue
    st, usage = la(w["customerId"], f"Usage | where TimeGenerated > datetime({since}) | summarize MB = sum(Quantity) by DataType", "tables (Usage)", w["name"])
    if st != 200:
        workspace_unread(w["name"], st, later="workspaces")
    tables = {r["DataType"]: round(r["MB"], 1) for r in usage} if st == 200 else {}
    sec = {t: tables[t] for t in SECURITY_TABLES if tables.get(t)}
    summary.append({"name": w["name"], "customerId": w["customerId"], "resourceId": w["id"], "retentionInDays": w["retentionInDays"],
                    "sentinel": w["id"].lower() in sentinel_ids if sentinel_read else None, "readable": st == 200, "security_tables_mb_30d": sec})
summary.sort(key=lambda x: -len(x["security_tables_mb_30d"]))
save(od, "workspace_coverage", "log_analytics", f"Usage since {since} per workspace", listed, summary)
if summary and not any(w["readable"] for w in summary):  # nothing to hunt in: not the normal one-workspace gap
    failed("every workspace", "Log Analytics", "none readable", later="workspaces")
NOT_LISTED = "NOT ASSESSED (workspace list not read)"

access = {
    "identity": {"upn": c.get("upn"), "client": c.get("app_displayname"), "roles_wids": c.get("wids"), "scopes": c.get("scp"),
                 "roles_not_read_only": privileged, "privileged_go_ahead": bool(privileged)},  # reached with such a role only on the analyst's go-ahead
    "tenant": org[0] if org else None,
    "probes": probes,
    "licences": {"entra_p2": "AAD_PREMIUM_P2" in plans, "entra_p1": "AAD_PREMIUM" in plans or "AAD_PREMIUM_P2" in plans,
                 "workload_id_premium": any("WRKLD" in p.upper() for p in plans),
                 "defender_experts_sku": any("Defender_Experts" in (s.get("skuPartNumber") or "") for s in skus)}
    if licences_read else "NOT ASSESSED (subscribedSkus not read)",
    "workspaces_with_security_tables": [w for w in summary if w["security_tables_mb_30d"]] if listed == 200 else NOT_LISTED,
    "workspaces_unreadable": [w["name"] for w in summary if not w["readable"]] if listed == 200 else NOT_LISTED,
    "failed_queries": failures(),
}
json.dump(access, open(os.path.join(od, "access.json"), "w"), indent=1)
print(json.dumps({k: access[k] for k in ("identity", "probes", "licences")}, indent=1)[:3000])
for w in access["workspaces_with_security_tables"] if listed == 200 else []:
    print(f"  {w['name']:36s} retention={w['retentionInDays'] or '?':>3} sentinel={'FAILED' if w['sentinel'] is None else w['sentinel']!s:6} tables={sorted(w['security_tables_mb_30d'])}")
if listed != 200:
    print("workspaces:", NOT_LISTED)
if privileged:
    print(f"GO-AHEAD RECORDED: this run used an account holding {', '.join(privileged)}, on the analyst's go-ahead. Both documents say so.")
finish()
