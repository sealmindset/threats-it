"""The one table of what ran, for the technical companion: one row per search, where it ran, and its result.

  python3 -I what_ran.py <project dir>

Built only from files the run already wrote. No search is run here and nothing is judged:
  - the newest data/raw/tenant-*/ folder: access.json and workspace_coverage.json (tenant_access.py), hunt-summary.json,
    web-hunt-summary.json, behaviour-summary.json (hunt_behaviour.py: one row per query per workspace, "<step> (<pack>)"),
    exposure.json, sentinel-coverage.json, and each one's "failed_queries"
  - every attack_ids.py output saved as data/raw/attack-ids*.json or data/curated/attack-ids*.json
  - the newest data/raw/ndr-*/ folder (extrahop.py): extrahop-access.json and extrahop-summary.json (the appliance), and
    revealx360-access.json and revealx360-summary.json (RevealX 360), one set of rows each; ExtraHop that was
    not set up reads "NOT ASSESSED (not set up: ...)", never missing
The result is one of: "found something", "found nothing" (the search answered and held nothing; a behaviour step
with nothing to follow, because the step before it answered in full and held nothing, says so in brackets),
"FAILED (<status>)", or "NOT ASSESSED (<why>)". A search that failed, a workspace with no access and a partial answer
never read "found nothing": whatever a file's "failed_queries" names replaces the row it covers. The access probes
are in S0 of the companion, not here, unless one failed. The table carries no time, no account and no version.

The table is written into technical.md between these two lines, which mark where it goes (put them under S0):
  <!-- what ran: generated from the run's records, do not edit by hand -->
  <!-- end of what ran -->
With run files and no such lines the script exits 1. With no run files there is no table and nothing is changed.
check_pair.py fails a companion whose table is missing or differs from what the files say.
"""
import glob
import json
import os
import sys

START = "<!-- what ran: generated from the run's records, do not edit by hand -->"
OLD_START = "<!-- what ran: written by what_ran.py from the run's files, do not edit -->"
END = "<!-- end of what ran -->"
HEAD = "| What ran | Where | Result |\n|---|---|---|"
NOT_RUN = "NOT ASSESSED (not run: the workspace has no table for it, or the threat has no indicator of that kind)"
WEB = {"web_ioc": "IOC search (web_ioc)", "big_post": "large uploads (big_post)", "crash_signals": "crash signals (crash_signals)"}
DIRECTORY = {"third_party_takeover": "outside apps with takeover permissions", "third_party_bulk_only": "outside apps with bulk-data permissions",
             "own_takeover": "own apps with takeover permissions", "foreign_sp_credentials": "credentials on outside service principals",
             "sp_roles": "directory roles held by service principals", "group_roles": "directory roles held by groups",
             "long_lived_certs": "certificates valid over 5 years"}


def result(found, status=200):
    """A file's own "NOT ASSESSED (...)" text as it is; else what the search found; a status that is not 200 is FAILED."""
    if status != 200:
        return f"FAILED ({status if isinstance(status, str) else f'HTTP {status}'})"
    return found if isinstance(found, str) else "found something" if found else "found nothing"


def rows(root):
    """{(what ran, where): result}, in the order the run did them."""
    tenant = sorted(glob.glob(os.path.join(root, "data", "raw", "tenant-*", "")))[-1:]
    out, summaries = {}, []

    def read(name):
        path = os.path.join(tenant[0], name) if tenant else ""
        if not os.path.isfile(path):
            return {}
        with open(path, encoding="utf-8") as f:
            summaries.append(json.load(f))
        return summaries[-1]

    access, cov = read("access.json"), read("workspace_coverage.json").get("result") or []
    if access:
        lic, listed = access["licences"], access["workspaces_with_security_tables"]
        out["licences (subscribedSkus)", "Microsoft Graph"] = result(lic if isinstance(lic, str) else any(lic.values()))
        out["tenant (organization)", "Microsoft Graph"] = result(access["tenant"])
        out["workspace list", "Resource Graph"] = result(listed if isinstance(listed, str) else cov)
        if cov:
            out["Sentinel onboarding", "Resource Graph"] = result(any(w["sentinel"] for w in cov), "not read" if any(w["sentinel"] is None for w in cov) else 200)
    for w in cov:
        if w["readable"]:  # one that is not readable is in failed_queries, below
            out["tables (Usage)", w["name"]] = result(w["security_tables_mb_30d"])
    for ws, s in read("hunt-summary.json").get("workspaces", {}).items():
        for q, v in s["queries"].items():
            out[q, ws] = result(v["rows"], v["status"])
        for q in s["not_run"]:
            out[q, ws] = NOT_RUN
    for ws, s in read("web-hunt-summary.json").get("workspaces", {}).items():
        if not s["readable"]:
            continue
        out["web tables (Usage)", ws] = result(s["web_tables_mb_30d"])
        for key, v in s["results"].items():
            out[WEB[key], ws] = result(v["rows"], v["status"])
    for pack, p in read("behaviour-summary.json").get("packs", {}).items():   # its failed_queries use the same "<step> (<pack>)"
        for ws, s in p["workspaces"].items():
            for q, v in s["queries"].items():
                out[f"{q} ({pack})", ws] = result(v["rows"], v["status"])
            for q, why in s["not_run"].items():
                out[f"{q} ({pack})", ws] = f"NOT ASSESSED (not run: {why})"
            for q, why in s["nothing_to_follow"].items():   # the step it follows answered in full and held nothing
                out[f"{q} ({pack})", ws] = f"found nothing ({why})"
    exp = read("exposure.json")
    for key, name in DIRECTORY.items() if exp else ():
        out[name, "Microsoft Graph"] = result(exp[key])
    if exp and exp["creds_since"]["since"]:
        out["credentials added to own apps since " + exp["creds_since"]["since"], "Microsoft Graph"] = result(exp["creds_since"]["items"])
    for product, v in exp.get("products", {}).items():
        did = v.get("searched")
        if not did:  # an exposure.json written before it said which searches ran: nothing is assumed
            out[f"{product}: presence", "Resource Graph, Microsoft Graph, Log Analytics"] = "NOT ASSESSED (this exposure.json does not say which searches ran: run exposure.py again)"
            continue
        if did["azure_resources"]:
            out[f"{product}: Azure resources", "Resource Graph"] = result(v["azure_resources"])
        if did["enterprise_apps"]:
            out[f"{product}: enterprise apps", "Microsoft Graph"] = result(v["enterprise_apps"])
        for ws in did["signins_in"]:
            out[f"{product}: sign-ins", ws] = result(any(x["workspace"] == ws for x in v["signins"]), "not read" if ws in v["signins_failed_in"] else 200)
    for src in ("arc", "vm") if exp.get("servers") else ():
        out[f"servers: {src} Windows machines", "Resource Graph"] = result(any(m["source"] == src for m in exp["servers"]["machines"]),
                                                                           "not read" if src in exp["servers"]["not_assessed"] else 200)
    for ws, s in read("sentinel-coverage.json").get("workspaces", {}).items():
        out["analytics rules", ws] = result(s.get("rules_total"), "not read" if "not_assessed" in s else 200)
        if "ingested" in s:
            out["ingestion (Usage)", ws] = result(s["ingested"])
    ndr = sorted(glob.glob(os.path.join(root, "data", "raw", "ndr-*", "")))[-1:]

    def nread(name):
        path = os.path.join(ndr[0], name) if ndr else ""
        if not os.path.isfile(path):
            return {}
        with open(path, encoding="utf-8") as f:
            summaries.append(json.load(f))
        return summaries[-1]

    for prefix, where in (("extrahop", "ExtraHop"), ("revealx360", "RevealX 360")):   # each console, as extrahop.py saved it
        xa, xs = nread(f"{prefix}-access.json"), nread(f"{prefix}-summary.json")
        off = next((x for x in (xa, xs) if x and (x.get("set_up") is False or x.get("searched") is False)), None)
        if off:
            out["ExtraHop network detection", where] = (f"NOT ASSESSED (not set up: {off.get('why', 'no URL or key')})"
                                                        if off.get("set_up") is False else f"NOT ASSESSED ({off.get('why')})")
        elif xs:
            gone = {n["what"]: n for n in xs.get("not_assessed") or []}
            out["ExtraHop detections naming an indicator", where] = (
                result(xs["ioc_detections"]) if xs["detections_complete"] else "NOT ASSESSED (the detections were not all read)")
            if xs["terms"]["ips"]:
                out["ExtraHop devices with an indicator address", where] = (
                    result(xs["ioc_devices"]) if xs.get("devices_complete", True) else "NOT ASSESSED (not every address was searched)")
            rec, why = xs["records"], gone.get("flow, DNS and HTTP records")
            out["ExtraHop flow, DNS and HTTP records naming an indicator", where] = (
                result(xs["ioc_records"]) if rec == "searched"
                else f"NOT ASSESSED ({why['status']}: {why['why']})" if why
                else "NOT ASSESSED (partial answer: the rows that came are not all of them)" if rec == "partial"
                else NOT_RUN if rec.startswith("not searched") else f"NOT ASSESSED ({rec})")
    # What each script listed as not answered wins over any row above: the same search is never also "found nothing".
    for f in [f for s in summaries for f in s.get("failed_queries") or []]:
        what = "workspace (reading its tables)" if f["query"] == "workspace" else f["query"]
        out[what, f["where"]] = (f"NOT ASSESSED (no access): {f['status']}" if f.get("kind") == "no access"
                                       else "NOT ASSESSED (partial answer: the rows that came are not all of them)" if f.get("kind") == "partial"
                                       else result(None, f["status"]))
    for path in sorted(glob.glob(os.path.join(root, "data", "raw", "attack-ids*.json")) + glob.glob(os.path.join(root, "data", "curated", "attack-ids*.json"))):
        with open(path, encoding="utf-8") as f:
            ids = json.load(f)
        site = "attack.mitre.org"
        for tid in ids.get("techniques", {}):
            out[f"ATT&CK ID {tid}", site] = "found something"
        for m in ids.get("missing", []):
            out[f"ATT&CK ID {m['id']}", site] = "found nothing"
        for r in ids.get("renumbered", []):
            out[f"ATT&CK ID {r['id']}", site] = f"FAILED (renumbered: the site forwards it to {r['now']})"
        for f in ids.get("failed", []):
            out[f"ATT&CK ID {f['query']}", site] = result(None, f["status"])
    return out


def block(root):
    """The table as it must stand in technical.md, marker lines included; "" when the run left nothing to list."""
    cell = lambda s: " ".join(str(s).replace("|", "\\|").split())
    table = [f"| {cell(what)} | {cell(where)} | {cell(res)} |" for (what, where), res in rows(root).items()]
    return "\n".join([START, HEAD, *table, END]) if table else ""


if __name__ == "__main__":
    root = sys.argv[1]
    want = block(root)
    if not want:
        print("what ran: no tenant evidence and no ATT&CK check in data/, so no table")
        sys.exit(0)
    path = os.path.join(root, "technical.md")
    with open(path, encoding="utf-8") as f:
        raw = f.read()
    tech = raw.replace(OLD_START, START)   # a companion from before the marker was renamed
    if tech.count(START) != 1 or tech.count(END) != 1 or tech.index(END) < tech.index(START):
        sys.exit(f"what ran: technical.md needs these two lines, once each, where the table goes (under S0):\n{START}\n{END}")
    new = tech[:tech.index(START)] + want + tech[tech.index(END) + len(END):]
    if new != raw:   # against the file as read, so a renamed marker alone is written too
        with open(path, "w", encoding="utf-8") as f:
            f.write(new)
    print(f"what ran: {want.count(chr(10)) - 3} rows in technical.md")
