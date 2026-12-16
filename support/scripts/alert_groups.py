#!/usr/bin/env python3
"""Q16, related alerts: groups the alerts and incidents the run already read by what they share, and measures how long
each waited for a person (references/ir.md, "Related alerts, grouped"). Offline and read-only: it reads saved reads,
never the tenant, and changes nothing anywhere.

  python3 -I alert_groups.py <project>

Reads data/derived/alert-groups-head.json:
  {"reads": [<saved read under data/>, ...],      the alert and incident records already read: Sentinel SecurityIncident
                                                  and SecurityAlert rows (Log Analytics), or the Graph security API's
                                                  /security/incidents and /security/alerts_v2 (findings_sources.py)
   "in_scope": {"account": [...], "device": [...], "host": [...], "hash": [...], "ip": [...], "app": [...]}  (optional:
                                                  the ids in scope; an item that shares none of them is left out, and
                                                  counted as such)
   "not_measured": {"access": ..., "grants": ...}  (optional: what closes time to triage when no read holds it)}

Groups: two items are in the same group when they share an account object id, a device id or host name, a file hash,
an IP address or an app id, directly or through another item. An alert that belongs to an incident is part of that
incident (the incident is what a person triages). Each group is one lead in ir.md and one flag message in dm.md.

Time to triage: from an item's creation to the first record of an owner being assigned or its status leaving New.
Sentinel's SecurityIncident keeps a row for every change, so it is measured there. The Graph API keeps only the last
update, so a Graph-only item reads "not measured", with the access that closes it. Nothing is estimated.

Writes data/derived/alert-groups.json and the section "Related alerts, grouped by what they share" in technical.md,
between its markers. Never a person's name or address: owners by object id, accounts by object id.
"""
import datetime as dt
import json
import os
import statistics
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import where as W  # noqa: E402  (where a reader looks; never a file of this run)

START = "<!-- alert groups: written from the run's records, do not edit -->"
END = "<!-- end of alert groups -->"
TYPES = ("account", "device", "host", "hash", "ip", "app")
TYPE_WORDS = {"account": "account", "device": "device", "host": "host", "hash": "file hash", "ip": "IP address", "app": "app id"}
CLOSED = {"resolved", "closed", "dismissed"}
SENTINEL_ACCESS = ("Microsoft Sentinel Reader on the workspace, reading SecurityIncident (every change is a row) and "
                   "SecurityAlert")
SENTINEL_GRANTS = "the Sentinel workspace owner"


def read_json(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def inside(root, rel):
    if not isinstance(rel, str) or not rel:
        return None
    path = os.path.realpath(os.path.join(root, rel))
    data = os.path.realpath(os.path.join(root, "data")) + os.sep
    return path if path.startswith(data) and os.path.isfile(path) else None


def when(s):
    """A timestamp as an aware datetime, or None."""
    if not s:
        return None
    s = str(s).strip().replace("Z", "+00:00")
    if "." in s:  # Log Analytics and Graph give up to 7 decimals; fromisoformat takes 6
        head, _, tail = s.partition(".")
        frac = "".join(c for c in tail if c.isdigit())
        zone = tail[len(frac):]
        s = f"{head}.{frac[:6].ljust(6, '0')}{zone}"
    try:
        t = dt.datetime.fromisoformat(s)
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=dt.timezone.utc)


def iso(t):
    return t.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if t else None


def maybe_json(v):
    if isinstance(v, str) and v[:1] in "[{":
        try:
            return json.loads(v)
        except ValueError:
            return v
    return v


def rows_of(result):
    """The rows of a saved read: a list of dicts, {"value": [...]} (Graph), or {"tables": [{"columns", "rows"}]}."""
    if isinstance(result, list):
        return [r for r in result if isinstance(r, dict)]
    if isinstance(result, dict):
        if isinstance(result.get("value"), list):
            return [r for r in result["value"] if isinstance(r, dict)]
        t = result.get("tables")
        if isinstance(t, list) and t:
            cols = [c.get("name") for c in t[0].get("columns") or []]
            return [dict(zip(cols, r)) for r in t[0].get("rows") or []]
    return []


def keys_sentinel(entities):
    """Entity keys from SecurityAlert.Entities: ids only, never a name or an address of a person."""
    out = set()
    for e in maybe_json(entities) or []:
        if not isinstance(e, dict):
            continue
        t = str(e.get("Type") or "").lower()
        if t == "account":
            for k in ("AadUserId", "ObjectGuid"):
                if e.get(k):
                    out.add(("account", str(e[k]).lower()))
        elif t == "host":
            for k in ("MdatpDeviceId", "AzureID", "OMSAgentID"):
                if e.get(k):
                    out.add(("device", str(e[k]).lower()))
            if e.get("HostName"):
                out.add(("host", str(e["HostName"]).lower()))
        elif t == "filehash" and e.get("Value"):
            out.add(("hash", str(e["Value"]).lower()))
        elif t == "ip" and e.get("Address"):
            out.add(("ip", str(e["Address"]).lower()))
        elif t in ("cloud-application", "oauth-application"):
            for k in ("AppId", "OAuthAppId", "ApplicationId"):
                if e.get(k) not in (None, ""):
                    out.add(("app", str(e[k]).lower()))
    return out


def keys_graph(evidence):
    """Entity keys from a Graph alert's evidence."""
    out = set()
    for e in evidence or []:
        if not isinstance(e, dict):
            continue
        t = str(e.get("@odata.type") or "").rsplit(".", 1)[-1]
        if t == "userEvidence" and (e.get("userAccount") or {}).get("azureAdUserId"):
            out.add(("account", str(e["userAccount"]["azureAdUserId"]).lower()))
        elif t == "deviceEvidence":
            for k in ("mdeDeviceId", "azureAdDeviceId"):
                if e.get(k):
                    out.add(("device", str(e[k]).lower()))
            if e.get("deviceDnsName"):
                out.add(("host", str(e["deviceDnsName"]).lower()))
        elif t in ("fileEvidence", "processEvidence"):
            f = e.get("fileDetails") or e.get("imageFile") or {}
            for k in ("sha256", "sha1"):
                if f.get(k):
                    out.add(("hash", str(f[k]).lower()))
        elif t == "ipEvidence" and e.get("ipAddress"):
            out.add(("ip", str(e["ipAddress"]).lower()))
        elif t in ("oauthApplicationEvidence", "cloudApplicationEvidence") and e.get("appId") not in (None, ""):
            out.add(("app", str(e["appId"]).lower()))
    return out


def owner_id(v):
    v = maybe_json(v)
    return str(v.get("objectId")) if isinstance(v, dict) and v.get("objectId") else None


def parse(root, reads):
    """(items, read_rows, problems). Each item: one incident, or one alert outside any incident."""
    inc, alerts, galerts, gincs, seen_reads, problems = {}, {}, {}, {}, [], []
    for rel in reads or []:
        path = inside(root, rel)
        if not path:
            problems.append(f"alert-groups-head.json: read {rel!r} is missing or not under data/")
            continue
        try:
            rec = read_json(path)
        except ValueError as e:
            problems.append(f"{rel} is not valid JSON (cut off?): {e}")
            continue
        if not isinstance(rec, dict) or "http_status" not in rec:
            problems.append(f"{rel} is not a saved read (no http_status)")
            continue
        rows = rows_of(rec.get("result")) if rec.get("http_status") == 200 else []
        seen_reads.append({"read": rel, "status": rec.get("http_status"), "rows": len(rows), "request": rec.get("request")})
        for r in rows:
            if "IncidentNumber" in r:
                inc.setdefault(str(r["IncidentNumber"]), []).append(r)
            elif "SystemAlertId" in r:
                alerts.setdefault(str(r["SystemAlertId"]), []).append(r)
            elif "evidence" in r or "alertWebUrl" in r or "incidentId" in r and "createdDateTime" in r and "title" in r and "classification" in r and "alerts" not in r:
                galerts[str(r.get("id"))] = r
            elif "createdDateTime" in r and ("incidentWebUrl" in r or "alerts" in r or "assignedTo" in r):
                gincs[str(r.get("id"))] = r
    items = []
    in_incident = set()
    for num, rs in inc.items():
        rs = sorted(rs, key=lambda r: when(r.get("TimeGenerated")) or dt.datetime.max.replace(tzinfo=dt.timezone.utc))
        last = rs[-1]
        created = min((when(r.get("CreatedTime")) for r in rs if when(r.get("CreatedTime"))), default=when(rs[0].get("TimeGenerated")))
        first = next((when(r.get("TimeGenerated")) for r in rs
                      if str(r.get("Status") or "").lower() != "new" or owner_id(r.get("Owner"))), None)
        ids = set()
        for r in rs:
            for a in maybe_json(r.get("AlertIds")) or []:
                ids.add(str(a))
        in_incident |= ids
        keys = set()
        for a in ids:
            for ar in alerts.get(a, []):
                keys |= keys_sentinel(ar.get("Entities"))
        items.append({"id": f"incident {num}", "kind": "incident", "source": "sentinel", "ref": num,
                      "title": last.get("Title") or "", "severity": last.get("Severity") or "",
                      "created": created, "first_triage": first, "measurable": True,
                      "status": str(last.get("Status") or ""), "owner": owner_id(last.get("Owner")),
                      "alerts": sorted(ids), "keys": keys})
    for aid, rs in alerts.items():
        if aid in in_incident:
            continue
        rs = sorted(rs, key=lambda r: when(r.get("TimeGenerated")) or dt.datetime.max.replace(tzinfo=dt.timezone.utc))
        keys = set()
        for r in rs:
            keys |= keys_sentinel(r.get("Entities"))
        first = next((when(r.get("TimeGenerated")) for r in rs if str(r.get("Status") or "").lower() not in ("", "new")), None)
        items.append({"id": f"alert {aid}", "kind": "alert", "source": "sentinel", "ref": aid,
                      "title": rs[-1].get("AlertName") or "", "severity": rs[-1].get("AlertSeverity") or rs[-1].get("Severity") or "",
                      "created": when(rs[0].get("TimeGenerated")), "first_triage": first, "measurable": True,
                      "status": str(rs[-1].get("Status") or ""), "owner": None, "alerts": [aid], "keys": keys})
    gin = {}
    for a in galerts.values():
        if a.get("incidentId"):
            gin.setdefault(str(a["incidentId"]), []).append(a)
    for iid, r in gincs.items():
        keys = set()
        for a in gin.get(iid, []) + [a for a in r.get("alerts") or [] if isinstance(a, dict)]:
            keys |= keys_graph(a.get("evidence"))
        items.append({"id": f"Defender incident {iid}", "kind": "incident", "source": "graph", "ref": iid,
                      "title": r.get("displayName") or "", "severity": r.get("severity") or "",
                      "created": when(r.get("createdDateTime")), "first_triage": None, "measurable": False,
                      "status": str(r.get("status") or ""), "owner": "assigned" if r.get("assignedTo") else None,
                      "alerts": sorted(str(a.get("id")) for a in gin.get(iid, [])), "keys": keys})
    for aid, a in galerts.items():
        if str(a.get("incidentId") or "") in gincs:
            continue
        items.append({"id": f"Defender alert {aid}", "kind": "alert", "source": "graph", "ref": aid,
                      "title": a.get("title") or "", "severity": a.get("severity") or "",
                      "created": when(a.get("createdDateTime")), "first_triage": None, "measurable": False,
                      "status": str(a.get("status") or ""), "owner": "assigned" if a.get("assignedTo") else None,
                      "alerts": [aid], "keys": keys_graph(a.get("evidence"))})
    return items, seen_reads, problems


def untriaged(it):
    st = it["status"].lower()
    if st in CLOSED:
        return False
    return st == "new" or (it["kind"] == "incident" and not it["owner"])


def group(items):
    """Connected components over shared entity keys (union-find). An item with no key is a group of its own."""
    parent = list(range(len(items)))

    def find(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i
    by_key = {}
    for i, it in enumerate(items):
        for k in it["keys"]:
            if k in by_key:
                parent[find(i)] = find(by_key[k])
            else:
                by_key[k] = i
    comps = {}
    for i in range(len(items)):
        comps.setdefault(find(i), []).append(items[i])
    return list(comps.values())


def kql(members):
    sent_inc = sorted((m["ref"] for m in members if m["source"] == "sentinel" and m["kind"] == "incident"), key=lambda x: int(x) if x.isdigit() else 0)
    sent_al = sorted({a for m in members if m["source"] == "sentinel" for a in m["alerts"]})
    out = []
    if sent_inc:
        out += ["SecurityIncident", f"| where IncidentNumber in ({', '.join(sent_inc)})",
                "| summarize Created = min(CreatedTime), FirstChange = minif(TimeGenerated, Status != \"New\" or isnotempty(tostring(Owner.objectId))),",
                "            arg_max(TimeGenerated, Status, Owner, Severity) by IncidentNumber"]
    if sent_al:
        if out:
            out.append("")
        out += ["SecurityAlert", "| where SystemAlertId in (" + ", ".join(f'"{a}"' for a in sent_al) + ")",
                "| summarize arg_max(TimeGenerated, Status, AlertName, Entities) by SystemAlertId"]
    calls = [f"GET https://graph.microsoft.com/v1.0/security/{'incidents' if m['kind'] == 'incident' else 'alerts_v2'}/{m['ref']}"
             for m in members if m["source"] == "graph"]
    return "\n".join(out), calls


def build(root):
    """(doc, problems): the alert groups, from the head and the saved reads it names."""
    hp = os.path.join(root, "data", "derived", "alert-groups-head.json")
    try:
        head = read_json(hp)
    except FileNotFoundError:
        return None, ["data/derived/alert-groups-head.json is missing"]
    except ValueError as e:
        return None, [f"data/derived/alert-groups-head.json is not valid JSON (cut off?): {e}"]
    items, reads, problems = parse(root, head.get("reads"))
    scope = {t: {str(v).lower() for v in (head.get("in_scope") or {}).get(t) or []} for t in TYPES}
    left_out = 0
    if any(scope.values()):
        keep = [it for it in items if any(v in scope[t] for t, v in it["keys"])]
        left_out = len(items) - len(keep)
        items = keep
    comps = group(items)
    groups = []
    for members in comps:
        members.sort(key=lambda m: (m["created"] or dt.datetime.max.replace(tzinfo=dt.timezone.utc), m["id"]))
        counts = {}
        for m in members:
            for k in m["keys"]:
                counts[k] = counts.get(k, 0) + 1
        shared = sorted((k for k, n in counts.items() if n > 1), key=lambda k: (TYPES.index(k[0]), k[1]))
        minutes = [int((m["first_triage"] - m["created"]).total_seconds() // 60) for m in members
                   if m["measurable"] and m["first_triage"] and m["created"]]
        unt = [m for m in members if untriaged(m)]
        q, calls = kql(members)
        groups.append({
            "shared": [{"type": t, "value": v} for t, v in shared],
            "entities": [{"type": t, "value": v} for t, v in sorted(counts, key=lambda k: (TYPES.index(k[0]), k[1]))],
            "items": [{"id": m["id"], "kind": m["kind"], "source": m["source"], "title": m["title"], "severity": m["severity"],
                       "created": iso(m["created"]), "first_triage": iso(m["first_triage"]), "status": m["status"],
                       "owner": m["owner"], "untriaged": untriaged(m),
                       "minutes": (int((m["first_triage"] - m["created"]).total_seconds() // 60)
                                   if m["measurable"] and m["first_triage"] and m["created"] else None),
                       "measured": bool(m["measurable"])} for m in members],
            "open": sum(1 for m in members if m["status"].lower() not in CLOSED),
            "untriaged": len(unt),
            "oldest_untriaged": min((iso(m["created"]) for m in unt if m["created"]), default=None),
            "triage": {"measured": len(minutes), "median_minutes": int(statistics.median(minutes)) if minutes else None,
                       "max_minutes": max(minutes) if minutes else None},
            "query": q, "calls": calls})
    groups.sort(key=lambda g: (-g["untriaged"], -len(g["items"]), g["items"][0]["created"] or ""))
    for n, g in enumerate(groups, 1):
        g["id"] = f"G{n}"
    answered = bool(reads) and all(r["status"] == 200 for r in reads)
    measurable = [it for it in items if it["measurable"]]
    nm = None
    if not measurable or any(not it["measurable"] for it in items):
        given = head.get("not_measured") or {}
        nm = {"why": ("no read holds Sentinel's SecurityIncident rows, which keep every change" if not measurable else
                      "the Graph security API keeps only the last update of an incident or alert, not when a person first took it"),
              "access": given.get("access") or SENTINEL_ACCESS, "grants": given.get("grants") or SENTINEL_GRANTS,
              "items": sum(1 for it in items if not it["measurable"])}
    doc = {"reads": [{k: r[k] for k in ("read", "status", "rows")} for r in reads], "listed": answered,
           "left_out_not_in_scope": left_out, "groups": groups,
           "totals": {"items": len(items), "groups": len(groups), "open": sum(g["open"] for g in groups),
                      "untriaged": sum(g["untriaged"] for g in groups),
                      "untriaged_groups": sum(1 for g in groups if g["untriaged"])},
           "not_measured": nm}
    return doc, problems


def describe(g):
    return ", ".join(f"{TYPE_WORDS[s['type']]} {s['value']}" for s in g["shared"]) or "nothing with another item (a group of one)"


def minutes_cell(g, k):
    v = g["triage"][k]
    if v is not None:
        return str(v)
    return "not measured" if any(not m["measured"] for m in g["items"]) else "none triaged yet"


def render_block(doc, root=""):
    t = doc["totals"]
    out = [START, "## Related alerts, grouped by what they share", "",
           "The alerts and incidents in the records read" + (" that share an id in scope" if doc["left_out_not_in_scope"] else "")
           + ", grouped when they share an "
           "account object id, a device id or host name, a file hash, an IP address or an app id, directly or through another "
           "item. An alert inside an incident counts with its incident. Each group is one lead in `ir.md` (Q16) and one "
           "message for the CSIRT channel. Time to triage runs from creation to the first record of an owner or a status "
           "other than New. Nothing here was changed in our systems.", "",
           "Records read: " + "; ".join(f"{W.place(root, r['read'], True)} (status {r['status']}, {r['rows']} rows)" for r in doc["reads"]) + ".", "",
           f"Items: {t['items']}, in {t['groups']} groups; open {t['open']}; untriaged {t['untriaged']}, in "
           f"{t['untriaged_groups']} groups." + (f" Left out as not sharing anything in scope: {doc['left_out_not_in_scope']}."
                                                  if doc["left_out_not_in_scope"] else ""), ""]
    if not doc["listed"]:
        bad = [r for r in doc["reads"] if r["status"] != 200]
        out += [f"NOT ASSESSED in part: {len(bad)} of {len(doc['reads'])} reads did not answer "
                f"({', '.join(str(r['status']) for r in bad) or 'none named'}); the groups cover what answered only.", ""]
    nm = doc.get("not_measured")
    if nm:
        out += [f"Time to triage not measured for {nm['items']} items: {nm['why']}. Closed by: {nm['access']} "
                f"(granted by {nm['grants']}).", ""]
    if doc["groups"]:
        out += ["| Group | Shared | Items | Open | Untriaged | Oldest untriaged | Triage, median minutes | Triage, max minutes | Timed |",
                "|---|---|---|---|---|---|---|---|---|"]
        for g in doc["groups"]:
            tr = g["triage"]
            out.append(f"| {g['id']} | {describe(g)} | {len(g['items'])} | {g['open']} | {g['untriaged']} | "
                       f"{(g['oldest_untriaged'] or '-')[:10]} | {minutes_cell(g, 'median_minutes')} | "
                       f"{minutes_cell(g, 'max_minutes')} | {tr['measured']} of {len(g['items'])} |")
        out.append("")
        for g in doc["groups"]:
            out += [f"**{g['id']}.**", "", "| Item | Created | First triage | Minutes | Status | Owner |", "|---|---|---|---|---|---|"]
            for m in g["items"]:
                out.append(f"| {m['id']} | {(m['created'] or '-')} | {m['first_triage'] or ('pending' if m['untriaged'] else '-')} | "
                           f"{m['minutes'] if m['minutes'] is not None else ('not measured' if not m['measured'] else '-')} | "
                           f"{m['status'] or '-'} | {m['owner'] or 'none'} |")
            out.append("")
    else:
        out += ["No alert or incident in the records read is tied to what is in scope.", ""]
    out.append(END)
    return "\n".join(out)


def with_block(doc, block):
    if START in doc and END in doc:
        return doc[:doc.index(START)] + block + doc[doc.index(END) + len(END):]
    return doc.rstrip("\n") + "\n\n" + block + "\n"


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: alert_groups.py <project>")
    root = sys.argv[1]
    doc, problems = build(root)
    out_p = os.path.join(root, "data", "derived", "alert-groups.json")
    if problems or doc is None:
        for p in problems:
            print("FAILED:", p, file=sys.stderr)
        if os.path.exists(out_p):
            os.remove(out_p)  # no grouping from an earlier run may stay looking like this one's
        sys.exit(1)
    with open(out_p, "w", encoding="utf-8") as f:
        json.dump(doc, f, indent=1, ensure_ascii=False)
    tech_p = os.path.join(root, "technical.md")
    if os.path.isfile(tech_p):
        t = open(tech_p, encoding="utf-8").read()
        with open(tech_p, "w", encoding="utf-8") as f:
            f.write(with_block(t, render_block(doc, root)))
    t = doc["totals"]
    print(f"alert groups: {t['items']} items in {t['groups']} groups; untriaged {t['untriaged']} in {t['untriaged_groups']} groups"
          + ("; time to triage not measured for " + str(doc["not_measured"]["items"]) + " items" if doc["not_measured"] else ""))


if __name__ == "__main__":
    main()
