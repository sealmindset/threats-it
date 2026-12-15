#!/usr/bin/env python3
"""Network detection (ExtraHop): writes ndr.md, the technical companion, and ndr-brief.md, the same result in plain
English for readers with no technical background, from one set of files, so the two cannot disagree.

  python3 -I ndr_build.py <project>

Reads data/derived/ndr-head.json, which the analyst writes:
  {"title": "<the threat, as the documents name it>", "as_of": "YYYY-MM-DD",
   "feed": "<where the indicators came from, in words a reader can follow; a public URL and the day it was read>",
   "raw": "data/raw/ndr-<date>" (optional: the newest data/raw/ndr-*/ otherwise), "limits": ["..."] (optional)}
and from the raw folder what extrahop.py saved for each console it searched (the appliance: extrahop-access.json,
extrahop-summary.json and extrahop_* reads; RevealX 360: the same with revealx360). Each console numbers its own
detections, and both can report the same sensor's traffic, so each is reported on its own and nothing is added
across them: a count from one console is never summed with the other's.
Writes data/derived/ndr.json (the figures both documents use), ndr.md and ndr-brief.md. check_ndr.py holds them to it.

Neither document names a file of the run (references/report-standard.md, "No local references"): each read is given as
the ExtraHop call a reader repeats. User names on detection participants and device names are never printed (a device
name can carry a person's name): each is left to ExtraHop, under the detection or device id.
A summary that says ExtraHop was not set up gives two short documents that say so; nothing reads as "none found".
"""
import collections, datetime as dt, glob, json, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import extrahop as X  # noqa: E402  (one definition of which indicator kinds the search takes)

API = "/api/v1"


def read_json(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def raw_dir(root, head):
    if head.get("raw"):
        return os.path.join(root, head["raw"])
    found = sorted(glob.glob(os.path.join(root, "data", "raw", "ndr-*", "")))
    return found[-1] if found else None


def saved(raw, name):
    p = os.path.join(raw, f"{name}.json")
    return read_json(p) if os.path.isfile(p) else None


def n(x):
    return f"{x:,}"


def ms_day(ms):
    return dt.datetime.fromtimestamp(ms / 1000, dt.timezone.utc).strftime("%Y-%m-%d %H:%M")


def cell(s):
    return " ".join(str(s).replace("|", "\\|").split())


def rows_of(result):
    if isinstance(result, list):
        return len(result)
    if isinstance(result, dict) and isinstance(result.get("records"), list):
        return len(result["records"])
    return "-"


CONSOLES = (("extrahop", "ExtraHop appliance"), ("revealx360", "RevealX 360"))


def unsearched(sm, ioc, prefix):
    """(the indicator kinds the search did not take, a problem). A summary from 1.23.1 on records them; an older one
    did not, and the project's ioc.json says, when it holds exactly what that search counted. Otherwise the build
    stops rather than let a kind read as searched."""
    if "terms_not_searched" in sm:
        return sm["terms_not_searched"] or {}, None
    if ioc is not None:
        ips, prefixes, other = X.terms_of(ioc)
        got = {"ips": len(ips), "ip_prefixes": len(prefixes), "other": len(other)}
        if all((sm.get("terms") or {}).get(k, 0) == v for k, v in got.items()):
            return X.unsearched_of(ioc), None
    return {}, (f"{prefix}-summary.json does not record which indicator kinds were not searched, and "
                f"data/derived/ioc.json {'is missing' if ioc is None else 'does not hold what that search counted'}: "
                f"run extrahop.py hunt again, or restore the ioc.json it searched")


def console(raw, prefix, label, ioc=None):
    """(one console's figures, a problem): None, None when extrahop.py wrote nothing for it."""
    acc = saved(raw, f"{prefix}-access") or {}
    sm = saved(raw, f"{prefix}-summary") or {}
    if not acc and not sm:
        return None, None
    c = {"prefix": prefix, "label": label}
    off = next((x for x in (acc, sm) if x.get("set_up") is False or x.get("searched") is False), None)
    if off:
        c.update(searched=False, set_up=off.get("set_up") is not False, why=off.get("why", "no URL or key"))
        return c, None
    if not sm:
        return None, f"{prefix}-summary.json is missing: run extrahop.py hunt first"
    c["searched"] = c["set_up"] = True
    c["appliance"] = acc.get("appliance") or {}
    c["threat_collections"] = acc.get("threat_collections")
    c["window"], c["terms"] = sm["window"], sm["terms"]
    c["terms_not_searched"], prob = unsearched(sm, ioc, prefix)
    if prob:
        return c, prob
    c["detections"], c["complete"] = sm["detections"], sm["detections_complete"]
    c["devices_complete"] = sm.get("devices_complete", True)
    c["records"] = sm["records"]
    hunt_gaps = sm.get("not_assessed") or []
    # the access probe and the hunt name the same records gap: keep the hunt's
    gaps = [x for x in acc.get("not_assessed") or [] if not (x["what"] == "records search" and any(y["what"] == "flow, DNS and HTTP records" for y in hunt_gaps))]
    c["not_assessed"] = [dict(x, console=label) for x in gaps + hunt_gaps]
    c["failed"] = [x for x in sm.get("failed_queries") or [] if x.get("kind") != "no access"]
    allx = (saved(raw, f"{prefix}_detections") or {}).get("result") or []
    dets = (saved(raw, f"{prefix}_ioc_detections") or {}).get("result") or []
    devs = (saved(raw, f"{prefix}_ioc_devices") or {}).get("result") or []
    recs = (saved(raw, f"{prefix}_ioc_records") or {}).get("result") or []
    first = next((r for r in (saved(raw, f"{prefix}_{x}") for x in ("info", "detections_p0")) if r), None)
    c["tls"] = (first or {}).get("request", {}).get("tls")
    c["ioc_detections"] = [{
        "console": label, "id": d.get("id"), "type": d.get("type"), "title": d.get("title"),
        "start": ms_day(d["start_time"]) if d.get("start_time") else "", "risk": d.get("risk_score"),
        "status": d.get("status") or "none set", "terms": d.get("ioc_terms") or [],
        "participants": [f"{p.get('role')} {p.get('object_type')} "
                         + (str(p.get("object_value")) if p.get("object_type") == "ipaddr" else f"id {p.get('object_id')}")
                         for p in d.get("participants") or []],
        "users": sum(1 for p in d.get("participants") or [] if p.get("username"))} for d in dets]
    c["ioc_devices"] = [{"console": label, "id": d.get("id"), "address": d.get("ipaddr4") or d.get("ipaddr6") or "",
                         "terms": d.get("ioc_terms") or []} for d in devs]
    c["ioc_records"] = dict(collections.Counter(t for r in recs for t in r.get("ioc_terms") or []))
    c["ioc_records_total"] = len(recs)
    k = {"total": len(allx), "no_status": sum(1 for d in allx if not d.get("status")),
         "assigned": sum(1 for d in allx if d.get("assignee")), "ticketed": sum(1 for d in allx if d.get("ticket_id")),
         "resolved": sum(1 for d in allx if d.get("resolution")), "risk80": sum(1 for d in allx if (d.get("risk_score") or 0) >= 80),
         "types": collections.Counter(str(d.get("type")) for d in allx).most_common(10)}
    k["unassigned"] = k["total"] - k["assigned"]
    c["context"] = k
    reads = []
    for p in sorted(glob.glob(os.path.join(raw, f"{prefix}_*.json"))):
        r = read_json(p)
        if r.get("kind") != prefix:
            continue
        q = r["request"]
        reads.append({"name": r["name"][len(prefix) + 1:], "call": f"{q['method']} {q['path']}", "body": q.get("body"),
                      "status": r["http_status"], "rows": rows_of(r["result"])})
    page_no = lambda r: int(r["name"].rsplit("_p", 1)[1]) if r["name"].startswith("detections_p") else -1
    c["reads"] = sorted(reads, key=lambda r: (r["name"].startswith("detections_p"), page_no(r), r["name"]))
    return c, None


def records_state(on):
    states = {c["records"] for c in on}
    if states == {"searched"}:
        return "searched"
    if all(x.startswith("not searched") for x in states):
        return next(iter(states))
    return "partial" if "partial" in states else "not assessed"


def assemble(root):
    """(figures, problems)."""
    hp = os.path.join(root, "data", "derived", "ndr-head.json")
    if not os.path.isfile(hp):
        return None, ["data/derived/ndr-head.json is missing"]
    head = read_json(hp)
    probs = [f"ndr-head.json needs {k}" for k in ("title", "as_of") if not head.get(k)]
    raw = raw_dir(root, head)
    if not raw or not os.path.isdir(raw):
        return None, probs + ["no data/raw/ndr-*/ folder: run extrahop.py access and hunt first"]
    f = {"title": head.get("title"), "as_of": head.get("as_of"), "feed": head.get("feed") or "", "limits": head.get("limits") or []}
    ip = os.path.join(root, "data", "derived", "ioc.json")
    ioc = read_json(ip) if os.path.isfile(ip) else None
    cons = []
    for prefix, label in CONSOLES:
        c, prob = console(raw, prefix, label, ioc)
        probs += [prob] if prob else []
        cons += [c] if c else []
    if not cons and not probs:
        probs.append("extrahop-summary.json is missing: run extrahop.py hunt first")
    if probs:
        return (None if not cons else f), probs
    f["consoles"] = cons
    on = [c for c in cons if c["searched"]]
    f["unsearched"] = [c for c in cons if not c["searched"]]
    f["set_up"] = bool(on)
    if not on:
        f["not_set_up"] = not any(c["set_up"] for c in cons)
        f["why"] = "; ".join(f"{c['label']}: {c['why']}" if len(cons) > 1 else c["why"] for c in cons)
        return f, probs
    f["window"], f["terms"] = on[0]["window"], on[0]["terms"]
    f["terms_total"] = sum(f["terms"].values())
    f["terms_not_searched"] = on[0]["terms_not_searched"]
    # Figures: one console's are its own. With more than one, no figure spans them: both can report the same sensor's
    # traffic, so a sum would count it twice. Every text reads each console's own figure (c[...]) instead.
    one = on[0] if len(on) == 1 else None
    f["detections"] = one["detections"] if one else None
    f["complete"] = all(c["complete"] for c in on)
    f["devices_complete"] = all(c["devices_complete"] for c in on)
    f["records"] = records_state(on)
    f["not_assessed"] = [x for c in on for x in c["not_assessed"]]
    f["failed"] = [x for c in on for x in c["failed"]]
    f["ioc_detections"] = [x for c in on for x in c["ioc_detections"]]
    f["ioc_devices"] = [x for c in on for x in c["ioc_devices"]]
    f["ioc_records_total"] = one["ioc_records_total"] if one else None
    f["context"] = one["context"] if one else None
    return f, probs


KIND = {"web_terms": "web request terms (paths, parameters or user agents)", "asns": "network numbers (ASNs)"}


def not_searched_terms(f):
    """'5 web request terms (...) and 2 network numbers (ASNs)': what the indicator file held that ExtraHop was not searched for."""
    return " and ".join(f"{n(k)} {KIND.get(key, key.replace('_', ' '))}" for key, k in f["terms_not_searched"].items())


def pl(k, word):
    """'1 detection', '2 detections', '0 records'."""
    return f"{n(k)} {word}" + ("" if k == 1 else "s")


def where(c):
    return "the ExtraHop appliance" if c["prefix"] == "extrahop" else c["label"]


def per_console(on, fn):
    """'<console> <figure>, <console> <figure>': each console's own figure, never a sum of them."""
    return ", ".join(f"{c['label']} {fn(c)}" for c in on)


def console_hits(c):
    return bool(c["ioc_detections"] or c["ioc_devices"] or c["ioc_records_total"])


def hits(f):
    return any(console_hits(c) for c in f["consoles"] if c["searched"])


def verdict(f):
    if not f["set_up"]:
        if f["not_set_up"]:
            return "NOT ASSESSED: ExtraHop is not set up for this run, so no network detection was searched."
        return f"NOT ASSESSED: ExtraHop was not searched ({f['why']})."
    gaps = (not f["complete"]) or (not f["devices_complete"]) or f["records"] != "searched" or f["unsearched"]
    on = [c for c in f["consoles"] if c["searched"]]
    multi = len(on) > 1
    if hits(f):
        if multi:
            return ("FOUND: " + "; ".join(f"in {where(c)}, {pl(len(c['ioc_detections']), 'detection')}, "
                                          f"{pl(len(c['ioc_devices']), 'device')} and {pl(c['ioc_records_total'], 'record')}"
                                          for c in on)
                    + " name an indicator. Each console's figures are its own: the same traffic can be seen by both, so "
                    "they are not added" + (" (some parts not assessed, section 3)" if gaps else "") + ".")
        return (f"FOUND: {pl(len(f['ioc_detections']), 'detection')}, {pl(len(f['ioc_devices']), 'device')} and "
                f"{pl(f['ioc_records_total'], 'record')} name an indicator" + (" (some parts not assessed, section 3)" if gaps else "") + ".")
    read = (f"{per_console(on, lambda c: n(c['detections']))} read" if multi else f"{n(f['detections'])} read")
    if not f["complete"]:
        return f"NOT ASSESSED: the detections were not all read ({read}), so this is not a clean result."
    if multi:
        return ("NONE FOUND in the detections: no detection in the window names an indicator ("
                + per_console(on, lambda c: n(c["detections"]) + " detections") + ")"
                + ("; records were not searched (section 3)" if f["records"] != "searched" else "")
                + "".join(f"; {c['label']} was not searched (section 3)" for c in f["unsearched"]) + ".")
    return (f"NONE FOUND in the detections: none of the {n(f['detections'])} detections in the window names an indicator"
            + ("; records were not searched (section 3)" if f["records"] != "searched" else "")
            + "".join(f"; {c['label']} was not searched (section 3)" for c in f["unsearched"]) + ".")


def describe(c):
    a = c["appliance"]
    if c["prefix"] == "revealx360":
        return (f"- **RevealX 360:** ExtraHop {a.get('platform', '')} {a.get('version', '')}, ExtraHop's cloud console, read through "
                "its REST API with an API credential exchanged for a token (kept in memory only), with GET, and POST only to its "
                f"search calls. TLS: {c['tls'] or 'not recorded'}.")
    return (f"- **Appliance:** ExtraHop {a.get('platform', '')} {a.get('version', '')}, read through its REST API with GET, and POST only "
            f"to its search calls. TLS: {c['tls'] or 'not recorded'}.")


def reads_table(c):
    out = ["| Read | ExtraHop call | Status | Rows |", "|---|---|---|---|"]
    pages = [r for r in c["reads"] if r["name"].startswith("detections_p")]
    for r in [r for r in c["reads"] if not r["name"].startswith("detections_p")]:
        body = r["body"]
        b = "" if body is None else " " + cell(json.dumps({k: v for k, v in body.items() if k not in ("from", "until")}))
        st = f"HTTP {r['status']}" if isinstance(r["status"], int) else r["status"]
        rows = r["rows"] if isinstance(r["rows"], str) else n(r["rows"])
        out.append(f"| {cell(r['name'].replace('_', ' '))} | `{r['call']}`{b} | {st} | {rows} |")
    if pages:
        sts = sorted({f"HTTP {x['status']}" if isinstance(x["status"], int) else str(x["status"]) for x in pages})
        out.append(f"| detections in the window | `POST {API}/detections/search` from and until the window, in pages of 1,000 | "
                   f"{', '.join(sts)} ({n(len(pages))} pages) | {n(sum(x['rows'] for x in pages if isinstance(x['rows'], int)))} |")
    return out


def records_line(c):
    if c["records"] == "searched":
        out = [f"{n(c['ioc_records_total'])} records name an indicator."]
        if c["ioc_records"]:
            out += ["", "| Indicator | Records |", "|---|---|"] + [f"| {cell(k)} | {n(v)} |" for k, v in sorted(c["ioc_records"].items())]
        return out
    if c["records"] == "partial":
        return [f"NOT ASSESSED in full: {n(c['ioc_records_total'])} records came back, and they are not all of them (section 3)."]
    if c["records"].startswith("not searched"):
        return ["Not searched: the threat names no address, name or hash to search records for."]
    return ["NOT ASSESSED: the records could not be read here (section 3)."]


def render(f):
    title = f"Network detection (ExtraHop): {f['title']}"
    out = ["---", f'title: "{title}"', f'subtitle: "Technical companion to ndr-brief.md · as of {f["as_of"]}"', "---", "",
           f"# {title}", "", f"**Verdict:** {verdict(f)}", ""]
    if not f["set_up"]:
        what = (f"Nothing. ExtraHop is not set up for this run: {f['why']}. No request was sent." if f["not_set_up"]
                else f"Nothing. ExtraHop was not searched: {f['why']}.")
        out += ["## What was searched", "", what, "",
                "## Limits", "",
                "- Network detection is NOT ASSESSED for this threat. That is not a finding that no system contacted an indicator.",
                *[f"- {x}" for x in f["limits"]], ""]
        return "\n".join(out)
    on = [c for c in f["consoles"] if c["searched"]]
    multi = len(f["consoles"]) > 1
    w, t = f["window"], f["terms"]
    each = (lambda fn: per_console(on, fn)) if len(on) > 1 else (lambda fn: fn(on[0]))
    out += ["## 1. What was searched", ""]
    out += [describe(c) for c in on]
    out += [f"- **{c['label']}:** not searched: {c['why']}." for c in f["unsearched"]]
    out += [f"- **Window:** {w['from']} to {w['until']} (UTC days, both included).",
            f"- **Indicators:** {n(f['terms_total'])} in all: {n(t['ips'])} addresses, {n(t['ip_prefixes'])} address prefixes and "
            f"{n(t['other'])} names and hashes" + (f", from {f['feed']}." if f["feed"] else "."),
            "- **Matching:** an address matches whole (10.0.0.1 is not 10.0.0.12), a prefix at the start of an address, and a name or "
            "hash in any case anywhere in the detection (its participants and properties)."]
    if f["terms_not_searched"]:
        out.append(f"- **Not searched:** {not_searched_terms(f)} from the indicator file. This search takes addresses, address "
                   "prefixes, domains, file hashes and file names only, so these are not among the indicators above and nothing here "
                   "says whether ExtraHop saw them.")
    tcs = [(c["label"], c["threat_collections"]) for c in on]
    if len(on) == 1 and on[0]["prefix"] == "extrahop":
        out.append(f"- **Threat collections loaded on the appliance:** {n(tcs[0][1]) if tcs[0][1] is not None else 'not read'}.")
    else:
        out.append("- **Threat collections loaded:** " + "; ".join(f"{lb}: {n(x) if x is not None else 'not read'}" for lb, x in tcs) + ".")
    if multi:
        out.append("- **Each console numbers its own detections and devices**, so each was searched, and each row below names its console.")
    for c in on:
        out += ["", "### Reads" + (f": {c['label']}" if multi else ""), ""] + reads_table(c)
    col = " Console |" if multi else ""
    sep = "---|" if multi else ""
    out += ["", "## 2. Result", "", f"### Detections naming an indicator: {each(lambda c: n(len(c['ioc_detections'])))}", ""]
    if f["ioc_detections"]:
        out += [("Where to look: the console in each row (the ExtraHop appliance or RevealX 360), Detections, by detection id, or "
                 "`GET /api/v1/detections/<id>` on that console." if multi else
                 "Where to look: the ExtraHop console, Detections, by detection id, or `GET /api/v1/detections/<id>`."), "",
                "| Detection id | Type | Title | Start (UTC) | Risk | Status | Indicator | Participants |" + col,
                "|---|---|---|---|---|---|---|---|" + sep]
        out += [f"| {d['id']} | {cell(d['type'])} | {cell(d['title'])} | {d['start']} | {d['risk']} | {cell(d['status'])} | "
                f"{cell(', '.join(d['terms']))} | {cell('; '.join(d['participants']))} |" + (f" {d['console']} |" if multi else "")
                for d in f["ioc_detections"]]
        users = sum(d["users"] for d in f["ioc_detections"])
        if users:
            out += ["", f"Participants that carry a user name: {n(users)}. Names are not printed here: ExtraHop shows them under the detection id."]
    elif f["complete"]:
        out.append(f"None of the {n(f['detections'])} detections in the window names an indicator; every page was read." if len(on) == 1
                   else f"No detection in the window names an indicator ({each(lambda c: n(c['detections']))}); every page was read.")
    else:
        out.append(f"NOT ASSESSED: the detections were not all read ({each(lambda c: n(c['detections']))} read). The ones read name none, which is not "
                   "a clean result.")
    out += ["", f"### Devices with an indicator address: {each(lambda c: n(len(c['ioc_devices'])))}", ""]
    if f["ioc_devices"]:
        out += [("Where to look: the console in each row, Assets, by device id, or `GET /api/v1/devices/<id>` on that console. Device "
                 "names are not printed here." if multi else
                 "Where to look: the ExtraHop console, Assets, by device id, or `GET /api/v1/devices/<id>`. Device names are not printed here."), "",
                "| Device id | Address | Indicator |" + col, "|---|---|---|" + sep]
        out += [f"| {d['id']} | {d['address']} | {cell(', '.join(d['terms']))} |" + (f" {d['console']} |" if multi else "")
                for d in f["ioc_devices"]]
    elif not t["ips"]:
        out.append("Not searched: the threat names no address.")
    else:
        out.append("None in the window." if f["devices_complete"] else "NOT ASSESSED: not every address was searched.")
    out += ["", "### Flow, DNS and HTTP records naming an indicator", ""]
    if multi:
        for c in on:
            lines = records_line(c)
            out += [f"- **{c['label']}:** {lines[0]}"] + lines[1:]
    else:
        out += records_line(on[0])
    out += ["", "## 3. Not assessed", ""]
    gaps = [f"- **{(x['console'] + ': ') if multi else ''}{x['what']}** ({x['status']}: {x['why']}). Closes with {x['closes_with']}."
            for x in f["not_assessed"]]
    gaps += [f"- **{c['label']}:** not searched ({c['why']})." for c in f["unsearched"]]
    if f["terms_not_searched"]:
        gaps.append(f"- **{not_searched_terms(f)}** (not searched: this search does not take them). Closes with a search of "
                    "ExtraHop's flow, DNS and HTTP records for them, where those records can be read (the console's Records).")
    gaps += [f"- **{x['query']}** in {x['where']}: " + ("PARTIAL" if x.get("kind") == "partial" else "FAILED") + f" ({x['status']})."
             for x in f["failed"]]
    out += gaps or ["Nothing: every read answered."]
    out += ["", "## 4. The rest of the window", ""]
    for c in on:
        x = c["context"]
        out.append(f"- **{'Detections in the window' if not multi else c['label'] + ', detections in the window'}:** {n(x['total'])}. "
                   f"No status set: {n(x['no_status'])}. Assigned to someone: {n(x['assigned'])}; assigned to no one: {n(x['unassigned'])}. "
                   f"With a ticket: {n(x['ticketed'])}. With a resolution: {n(x['resolved'])}. Risk 80 or more: {n(x['risk80'])}.")
    if len(on) > 1:
        out.append("- **The consoles are not added together.** The same traffic can raise a detection in each, and both can "
                   "report the same sensor, so a sum would count it twice.")
    out += ["- Whether these are reviewed somewhere else (a ticketing system, another console) was not read.", ""]
    if len(on) == 1:
        if on[0]["context"]["types"]:
            out += ["| Detection type | Detections |", "|---|---|"] + [f"| {cell(a)} | {n(b)} |" for a, b in on[0]["context"]["types"]] + [""]
    else:
        per = [dict(c["context"]["types"]) for c in on]
        top = collections.Counter()
        for d in per:
            top.update(d)
        if top:
            out += ["| Detection type | " + " | ".join(c["label"] for c in on) + " |", "|---|" + "---|" * len(on)]
            out += [f"| {cell(a)} | " + " | ".join(n(d.get(a, 0)) if a in d else "not in its top 10" for d in per) + " |"
                    for a, _ in top.most_common(10)] + [""]
    out += ["## 5. Limits", "",
            "- ExtraHop sees only the traffic its sensors are placed on, and only for as long as it keeps it.",
            "- A detection is what ExtraHop chose to raise. No detection naming an indicator is not proof that no system contacted one"
            + (", and the records that would show each connection were not searched." if f["records"] != "searched" else "."),
            "- Whether each detection is an attack is not judged here.",
            "- User names and device names are not printed; ExtraHop shows them under the detection and device ids."]
    if len(on) > 1:
        out.append("- The appliance and RevealX 360 each number their own detections, and the same traffic can raise a detection in each, "
                   "so every figure here is one console's own and none is added across the two.")
    out += [*[f"- {x}" for x in f["limits"]], ""]
    return "\n".join(out)


def render_brief(f):
    title = f"Network detection (ExtraHop): {f['title']}"
    out = ["---", f'title: "{title}: briefing"', f'subtitle: "Plain-English briefing · technical companion: ndr.md · as of {f["as_of"]}"',
           "---", "", f"# {title}: briefing", "", "Every figure here is in the technical companion, ndr.md, with where to confirm it.", "",
           "## What are we talking about?", "",
           "ExtraHop is a system that watches network traffic inside our network and raises an alert, called a detection, when it sees "
           "something suspicious. A threat report names signs that an attack is under way, such as the internet addresses and web names "
           "the attacker uses. These are called indicators."]
    if not f["set_up"]:
        why = "ExtraHop is not set up for this run" if f["not_set_up"] else "ExtraHop could not be reached for this run"
        out += ["", "## What is the problem?", "", f"{why}, so it was not searched for this threat.", "",
                "## What happens if we don't act?", "", "This threat's indicators stay unsearched in ExtraHop.", "",
                "## Are there benefits beyond this?", "", "Once ExtraHop is set up, every later threat search includes it with no extra step.", "",
                "## What is involved in resolving it?", "",
                "- An API credential that may read ExtraHop (the appliance on our network, or its cloud service), from the ExtraHop "
                "administrator.", "",
                "## What we are not claiming", "", "- Not searched is not the same as nothing found.", *[f"- {x}" for x in f["limits"]], ""]
        return "\n".join(out)
    on = [c for c in f["consoles"] if c["searched"]]
    w, multi = f["window"], len(on) > 1
    place = lambda c: "our appliance" if c["prefix"] == "extrahop" else c["label"]
    who = ("our ExtraHop appliance and RevealX 360, ExtraHop's cloud service," if len(on) > 1
           else "RevealX 360, ExtraHop's cloud service," if on[0]["prefix"] == "revealx360" else "it")
    out[-1] += (f" We searched ExtraHop for {n(f['terms_total'])} indicators" + (f" from {f['feed']}" if f["feed"] else "")
                + f", in every detection {who} raised from {w['from']} to {w['until']}.")
    if len(on) > 1:
        out[-1] += " Each keeps its own detections, so both were searched."
    if f["terms_not_searched"]:
        out[-1] += (f" The search does not take every kind of indicator: {not_searched_terms(f)} were not searched, so nothing here "
                    "says whether ExtraHop saw them.")
    out += ["", "## What is the problem?", ""]
    def found_in(c):
        nd, nv, nr = len(c["ioc_detections"]), len(c["ioc_devices"]), c["ioc_records_total"]
        return [x for x in (f"{pl(nd, 'detection')} that name{'s' if nd == 1 else ''} one of this threat's indicators" if nd else "",
                            f"{pl(nv, 'device')} on our network that used one of its addresses" if nv else "",
                            f"{pl(nr, 'connection record')} that name{'s' if nr == 1 else ''} one" if nr else "") if x]
    found = hits(f)
    if not multi:
        if found:
            out.append("ExtraHop holds " + ", and ".join(found_in(on[0])) + ". Each needs a person to confirm whether it is the attack.")
        if not f["complete"]:
            out.append(f"The search did not finish: {n(f['detections'])} detections were read and the rest were not, so this is not a clean result.")
        elif not found:
            out.append(f"None of the {n(f['detections'])} detections ExtraHop raised in that time names one of this threat's indicators.")
    else:
        for c in on:
            if found_in(c):
                out.append(f"{place(c)[0].upper() + place(c)[1:]} holds " + ", and ".join(found_in(c)) + ".")
            if not c["complete"]:
                out.append(f"The search of {place(c)} did not finish: {n(c['detections'])} detections were read and the rest were not, "
                           "so this is not a clean result.")
            elif not found_in(c):
                out.append(f"None of the {n(c['detections'])} detections {place(c)} raised in that time names one of this threat's indicators.")
        if found:
            out.append("Each needs a person to confirm whether it is the attack. The two can be the same traffic, seen by each, so "
                       "their figures are not added.")
    for u in f["unsearched"]:
        out.append(f"{u['label']} could not be searched, so what it holds for this threat is unknown.")
    if f["records"] not in ("searched", "not searched (no IOC terms)"):
        out.append("ExtraHop's record of each individual connection could not be searched, so a connection that raised no detection is "
                   "not ruled out.")
    rest = [(f"{n(c['context']['unassigned'])} of the {n(c['context']['total'])} detections "
             + (f"{place(c)} raised " if multi else "") + "in that time are assigned to no one, and "
             f"{n(c['context']['ticketed'])} have a ticket") for c in on if c["context"]["total"]]
    if rest:
        out += ["", "Separately, " + "; ".join(rest) + "."]
    unassigned = [c for c in on if c["context"]["unassigned"]]
    out += ["", "## What happens if we don't act?", ""]
    if found:
        out.append("The detections stay unconfirmed. If one is the attack, whatever access it shows stays in the attacker's hands until "
                   "someone looks. What the clean-up would cost cannot be told from ExtraHop alone.")
    else:
        out.append("Nothing found here needs action for this threat."
                   + (" What was not searched stays unknown." if f["not_assessed"] or f["failed"] or not f["complete"] or f["unsearched"] else ""))
    if unassigned:
        out.append("Detections assigned to no one are signals no one has been asked to act on: "
                   + " and ".join(f"{n(c['context']['unassigned'])}" + (f" in {place(c)}" if multi else "") for c in unassigned)
                   + " in this window.")
    out += ["", "## Are there benefits beyond this?", ""]
    premium = any("Premium Investigation" in x["closes_with"] for x in f["not_assessed"])
    if any("RevealX 360" in x["closes_with"] for x in f["not_assessed"]):
        out.append("Read access to the connection records (kept in RevealX 360, ExtraHop's cloud service"
                   + ("; ExtraHop opens them to this search only with its Premium Investigation option" if premium else "")
                   + ") would let every later threat search look at each connection, not only at the detections.")
    out.append("The same search runs again for any later threat with no new access.")
    out += ["", "## What is involved in resolving it?", ""]
    acts = []
    if found and not multi:
        c0 = on[0]
        acts.append(f"The security operations team confirms or rules out each of the "
                    f"{n(len(c0['ioc_detections']) + len(c0['ioc_devices']) + c0['ioc_records_total'])} items in section 2 of ndr.md.")
    elif found:
        acts.append("The security operations team confirms or rules out each detection, device and record in section 2 of ndr.md, "
                    "console by console.")
    seen = set()
    for x in f["not_assessed"]:
        if x["closes_with"] in seen:
            continue
        seen.add(x["closes_with"])
        acts.append(f"{(x['console'] + ', ') if len(on) > 1 else ''}{x['what']}: {x['closes_with']}."
                    if len(on) > 1 else f"{x['what'][0].upper() + x['what'][1:]}: {x['closes_with']}.")
    acts += [f"{u['label']}: {u['why']}." for u in f["unsearched"]]
    acts += [f"Run the search again once {x['query']} answers (it ended with {x['status']})." for x in f["failed"]]
    acts += [f"Someone is made responsible for the {n(c['context']['unassigned'])} detections assigned to no one"
             + (f" in {place(c)}" if multi else "") + "." for c in unassigned]
    out += [f"- {x}" for x in acts] or ["- Nothing for this threat."]
    if premium:
        out.append("- Premium Investigation is an ExtraHop licence option. Whether we already have it, and what it would cost, was not checked.")
    out.append("- Whether any of this has a cost was not checked.")
    out += ["", "## What we are not claiming", "",
            "- That no system contacted these indicators. ExtraHop sees only the traffic its sensors watch, and keeps it for a limited time.",
            "- That any detection is or is not the attack. That is for the security operations team to confirm.",
            "- No evidence of a connection is not the same as no connection."]
    if len(on) > 1:
        out.append("- That the two consoles' detections are separate events: the same traffic can raise a detection in each.")
    out += [*[f"- {x}" for x in f["limits"]], ""]
    return "\n".join(out)


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: ndr_build.py <project>")
    root = sys.argv[1]
    f, problems = assemble(root)
    if problems:
        for p in problems:
            print("FAILED:", p, file=sys.stderr)
        for stale in ("ndr.md", "ndr-brief.md", os.path.join("data", "derived", "ndr.json")):
            if os.path.exists(os.path.join(root, stale)):
                os.remove(os.path.join(root, stale))
        sys.exit(1)
    with open(os.path.join(root, "data", "derived", "ndr.json"), "w", encoding="utf-8") as fh:
        json.dump(f, fh, indent=1, ensure_ascii=False)
    with open(os.path.join(root, "ndr.md"), "w", encoding="utf-8") as fh:
        fh.write(render(f))
    with open(os.path.join(root, "ndr-brief.md"), "w", encoding="utf-8") as fh:
        fh.write(render_brief(f))
    print(f"wrote ndr.md and ndr-brief.md: {verdict(f)}")


if __name__ == "__main__":
    main()
