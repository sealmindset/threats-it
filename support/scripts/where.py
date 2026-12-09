#!/usr/bin/env python3
"""Where a reader looks for a piece of evidence: never where this run keeps it (references/report-standard.md,
"No local references").

The run keeps every read in data/ so the checks can hold each figure to it, and the project's git keeps that trail.
No published document names those files, their folders, the drive or the repository: a reader confirms a figure
where it lives. place() turns a pointer into that place:

  a saved read          by its kind: Microsoft Graph or Azure Resource Manager (the call), Azure Resource Graph,
                        the Activity Log of a subscription, a Log Analytics workspace or Defender advanced hunting
                        (with the query when asked), Jira, AuditGitHub
  an archived page      its URL and the day it was read, from data/raw/FETCH-LOG.tsv or the FETCH-LOG.tsv in the
                        page's own folder (matched by name, or by the SHA-256 of its raw .html, .pdf or .raw)
  anything else         data/derived/places.json, the analyst's own description ({"<file name or path>": "<place>"});
                        without one, UNDESCRIBED, which check_local.py refuses

  python3 -I where.py <project> <pointer> [...]      prints each pointer's place (to check a description)
"""
import glob, hashlib, json, os, re, sys
from urllib.parse import unquote, urlsplit

UNDESCRIBED = "a record of this run (not described)"


def _files(root, ref):
    ref = str(ref or "").strip().strip("`")
    if not ref:
        return []
    for cand in (os.path.join(root, ref), os.path.join(root, "data", ref)):
        hits = sorted(glob.glob(cand))
        if hits:
            return [h for h in hits if os.path.isfile(h)]
    base = os.path.basename(ref)
    return sorted(h for h in glob.glob(os.path.join(root, "data", "**", base), recursive=True) if os.path.isfile(h))


def _fetch_log(root, here=None):
    """{sha256 of the raw page: (url, day)} and {archive name: (url, day)} from FETCH-LOG.tsv: the run's, and the
    one in the archived file's own folder (a folder of framework or vendor pages keeps its own)."""
    by_sha, by_name = {}, {}
    for p in dict.fromkeys(x for x in (os.path.join(root, "data", "raw", "FETCH-LOG.tsv"),
                                         os.path.join(here, "FETCH-LOG.tsv") if here else None) if x):
        if not os.path.isfile(p):
            continue
        for line in open(p, encoding="utf-8", errors="replace"):
            parts = line.rstrip("\n").split("\t")
            if len(parts) < 5:
                continue
            when, sha, url = parts[0], parts[3], parts[4]
            name = None
            if " " in url:
                url, name = url.split(" ", 1)
            by_sha[sha] = (url, when[:10])
            if name:
                by_name[name.strip()] = (url, when[:10])
    return by_sha, by_name


def _places(root):
    p = os.path.join(root, "data", "derived", "places.json")
    try:
        return json.load(open(p, encoding="utf-8")) if os.path.isfile(p) else {}
    except ValueError:
        return {}


def _call(url):
    u = urlsplit(str(url))
    q = "&".join(x for x in unquote(u.query).split("&") if not x.lower().startswith("api-version="))
    return f"GET {unquote(u.path)}" + (f"?{q}" if q else "")


def _code(s):
    s = re.sub(r"\s+", " ", str(s)).strip()
    return f"``{s}``" if "`" in s else f"`{s}`"


def _saved(root, path, with_query, seen):
    try:
        rec = json.load(open(path, encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(rec, dict) or "http_status" not in rec:
        return None
    kind, req = str(rec.get("kind") or ""), rec.get("request")
    url = req if isinstance(req, str) else (req or {}).get("url") if isinstance(req, dict) else None
    if kind in ("graph", "probe") and url:
        return f"Microsoft Graph {_code(_call(url))}"
    if kind.startswith("arm") and kind != "arm_activity_log" and url:
        return f"Azure Resource Manager {_code(_call(url))}"
    if kind == "arm_activity_log" and isinstance(req, dict):
        sub = req.get("subscription") or ", ".join(req.get("subscriptions") or [])
        flt, rg = req.get("filter"), req.get("resourceGroups")
        where = f"the Azure Activity Log of subscription {_code(sub)}" if sub else "the Azure Activity Log"
        if rg:
            where += f" ({len(rg)} resource group{'s' if len(rg) != 1 else ''})"
        if req.get("from") and req.get("to"):
            where += f", {req['from'][:10]} to {req['to'][:10]}"
        return where + (f", filter {_code(flt)}" if with_query and flt and "<" not in str(flt) else "")
    if kind in ("resource_graph", "arg"):
        q = req if isinstance(req, str) else (req or {}).get("query") if isinstance(req, dict) else None
        return "Azure Resource Graph" + (f": {_code(q)}" if with_query and q else "")
    if kind == "log_analytics" and isinstance(req, dict):
        return f"Log Analytics workspace {req.get('workspace')}" + (f": {_code(req['query'])}" if with_query and req.get("query") else "")
    if kind == "defender_hunting":
        q = (req or {}).get("query") if isinstance(req, dict) else None
        return "Defender advanced hunting" + (f": {_code(q)}" if with_query and q else "")
    if kind == "jira" and isinstance(req, dict):
        return "Jira (sntech.atlassian.net)" + (f", JQL {_code(req.get('jql'))}" if with_query and req.get("jql") else "")
    if kind == "auditgithub":
        return "AuditGitHub's findings API"
    if kind == "token_claims":
        return "the Defender reading app's own token"
    if kind in ("derived_from_saved_reads", "derived", "summary") and isinstance(req, dict):
        src = req.get("from") or []
        src = [src] if isinstance(src, str) else src
        parts = []
        for s in src:
            p = place(os.path.dirname(path), re.split(r"\s+\(", str(s))[0], with_query, seen, root=root)
            if p and p != UNDESCRIBED:
                parts.append(p)
        return "; ".join(dict.fromkeys(parts)) or None
    return None


def place(root_or_dir, ref, with_query=False, seen=None, root=None):
    """Where a reader confirms what ref points at. Never a file name, folder or drive."""
    root = root or root_or_dir
    ref = str(ref or "").strip().strip("`")
    if re.match(r"https?://", ref):
        return ref
    seen = set() if seen is None else seen
    if ref in seen:
        return None
    seen.add(ref)
    pm = _places(root)
    if ref in pm or os.path.basename(ref) in pm:
        return pm.get(ref) or pm[os.path.basename(ref)]
    files = _files(root, ref) or _files(root_or_dir, ref)
    if not files:
        return UNDESCRIBED
    out = []
    for f in files[:3]:
        base, ext = os.path.splitext(os.path.basename(f))
        if os.path.basename(f) in pm:
            out.append(pm[os.path.basename(f)])
            continue
        if ext in (".html", ".txt", ".pdf", ".raw"):
            by_sha, by_name = _fetch_log(root, os.path.dirname(f))
            hit = by_name.get(base)
            for raw in (os.path.join(os.path.dirname(f), base + x) for x in (".html", ".pdf", ".raw")):
                if not hit and os.path.isfile(raw):
                    hit = by_sha.get(hashlib.sha256(open(raw, "rb").read()).hexdigest())
            out.append(f"{hit[0]} (read {hit[1]})" if hit else UNDESCRIBED)
            continue
        if ext == ".json":
            p = _saved(root, f, with_query, seen)
            if p:
                out.append(p)
                continue
            if os.path.basename(f) == "attack-ids.json":
                out.append("attack.mitre.org")
                continue
        out.append(UNDESCRIBED)
    return "; ".join(x for x in dict.fromkeys(out) if x)


def places(root, refs, with_query=False):
    """Several pointers, each place once."""
    refs = [refs] if isinstance(refs, str) else list(refs or [])
    return "; ".join(dict.fromkeys(place(root, r, with_query) for r in refs if r)) or UNDESCRIBED


if __name__ == "__main__":
    if len(sys.argv) < 3:
        sys.exit("usage: where.py <project> <pointer> [...]")
    for r in sys.argv[2:]:
        print(f"{r} -> {place(sys.argv[1], r, with_query=True)}")
