#!/usr/bin/env python3
"""Read-only ExtraHop reads (network detection and response) for one threat.

  python3 -I extrahop.py <outdir> access
  python3 -I extrahop.py <outdir> hunt <ioc.json> [--since YYYY-MM-DD] [--until YYYY-MM-DD]

Settings: the environment first, then ~/.claude/threats-it/extrahop.json (local, never committed; THREATS_IT_EXTRAHOP
names another file):
  EXTRAHOP_URL         url         https://<the appliance's name>. http:// only for 127.0.0.1 (the test stand-in).
  EXTRAHOP_API_KEY     key_file    the key, or a file with the line EXTRAHOP_API_KEY=...
  EXTRAHOP_CA_FILE     ca_file     the CAs that sign the appliance's certificate (PEM); default: this Python's list
  EXTRAHOP_PIN_SHA256  pin_sha256  only for an appliance whose certificate has EXPIRED. The chain and the name are
      checked first; when the only fault is the expiry, the connection is used only if the certificate's SHA-256
      equals the pin, and the key is sent only after that check. Every saved read records how TLS was checked.
Read-only: GET, and POST only to the search endpoints in READ_POSTS; nothing else is ever sent. The key goes in the
Authorization header only: no saved file, printed line or error text carries it.

access  extrahop_info (platform, version), extrahop_networks, extrahop_threatcollections (threat intelligence loaded
        on the appliance: its indicators are what ExtraHop itself matches traffic against), and one small probe each
        of detections, devices and records search: what this key can read, in the answer's own words.
hunt    extrahop_detections        every detection in the window (paged)
        extrahop_ioc_detections    those naming an IOC: a participant's address or name, or any property
        extrahop_ioc_devices       devices with an IOC address, active in the window
        extrahop_ioc_records       flow, DNS and HTTP records naming an IOC, when this appliance holds records
        extrahop-summary.json      counts, hits, and what was not assessed with what closes it
Records kept in RevealX 360 (HTTP 422, "query for records from RevealX Cloud Control Plane") are NOT ASSESSED here:
they close with read access to the RevealX 360 REST API. A detection names what ExtraHop saw; no detection is not
proof that nothing happened (ExtraHop sees only the traffic its sensors are placed on, for as long as it keeps it).

Exit 0: everything answered. 3: a read failed for a reason a re-run may fix (stop and ask). 4: something could not be
read for lack of access or because it is kept elsewhere (named, with what closes it; the run continues).
2: not set up (no URL or key: extrahop-access.json, or extrahop-summary.json for hunt, says {"set_up": false} and why,
so the table of what ran shows ExtraHop as not searched) or a certificate that fails its check; nothing was sent.
"""
import argparse
import datetime as dt
import hashlib
import http.client
import ipaddress
import json
import os
import re
import ssl
import sys
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _common as C  # noqa: E402

API = "/api/v1"
READ_POSTS = {"/detections/search", "/devices/search", "/records/search", "/metrics", "/metrics/total", "/activitymaps/query"}
WHERE = "ExtraHop"
PAGE = 1000
MAX_DETECTIONS = 50000
_not_assessed = []   # {"what", "status", "why", "closes_with"}


class Refused(Exception):
    pass


class NotSetUp(Exception):
    """missing: what was not given (no path: it is recorded, and a published document may quote it); where: where to give it."""
    def __init__(self, missing, where):
        super().__init__(f"{missing} not given ({where})")
        self.missing = missing


# ---- settings and the connection --------------------------------------------------------------------------------
def settings():
    p = os.path.expanduser(os.environ.get("THREATS_IT_EXTRAHOP", "~/.claude/threats-it/extrahop.json"))
    cfg = json.load(open(p, encoding="utf-8")) if os.path.isfile(p) else {}
    key = os.environ.get("EXTRAHOP_API_KEY")
    if not key and cfg.get("key_file") and os.path.isfile(os.path.expanduser(cfg["key_file"])):
        for line in open(os.path.expanduser(cfg["key_file"]), encoding="utf-8"):
            if line.startswith("EXTRAHOP_API_KEY="):
                key = line.split("=", 1)[1].strip().strip("\"'")
    s = {"url": (os.environ.get("EXTRAHOP_URL") or cfg.get("url") or "").rstrip("/"), "key": key or "",
         "ca": os.path.expanduser(os.environ.get("EXTRAHOP_CA_FILE") or cfg.get("ca_file") or ""),
         "pin": re.sub(r"[^0-9a-f]", "", (os.environ.get("EXTRAHOP_PIN_SHA256") or cfg.get("pin_sha256") or "").lower())}
    missing = [n for n, v in (("EXTRAHOP_URL (url)", s["url"]), ("EXTRAHOP_API_KEY (key_file)", s["key"])) if not v]
    if missing:
        raise NotSetUp(", ".join(missing), f"environment, or {p}")
    u = urllib.parse.urlsplit(s["url"])
    s["scheme"], s["host"], s["port"] = u.scheme, u.hostname, u.port
    if u.scheme != "https" and not (u.scheme == "http" and u.hostname in ("127.0.0.1", "localhost")):
        raise Refused(f"{s['url']} is not https; the key would travel in the clear.")
    return s


def accept_expired(verify_code, fingerprint, pin):
    """The one exception to the certificate check: an expired certificate (code 10), and only this exact one."""
    return verify_code == 10 and bool(pin) and fingerprint == pin


def connect(s, timeout=120):
    """(connection, how TLS was checked). The key is not sent here; it goes only on a connection this returns."""
    if s["scheme"] == "http":
        return http.client.HTTPConnection(s["host"], s["port"] or 80, timeout=timeout), "plain http to 127.0.0.1 (test stand-in)"
    ctx = ssl.create_default_context(cafile=s["ca"]) if s["ca"] else C.tls()
    c = http.client.HTTPSConnection(s["host"], s["port"] or 443, context=ctx, timeout=timeout)
    try:
        c.connect()
        return c, "verified (chain and name)"
    except ssl.SSLCertVerificationError as e:
        code, why = e.verify_code, e.verify_message
    # The one connection made without the CA check, to read the certificate: nothing is sent on it unless the only
    # fault was the expiry and the certificate is byte for byte the pinned one (the TLS handshake proves the server
    # holds that certificate's key). test-threats-it-tls.sh allows this one line; test-threats-it-extrahop.sh proves it.
    loose = ssl.create_default_context()
    loose.check_hostname, loose.verify_mode = False, ssl.CERT_NONE
    c = http.client.HTTPSConnection(s["host"], s["port"] or 443, context=loose, timeout=timeout)
    c.connect()
    fp = hashlib.sha256(c.sock.getpeercert(binary_form=True)).hexdigest()
    if accept_expired(code, fp, s["pin"]):
        return c, f"pinned: certificate expired (code {code}), SHA-256 {fp[:12]}... matched the pin"
    c.close()
    raise Refused(f"certificate check failed ({why}, code {code}; SHA-256 {fp}). "
                  + ("Only an expired certificate can be pinned." if code != 10 else
                     "It has expired and its fingerprint is not the pin (EXTRAHOP_PIN_SHA256)." if s["pin"] else
                     "It has expired; if the appliance's owner confirms this fingerprint, set EXTRAHOP_PIN_SHA256 to it."))


def scrub(ans, key):
    """A service that repeats the key back never gets it written down."""
    if isinstance(ans, str):
        return ans.replace(key, "<key>")
    if isinstance(ans, (dict, list)):
        text = json.dumps(ans)
        return json.loads(text.replace(key, "<key>")) if key in text else ans
    return ans


def call(s, method, path, body=None):
    """(status, parsed answer or text, how TLS was checked). Read-only by construction."""
    if not (method == "GET" or (method == "POST" and path in READ_POSTS)):
        raise ValueError(f"not a read: {method} {path}")
    try:
        c, how = connect(s)
    except Refused:
        raise
    except (OSError, ssl.SSLError) as e:
        return C.no_answer(e), None, "no connection"
    h = {"Accept": "application/json", "Authorization": f"ExtraHop apikey={s['key']}"}
    data = None
    if body is not None:
        h["Content-Type"], data = "application/json", json.dumps(body)
    try:
        c.request(method, API + path, body=data, headers=h)
        r = c.getresponse()
        raw = r.read()
    except (OSError, http.client.HTTPException) as e:
        return C.no_answer(e), None, how
    finally:
        c.close()
    try:
        ans = json.loads(raw) if raw else None
    except ValueError:
        ans = raw[:300].decode("utf-8", "replace")
    return r.status, scrub(ans, s["key"]), how


def words(ans):
    return (ans.get("error_message") or ans.get("message") or "") if isinstance(ans, dict) else (ans or "")


def not_assessed(what, status, why, closes_with):
    _not_assessed.append({"what": what, "status": C.status_text(status), "why": why, "closes_with": closes_with})


def read(od, s, name, method, path, body=None, what=None):
    """One read, saved with its status and how TLS was checked. 200: the answer. 401/403: not assessed (access). 422
    records-in-RevealX-360: not assessed (kept elsewhere). Anything else: failed (stop)."""
    st, ans, how = call(s, method, path, body)
    C.save(od, name, "extrahop", {"method": method, "path": API + path, "body": body, "tls": how}, st, ans)
    what = what or name
    if st == 200:
        return ans
    if st in (401, 403):
        not_assessed(what, st, words(ans) or "refused",
                     "an ExtraHop API key whose user may read this; the ExtraHop administrator grants it")
    elif st == 422 and "Cloud Control Plane" in words(ans):
        not_assessed(what, st, words(ans), "read access to the RevealX 360 REST API (an API credential the RevealX 360 "
                     "administrator creates), where these records are kept")
    else:
        C.failed(name, WHERE, st)
    return None


# ---- IOC matching ------------------------------------------------------------------------------------------------
def terms_of(ioc):
    ips = [x for x in (ioc.get("ips") or []) + (ioc.get("unconfirmed_ips") or []) if x]
    other = [x for x in (ioc.get("domains") or []) + (ioc.get("sha256") or []) + (ioc.get("file_names") or []) if x]
    return ips, list(ioc.get("ip_prefixes") or []), other


def matcher(ips, prefixes, other):
    """hits(obj): the IOC terms anywhere in obj. An address matches whole (10.0.0.1 is not in 10.0.0.12); a prefix
    matches at the start of an address; any other term matches case-insensitively anywhere."""
    pats = [(t, False, re.compile(r"(?<![\d.])" + re.escape(t) + r"(?![\d])")) for t in ips]
    pats += [(t, False, re.compile(r"(?<![\d.])" + re.escape(t))) for t in prefixes]
    pats += [(t, True, re.compile(re.escape(t.lower()))) for t in other]

    def hits(obj):
        text = json.dumps(obj, ensure_ascii=False)
        low = text.lower()
        return sorted({t for t, fold, p in pats if p.search(low if fold else text)})
    return hits


def ms(day, end=False):
    d = dt.datetime.strptime(day, "%Y-%m-%d").replace(tzinfo=dt.timezone.utc)
    return int(((d + dt.timedelta(days=1)) if end else d).timestamp() * 1000)


# ---- commands ----------------------------------------------------------------------------------------------------
def access(od, s):
    now = int(dt.datetime.now(dt.timezone.utc).timestamp() * 1000)
    info = read(od, s, "extrahop_info", "GET", "/extrahop", what="appliance information")
    read(od, s, "extrahop_networks", "GET", "/networks", what="networks")
    tc = read(od, s, "extrahop_threatcollections", "GET", "/threatcollections", what="threat collections")
    probes = {
        "detections": read(od, s, "extrahop_probe_detections", "POST", "/detections/search", {"from": now - 86400000, "limit": 1}, "detections search"),
        "devices": read(od, s, "extrahop_probe_devices", "POST", "/devices/search", {"limit": 1}, "devices search"),
        "records": read(od, s, "extrahop_probe_records", "POST", "/records/search", {"from": now - 3600000, "limit": 1}, "records search"),
    }
    summary = {"appliance": {k: info.get(k) for k in ("platform", "version")} if isinstance(info, dict) else None,
               "threat_collections": len(tc) if isinstance(tc, list) else None,
               "can_read": {k: v is not None for k, v in probes.items()}, "not_assessed": _not_assessed,
               "set_up": True, "failed_queries": C.failures()}
    with open(os.path.join(od, "extrahop-access.json"), "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=1)
    if summary["appliance"]:
        n = summary["threat_collections"]
        print(f"ExtraHop {summary['appliance'].get('platform')} {summary['appliance'].get('version')}; "
              f"threat collections loaded: {n if n is not None else 'not read'}")
    print("can read: " + ", ".join(f"{k} {'yes' if v else 'no'}" for k, v in summary["can_read"].items()))


def hunt(od, s, ioc_path, since, until):
    ioc = json.load(open(ioc_path, encoding="utf-8"))
    since = since or ioc.get("window_start") or (dt.date.today() - dt.timedelta(days=30)).isoformat()
    until = until or dt.date.today().isoformat()
    t0, t1 = ms(since), ms(until, end=True)
    ips, prefixes, other = terms_of(ioc)
    hits = matcher(ips, prefixes, other)
    # every detection in the window, paged
    dets, offset, done = [], 0, True
    while True:
        page = read(od, s, f"extrahop_detections_p{offset // PAGE}", "POST", "/detections/search",
                    {"from": t0, "until": t1, "limit": PAGE, "offset": offset}, "detections")
        if page is None:
            done = False
            break
        dets += page
        if len(page) < PAGE:
            break
        offset += PAGE
        if offset >= MAX_DETECTIONS:
            C.failed("extrahop_detections", WHERE, f"more than {MAX_DETECTIONS} detections in the window", "partial")
            done = False
            break
    C.save(od, "extrahop_detections", "derived", {"from": since, "until": until, "pages": offset // PAGE + 1,
                                                   "complete": done}, 200 if done else "partial", dets)
    ioc_dets = [dict(d, ioc_terms=h) for d in dets if (h := hits(d))]
    C.save(od, "extrahop_ioc_detections", "derived", {"terms": ips + prefixes + other}, 200 if done else "partial", ioc_dets)
    # devices with an IOC address
    devs, devs_done = [], True
    for ip in ips:
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            continue
        r = read(od, s, f"extrahop_device_{re.sub(r'[^0-9a-f]', '_', ip.lower())}", "POST", "/devices/search",
                 {"filter": {"field": "ipaddr", "operator": "=", "operand": ip}, "active_from": t0, "active_until": t1, "limit": 100},
                 f"devices with address {ip}")
        devs += [dict(d, ioc_terms=[ip]) for d in (r or [])]
        devs_done = devs_done and r is not None
    C.save(od, "extrahop_ioc_devices", "derived", {"ips": ips}, 200 if devs_done else "partial", devs)
    # records: one probe first; records kept in RevealX 360 cannot be read here
    recs, rec_state = [], "not searched (no IOC terms)"
    if ips or other:
        probe = read(od, s, "extrahop_records_probe", "POST", "/records/search", {"from": t0, "until": t1, "limit": 1},
                     "flow, DNS and HTTP records")
        if probe is None:
            rec_state = "not assessed"
        else:
            rec_state = "searched"
            for term in ips + other:
                r = read(od, s, f"extrahop_records_{re.sub(r'[^0-9a-z]', '_', term.lower())[:40]}", "POST", "/records/search",
                         {"from": t0, "until": t1, "limit": 10000, "filter": {"field": ".any", "operator": "=", "operand": term}},
                         f"records naming {term}")
                rows = r.get("records") if isinstance(r, dict) else None
                recs += [dict(x, ioc_terms=[term]) for x in (rows or [])]
                if rows is None:
                    rec_state = "partial"
                elif (r.get("total") or 0) > len(rows):
                    C.failed(f"extrahop_records ({term})", WHERE, "more than 10000 records", "partial")
                    rec_state = "partial"
    C.save(od, "extrahop_ioc_records", "derived", {"state": rec_state}, 200 if rec_state == "searched" else rec_state, recs)
    summary = {"window": {"from": since, "until": until}, "detections": len(dets), "detections_complete": done,
               "ioc_detections": len(ioc_dets), "ioc_devices": len(devs), "devices_complete": devs_done,
               "records": rec_state, "ioc_records": len(recs),
               "terms": {"ips": len(ips), "ip_prefixes": len(prefixes), "other": len(other)}, "not_assessed": _not_assessed,
               "set_up": True, "failed_queries": C.failures()}
    with open(os.path.join(od, "extrahop-summary.json"), "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=1)
    print(f"ExtraHop {since} to {until}: {len(dets)} detections{'' if done else ' (NOT complete)'}, {len(ioc_dets)} naming an "
          f"IOC; {len(devs)} devices with an IOC address{'' if devs_done else ' (NOT complete)'}; records {rec_state}"
          + (f", {len(recs)} naming an IOC" if rec_state in ("searched", "partial") else ""))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("outdir")
    ap.add_argument("command", choices=["access", "hunt"])
    ap.add_argument("ioc", nargs="?")
    ap.add_argument("--since")
    ap.add_argument("--until")
    a = ap.parse_args()
    if a.command == "hunt" and not a.ioc:
        ap.error("hunt needs <ioc.json>")
    os.makedirs(a.outdir, exist_ok=True)
    try:
        s = settings()
    except NotSetUp as e:   # recorded, so the table of what ran says ExtraHop was not searched and why
        with open(os.path.join(a.outdir, "extrahop-access.json" if a.command == "access" else "extrahop-summary.json"), "w",
                  encoding="utf-8") as f:
            json.dump({"set_up": False, "why": f"{e.missing} not given"}, f, indent=1)
        print(f"NOT SET UP: {e}. Nothing was sent.")
        sys.exit(2)
    except Refused as e:
        print(f"REFUSED: {e} Nothing was sent.")
        sys.exit(2)
    try:
        access(a.outdir, s) if a.command == "access" else hunt(a.outdir, s, a.ioc, a.since, a.until)
    except Refused as e:
        print(f"REFUSED: {e} The key was not sent on that connection.")
        sys.exit(2)
    for n in _not_assessed:
        print(f"NOT ASSESSED: {n['what']} ({n['status']}: {n['why']}). Closes with {n['closes_with']}.")
    C.finish()   # a failed read: exit 3
    if _not_assessed:
        print(f"CONTINUE: {len(_not_assessed)} part{'' if len(_not_assessed) == 1 else 's'} of ExtraHop not read (exit 4). "
              "Each is \"not assessed\" in the report, never \"none\" or clean.")
        sys.exit(4)


if __name__ == "__main__":
    main()
