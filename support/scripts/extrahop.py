#!/usr/bin/env python3
"""ExtraHop network detection and response, read-only: what the credentials can read, and an IOC hunt over the
detections, devices and records of each ExtraHop console that is set up: the appliance (on the network) and RevealX 360
(ExtraHop's cloud console). Each console numbers its own detections, so each is searched and reported on its own.

  python3 -I extrahop.py <outdir> access
  python3 -I extrahop.py <outdir> hunt <ioc.json> [--since YYYY-MM-DD] [--until YYYY-MM-DD]

Settings: the environment first, then ~/.claude/threats-it/extrahop.json (local, never committed; THREATS_IT_EXTRAHOP
names another file), then the KEY=value lines of the file its key_file names:
  the appliance
  EXTRAHOP_URL         url         https://<the appliance's name>. http:// only for 127.0.0.1 (the test stand-in).
  EXTRAHOP_API_KEY     key_file    the key (a line EXTRAHOP_API_KEY=... in key_file)
  EXTRAHOP_CA_FILE     ca_file     the CAs that sign the appliance's certificate (PEM); default: this Python's list
  EXTRAHOP_PIN_SHA256  pin_sha256  only for an appliance whose certificate has EXPIRED. The chain and the name are
      checked first; when the only fault is the expiry, the connection is used only if the certificate's SHA-256
      equals the pin, and the key is sent only after that check.
  RevealX 360
  REVEALX360_API_ENDPOINT  revealx360_url      https://<tenant>.api.cloud.extrahop.com (its /oauth2/token URL also does)
  REVEALX360_ID            key_file            the REST API credential its administrator creates (lines in key_file)
  REVEALX360_SECRET        key_file
  REVEALX360_CA_FILE       revealx360_ca_file  the CAs, when this Python's list does not hold them
      The credential is exchanged for a bearer token (OAuth client credentials), kept in memory only and renewed
      before it lapses. TLS inspection can re-sign the connection with a root CA that has no key usage
      extension, which Python 3.13+ refuses under its strict profile: then, and only then, and only for RevealX 360,
      the connection is made again with the strict profile off. The chain and the name are still checked (owner,
      2026-12-10). It goes unused once the inspection stops.
  A console with none of its settings is not searched and not mentioned; one with some is "not set up", with what is
  missing. Every saved read records how TLS was checked.
Read-only: GET, and POST only to the search endpoints in READ_POSTS (and to RevealX 360's token URL, for the token);
nothing else is ever sent. Keys, secrets and tokens go in the Authorization header only: no saved file, printed line
or error text carries them.

access  <c>_info (platform, version), <c>_networks, <c>_threatcollections, and one small probe each of detections,
        devices and records search: what the credential can read, in the answer's own words. Writes
        extrahop-access.json (the appliance) and revealx360-access.json (RevealX 360).
hunt    <c>_detections        every detection in the window (paged)
        <c>_ioc_detections    those naming an IOC: a participant's address or name, or any property
        <c>_ioc_devices       devices with an IOC address, active in the window
        <c>_ioc_records       flow, DNS and HTTP records naming an IOC, when the console's records can be read
        extrahop-summary.json, revealx360-summary.json: counts, hits, and what was not assessed with what closes it
<c> is extrahop (the appliance) or revealx360. Records kept in RevealX 360 answer 422 on the appliance; RevealX 360 opens
its records resource only with Premium Investigation (ExtraHop, RevealX 360 REST API Guide, Records) and answers 403
otherwise. Both are NOT ASSESSED, with what closes them. A detection names what ExtraHop saw; no detection is not proof
that nothing happened (ExtraHop sees only the traffic its sensors are placed on, for as long as it keeps it).

Exit 0: everything answered. 3: a read failed for a reason a re-run may fix (stop and ask). 4: something could not be
read for lack of access or because it is kept elsewhere, or one console could not be searched (named, with what closes
it; the run continues). 2: no console could be searched: none set up (extrahop-access.json, or extrahop-summary.json for
hunt, says {"set_up": false} and why, so the table of what ran shows ExtraHop as not searched), or refused (a
certificate that fails its check, a URL that is not https); nothing was sent.
"""
import argparse
import base64
import datetime as dt
import hashlib
import http.client
import ipaddress
import json
import os
import re
import ssl
import sys
import time
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _common as C  # noqa: E402

API = "/api/v1"
READ_POSTS = {"/detections/search", "/devices/search", "/records/search", "/metrics", "/metrics/total", "/activitymaps/query"}
WHERE = "ExtraHop"
PAGE = 1000
MAX_DETECTIONS = 50000
KEY_USAGE = "CA cert does not include key usage extension"   # the one fault the RevealX 360 strict-profile retry is for
TOKEN_LIFE = 480   # seconds a RevealX 360 token is used for; it lasts 600
KEPT_IN_360 = ("RevealX 360, where these records are kept: through its REST API only with Premium Investigation (ExtraHop, "
               "RevealX 360 REST API Guide, Records), or by a person searching Records in the RevealX 360 console")
PREMIUM = ("Premium Investigation on RevealX 360: ExtraHop's RevealX 360 REST API Guide (Records) opens the records resource "
           "only to a RevealX 360 system with a cloud-based recordstore with Premium Investigation; whether it is licensed "
           "here was not read. Until then, a person searching Records in the RevealX 360 console")


class Refused(Exception):
    pass


class NotSetUp(Exception):
    """missing: what was not given (no path: it is recorded, and a published document may quote it); where: where to give it."""
    def __init__(self, missing, where):
        super().__init__(f"{missing} not given ({where})")
        self.missing = missing


class TokenError(Exception):
    """RevealX 360 gave no token. refused: it answered 400, 401 or 403 (the credential); otherwise the request failed."""
    def __init__(self, status, why):
        super().__init__(f"{C.status_text(status)}: {why}")
        self.status, self.why, self.refused = status, why, status in (400, 401, 403)


# ---- settings and the connection --------------------------------------------------------------------------------
def key_lines(path):
    """The KEY=value lines of a key file (comments and blank lines skipped). Held in memory only."""
    out = {}
    if path and os.path.isfile(path):
        for line in open(path, encoding="utf-8"):
            line = line.strip()
            if line.startswith("export "):
                line = line[7:].lstrip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                out[k.strip()] = v.strip().strip("\"'")
    return out


def place(s, url):
    """Where a console is; a URL that is not https is refused (except 127.0.0.1, for the tests)."""
    u = urllib.parse.urlsplit(url)
    s["scheme"], s["host"], s["port"] = u.scheme, u.hostname, u.port
    if u.scheme != "https" and not (u.scheme == "http" and u.hostname in ("127.0.0.1", "localhost")):
        raise Refused(f"the URL is not https; the {'key' if s['console'] == 'appliance' else 'credential'} would travel in the clear.")
    return u


NEED = {"appliance": (("EXTRAHOP_URL (url)", "url"), ("EXTRAHOP_API_KEY (key_file)", "key")),
        "revealx360": (("REVEALX360_API_ENDPOINT (revealx360_url)", "url"), ("REVEALX360_ID (key_file)", "id"),
                       ("REVEALX360_SECRET (key_file)", "secret"))}


def settings():
    """([each console that can be searched], {console: (settings, why it is not searched, "not set up" | "refused")}).
    NotSetUp when no console has a single setting."""
    p = os.path.expanduser(os.environ.get("THREATS_IT_EXTRAHOP", "~/.claude/threats-it/extrahop.json"))
    cfg = json.load(open(p, encoding="utf-8")) if os.path.isfile(p) else {}
    kf = key_lines(os.path.expanduser(cfg["key_file"])) if cfg.get("key_file") else {}

    def get(env, name=None):
        return os.environ.get(env) or (cfg.get(name) if name else "") or kf.get(env) or ""
    a = {"console": "appliance", "label": "ExtraHop appliance", "prefix": "extrahop", "where": WHERE,
         "url": get("EXTRAHOP_URL", "url").rstrip("/"), "key": get("EXTRAHOP_API_KEY"),
         "ca": os.path.expanduser(get("EXTRAHOP_CA_FILE", "ca_file")),
         "pin": re.sub(r"[^0-9a-f]", "", get("EXTRAHOP_PIN_SHA256", "pin_sha256").lower())}
    r = {"console": "revealx360", "label": "RevealX 360", "prefix": "revealx360", "where": "RevealX 360",
         "url": get("REVEALX360_API_ENDPOINT", "revealx360_url").rstrip("/"), "id": get("REVEALX360_ID"),
         "secret": get("REVEALX360_SECRET"), "ca": os.path.expanduser(get("REVEALX360_CA_FILE", "revealx360_ca_file")),
         "pin": "", "token": "", "token_at": 0.0}
    a["secrets"] = [x for x in (a["key"],) if x]
    r["secrets"] = [x for x in (r["id"], r["secret"], base64.b64encode(f"{r['id']}:{r['secret']}".encode()).decode()) if x]
    found, off = [], {}
    for s in (a, r):
        missing = [n for n, k in NEED[s["console"]] if not s[k]]
        if len(missing) == len(NEED[s["console"]]):
            continue    # nothing of this console given: not searched, not mentioned
        if missing:
            off[s["console"]] = (s, f"{', '.join(missing)} not given", "not set up")
            continue
        try:
            u = place(s, s["url"])
        except Refused as e:
            off[s["console"]] = (s, str(e), "refused")
            continue
        if s["console"] == "revealx360":
            s["token_path"] = u.path if u.path.endswith("/oauth2/token") else "/oauth2/token"
        found.append(s)
    if not found and not off:
        raise NotSetUp(", ".join(n for n, _ in NEED["appliance"]), f"environment, or {p}")
    return found, off


def accept_expired(verify_code, fingerprint, pin):
    """The one exception to the certificate check: an expired certificate (code 10), and only this exact one."""
    return verify_code == 10 and bool(pin) and fingerprint == pin


def context(s):
    return ssl.create_default_context(cafile=s["ca"]) if s["ca"] else C.tls()


def connect(s, timeout=120):
    """(connection, how TLS was checked). No credential is sent here; it goes only on a connection this returns."""
    if s["scheme"] == "http":
        return http.client.HTTPConnection(s["host"], s["port"] or 80, timeout=timeout), "plain http to 127.0.0.1 (test stand-in)"
    c = http.client.HTTPSConnection(s["host"], s["port"] or 443, context=context(s), timeout=timeout)
    try:
        c.connect()
        return c, "verified (chain and name)"
    except ssl.SSLCertVerificationError as e:
        code, why = e.verify_code, e.verify_message
    if s.get("console") == "revealx360":
        if why != KEY_USAGE:
            raise Refused(f"certificate check failed ({why}, code {code}).")
        # RevealX 360 only, and only this fault (owner, 2026-12-10): TLS inspection re-signs the cloud API with a root CA
        # that has no key usage extension, which the strict profile of Python 3.13+ refuses. The chain and the name are
        # still checked; any other fault still refuses. test-threats-it-tls.sh allows this one line.
        lax = context(s)
        lax.verify_flags &= ~ssl.VERIFY_X509_STRICT
        c = http.client.HTTPSConnection(s["host"], s["port"] or 443, context=lax, timeout=timeout)
        try:
            c.connect()
        except ssl.SSLCertVerificationError as e:
            raise Refused(f"certificate check failed ({e.verify_message}, code {e.verify_code}).")
        return c, ("verified (chain and name); X.509 strict profile off: a CA in the chain has no key usage extension "
                   "(TLS inspection)")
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
    """A service that repeats a key, secret or token back never gets it written down. key: one, or a list."""
    keys = [k for k in ([key] if isinstance(key, str) else key or []) if k]
    if isinstance(ans, str):
        for k in keys:
            ans = ans.replace(k, "<key>")
        return ans
    if isinstance(ans, (dict, list)):
        text = json.dumps(ans)
        if any(k in text for k in keys):
            for k in keys:
                text = text.replace(k, "<key>")
            return json.loads(text)
    return ans


def words(ans):
    return ((ans.get("error_message") or ans.get("message") or "") if isinstance(ans, dict) else (ans or "")).strip()


def token(s):
    """A RevealX 360 bearer token for the credential (OAuth client credentials): kept in memory only, renewed before it
    lapses. Refused: the certificate failed its check and nothing was sent. TokenError: no token."""
    if s["token"] and time.time() - s["token_at"] < TOKEN_LIFE:
        return s["token"]
    c, how = connect(s)
    s["tls"] = how
    basic = base64.b64encode(f"{s['id']}:{s['secret']}".encode()).decode()
    try:
        c.request("POST", s["token_path"], body="grant_type=client_credentials",
                  headers={"Authorization": f"Basic {basic}", "Accept": "application/json",
                           "Content-Type": "application/x-www-form-urlencoded"})
        r = c.getresponse()
        st, raw = r.status, r.read()
    except (OSError, http.client.HTTPException) as e:
        st, raw = C.no_answer(e), b""
    finally:
        c.close()
    try:
        ans = json.loads(raw) if raw else None
    except ValueError:
        ans = raw[:300].decode("utf-8", "replace")
    tok = ans.get("access_token") if st == 200 and isinstance(ans, dict) else None
    if tok:
        s["token"], s["token_at"] = tok, time.time()
        s["secrets"].append(tok)
        return tok
    why = scrub(words(ans), s["secrets"]) or ("no token in the answer" if st == 200 else "no answer")
    if st not in (400, 401, 403):
        C.failed(f"{s['prefix']}_token", s["where"], st)
    raise TokenError(st, why)


def call(s, method, path, body=None):
    """(status, parsed answer or text, how TLS was checked). Read-only by construction."""
    if not (method == "GET" or (method == "POST" and path in READ_POSTS)):
        raise ValueError(f"not a read: {method} {path}")
    if s.get("console") == "revealx360":
        try:
            auth = f"Bearer {token(s)}"
        except TokenError as e:
            return e.status, e.why, s.get("tls") or "no connection"
    else:
        auth = f"ExtraHop apikey={s['key']}"
    try:
        c, how = connect(s)
    except Refused:
        raise
    except (OSError, ssl.SSLError) as e:
        return C.no_answer(e), None, "no connection"
    h = {"Accept": "application/json", "Authorization": auth}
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
    return r.status, scrub(ans, s.get("secrets") or [s["key"]]), how


def not_assessed(s, what, status, why, closes_with):
    s["gaps"].append({"what": what, "status": C.status_text(status), "why": why, "closes_with": closes_with})


def read(od, s, suffix, method, path, body=None, what=None):
    """One read, saved as <prefix>_<suffix> with its status and how TLS was checked. 200: the answer. 401/403: not
    assessed (access). Records kept in RevealX 360 (a 422 on the appliance; a 403 from RevealX 360, which opens them only
    with Premium Investigation): not assessed. Anything else: failed (stop)."""
    name = f"{s['prefix']}_{suffix}"
    st, ans, how = call(s, method, path, body)
    C.save(od, name, s["prefix"], {"method": method, "path": API + path, "body": body, "tls": how}, st, ans)
    what = what or suffix
    if st == 200:
        return ans
    w = words(ans)
    if s.get("console") == "revealx360" and st == 403 and path.startswith("/records"):
        not_assessed(s, what, st, w or "refused", PREMIUM)
    elif st in (401, 403):
        not_assessed(s, what, st, w or "refused",
                     "an ExtraHop API key whose user may read this; the ExtraHop administrator grants it"
                     if s.get("console", "appliance") == "appliance" else
                     "a RevealX 360 API credential whose privileges may read this; the RevealX 360 administrator grants it")
    elif st == 422 and "Cloud Control Plane" in w:
        not_assessed(s, what, st, w, KEPT_IN_360)
    else:
        C.failed(name, s["where"], st)
    return None


# ---- IOC matching ------------------------------------------------------------------------------------------------
SEARCHED_KEYS = ("ips", "unconfirmed_ips", "ip_prefixes", "domains", "sha256", "file_names")
NOT_TERMS = ("name", "window_start", "provenance")


def unsearched_of(ioc):
    """{key: count} of the term lists in ioc.json this search does not take (web_terms, asns, ...). The documents name
    them as not searched, so a feed line that counts them is never read as searched."""
    return {k: len([x for x in v if x]) for k, v in sorted(ioc.items())
            if k not in SEARCHED_KEYS + NOT_TERMS and isinstance(v, list) and any(v)}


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

def failures_of(s):
    return [f for f in C.failures() if f["where"] == s["where"]]


def write(od, s, stem, obj):
    with open(os.path.join(od, f"{s['prefix']}-{stem}.json"), "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=1)


def access(od, s):
    now = int(dt.datetime.now(dt.timezone.utc).timestamp() * 1000)
    info = read(od, s, "info", "GET", "/extrahop", what="appliance information" if s["console"] == "appliance" else "console information")
    read(od, s, "networks", "GET", "/networks", what="networks")
    tc = read(od, s, "threatcollections", "GET", "/threatcollections", what="threat collections")
    probes = {
        "detections": read(od, s, "probe_detections", "POST", "/detections/search", {"from": now - 86400000, "limit": 1}, "detections search"),
        "devices": read(od, s, "probe_devices", "POST", "/devices/search", {"limit": 1}, "devices search"),
        "records": read(od, s, "probe_records", "POST", "/records/search", {"from": now - 3600000, "limit": 1}, "records search"),
    }
    summary = {"console": s["label"], "appliance": {k: info.get(k) for k in ("platform", "version")} if isinstance(info, dict) else None,
               "threat_collections": len(tc) if isinstance(tc, list) else None,
               "can_read": {k: v is not None for k, v in probes.items()}, "not_assessed": s["gaps"],
               "set_up": True, "failed_queries": failures_of(s)}
    write(od, s, "access", summary)
    if summary["appliance"]:
        n = summary["threat_collections"]
        print(f"{s['where']} {summary['appliance'].get('platform')} {summary['appliance'].get('version')}; "
              f"threat collections loaded: {n if n is not None else 'not read'}")
    print(("" if s["console"] == "appliance" else f"{s['where']} ")
          + "can read: " + ", ".join(f"{k} {'yes' if v else 'no'}" for k, v in summary["can_read"].items()))


def hunt(od, s, ioc_path, since, until):
    ioc = json.load(open(ioc_path, encoding="utf-8"))
    since = since or ioc.get("window_start") or (dt.date.today() - dt.timedelta(days=30)).isoformat()
    until = until or dt.date.today().isoformat()
    t0, t1 = ms(since), ms(until, end=True)
    ips, prefixes, other = terms_of(ioc)
    hits = matcher(ips, prefixes, other)
    pre = s["prefix"]
    # every detection in the window, paged
    dets, offset, done = [], 0, True
    while True:
        page = read(od, s, f"detections_p{offset // PAGE}", "POST", "/detections/search",
                    {"from": t0, "until": t1, "limit": PAGE, "offset": offset}, "detections")
        if page is None:
            done = False
            break
        dets += page
        if len(page) < PAGE:
            break
        offset += PAGE
        if offset >= MAX_DETECTIONS:
            C.failed(f"{pre}_detections", s["where"], f"more than {MAX_DETECTIONS} detections in the window", "partial")
            done = False
            break
    C.save(od, f"{pre}_detections", "derived", {"from": since, "until": until, "pages": offset // PAGE + 1,
                                                "complete": done}, 200 if done else "partial", dets)
    ioc_dets = [dict(d, ioc_terms=h) for d in dets if (h := hits(d))]
    C.save(od, f"{pre}_ioc_detections", "derived", {"terms": ips + prefixes + other}, 200 if done else "partial", ioc_dets)
    # devices with an IOC address
    devs, devs_done = [], True
    for ip in ips:
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            continue
        r = read(od, s, f"device_{re.sub(r'[^0-9a-f]', '_', ip.lower())}", "POST", "/devices/search",
                 {"filter": {"field": "ipaddr", "operator": "=", "operand": ip}, "active_from": t0, "active_until": t1, "limit": 100},
                 f"devices with address {ip}")
        devs += [dict(d, ioc_terms=[ip]) for d in (r or [])]
        devs_done = devs_done and r is not None
    C.save(od, f"{pre}_ioc_devices", "derived", {"ips": ips}, 200 if devs_done else "partial", devs)
    # records: one probe first; records that cannot be read here are named with what closes them
    recs, rec_state = [], "not searched (no IOC terms)"
    if ips or other:
        probe = read(od, s, "records_probe", "POST", "/records/search", {"from": t0, "until": t1, "limit": 1},
                     "flow, DNS and HTTP records")
        if probe is None:
            rec_state = "not assessed"
        else:
            rec_state = "searched"
            for term in ips + other:
                r = read(od, s, f"records_{re.sub(r'[^0-9a-z]', '_', term.lower())[:40]}", "POST", "/records/search",
                         {"from": t0, "until": t1, "limit": 10000, "filter": {"field": ".any", "operator": "=", "operand": term}},
                         f"records naming {term}")
                rows = r.get("records") if isinstance(r, dict) else None
                recs += [dict(x, ioc_terms=[term]) for x in (rows or [])]
                if rows is None:
                    rec_state = "partial"
                elif (r.get("total") or 0) > len(rows):
                    C.failed(f"{pre}_records ({term})", s["where"], "more than 10000 records", "partial")
                    rec_state = "partial"
    C.save(od, f"{pre}_ioc_records", "derived", {"state": rec_state}, 200 if rec_state == "searched" else rec_state, recs)
    summary = {"console": s["label"], "window": {"from": since, "until": until}, "detections": len(dets), "detections_complete": done,
               "ioc_detections": len(ioc_dets), "ioc_devices": len(devs), "devices_complete": devs_done,
               "records": rec_state, "ioc_records": len(recs),
               "terms": {"ips": len(ips), "ip_prefixes": len(prefixes), "other": len(other)},
               "terms_not_searched": unsearched_of(ioc), "not_assessed": s["gaps"],
               "set_up": True, "failed_queries": failures_of(s)}
    write(od, s, "summary", summary)
    print(f"{s['where']} {since} to {until}: {len(dets)} detections{'' if done else ' (NOT complete)'}, {len(ioc_dets)} naming an "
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
    stem = "access" if a.command == "access" else "summary"
    try:
        found, off = settings()
    except NotSetUp as e:   # recorded, so the table of what ran says ExtraHop was not searched and why
        with open(os.path.join(a.outdir, f"extrahop-{stem}.json"), "w", encoding="utf-8") as f:
            json.dump({"set_up": False, "why": f"{e.missing} not given"}, f, indent=1)
        print(f"NOT SET UP: {e}. Nothing was sent.")
        sys.exit(2)
    for s, why, kind in off.values():
        write(a.outdir, s, stem, {"set_up": kind != "not set up", "searched": False, "why": why})
        print(f"{'NOT SET UP' if kind == 'not set up' else 'REFUSED'}: {s['label']}: {why} Nothing was sent to it.")
    searched, gaps = 0, 0
    for s in found:
        s["gaps"] = []
        try:
            if s["console"] == "revealx360":
                token(s)
            access(a.outdir, s) if a.command == "access" else hunt(a.outdir, s, a.ioc, a.since, a.until)
            searched += 1
        except Refused as e:
            write(a.outdir, s, stem, {"set_up": True, "searched": False, "why": f"refused: {e}"})
            print(f"REFUSED: {s['label']}: {e} The {'key' if s['console'] == 'appliance' else 'credential'} was not sent "
                  "on that connection.")
            off[s["console"]] = (s, str(e), "refused")
        except TokenError as e:
            why = (f"RevealX 360 refused the API credential ({e}); its administrator can check it" if e.refused
                   else f"the RevealX 360 token request failed ({e})")
            write(a.outdir, s, stem, {"set_up": True, "searched": False, "why": why})
            print(f"{'NOT ASSESSED' if e.refused else 'FAILED'}: {why}.")
            off[s["console"]] = (s, why, "refused")
        for n in s["gaps"]:
            print(f"NOT ASSESSED: {'' if s['console'] == 'appliance' else s['where'] + ': '}{n['what']} ({n['status']}: "
                  f"{n['why']}). Closes with {n['closes_with']}.")
        gaps += len(s["gaps"])
    C.finish()   # a failed read: exit 3
    if not searched:
        sys.exit(2)
    if gaps or off:
        n = gaps + len(off)
        print(f"CONTINUE: {n} part{'' if n == 1 else 's'} of ExtraHop not read (exit 4). "
              "Each is \"not assessed\" in the report, never \"none\" or clean.")
        sys.exit(4)


if __name__ == "__main__":
    main()
