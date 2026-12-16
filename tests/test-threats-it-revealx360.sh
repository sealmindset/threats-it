#!/usr/bin/env bash
# RevealX 360, ExtraHop's cloud console, searched beside the appliance (owner, 2026-12-10: "Search both consoles").
#   - settings: none given, RevealX 360 is not searched and not mentioned; some given, it is "not set up" with what is
#     missing, and the appliance still runs; RevealX 360 alone works with no appliance;
#   - the credential is exchanged for a token once (Basic, client credentials); every API call carries only the bearer
#     token; only reads are sent; no saved file carries the key, the ID, the secret, the Basic header or the token;
#   - records answer 403 "The specified path is invalid." and are NOT ASSESSED, closing with Premium Investigation;
#   - a refused credential (401 at the token) leaves RevealX 360 not searched and the appliance searched (exit 4); a 500
#     at the token is FAILED (exit 3); an error that repeats the token back is not kept;
#   - ndr_build.py reports both consoles: each detection and device by console, the totals added up in ndr.md and the
#     brief, no user or device name printed; check_ndr.py passes; the table of what ran has RevealX 360's rows;
#   - TLS: a CA with no key usage extension is accepted for RevealX 360 only, with the strict profile off and the chain
#     and the name still checked (on a Python whose default is strict); the appliance with that certificate is refused;
#     a certificate for another name is refused for RevealX 360 too. Needs the openssl command; skipped without it.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"; cd "$root"
TI="$root/support"
fail=0
t="$(mktemp -d)"; trap 'rm -rf "$t"' EXIT

python3 -I - "$TI" "$t" "$(command -v openssl || true)" <<'PY' || fail=1
import glob, json, os, ssl, subprocess, sys
TI, T, OPENSSL = sys.argv[1], sys.argv[2], sys.argv[3]
S = os.path.join(TI, "scripts")
sys.dont_write_bytecode = True
sys.path.insert(0, S)
sys.path.insert(0, os.path.join(TI, "..", "tests", "stand-in"))
import extrahop as X  # noqa: E402
import extrahop_standin as SI  # noqa: E402
import what_ran  # noqa: E402

bad = 0
def check(name, ok):
    global bad
    print(("ok   " if ok else "FAIL ") + name)
    bad |= not ok

srv = SI.serve()
URL = f"http://127.0.0.1:{srv.server_address[1]}"
RX = {"url": URL + "/oauth2/token", "id": SI.RX_ID, "secret": SI.RX_SECRET}
SECRETS = (SI.KEY, SI.RX_ID, SI.RX_SECRET, SI.RX_TOKEN, SI.RX_BASIC)
ioc = os.path.join(T, "ioc.json")
json.dump({"ips": [SI.IOC_IP], "domains": [SI.DOMAIN]}, open(ioc, "w"))
HUNT = ["hunt", ioc, "--since", "2026-11-10", "--until", "2026-12-10"]

def js(od, name):
    with open(os.path.join(od, name), encoding="utf-8") as f:
        return json.load(f)

def nothing_secret(od):
    return all(not any(x in open(f, encoding="utf-8").read() for x in SECRETS) for f in glob.glob(os.path.join(od, "*.json")))

def to_rx():
    return [s for s in SI.SEEN if s["auth"].startswith(("Bearer", "Basic")) or s["path"] == "/oauth2/token"]

def only_reads():
    return all(s["path"] == "/oauth2/token" or s["method"] == "GET"
               or (s["method"] == "POST" and s["path"][len(X.API):] in X.READ_POSTS) for s in SI.SEEN)

def project(name, rx, mode=None, url=URL, key=SI.KEY):
    """A project whose ExtraHop part ran against the stand-in; (project, raw folder, exit codes)."""
    p = os.path.join(T, name)
    for d in ("data/derived", "data/raw"):
        os.makedirs(os.path.join(p, d), exist_ok=True)
    raw = os.path.join(p, "data", "raw")
    codes = []
    for args in (["access"], HUNT):
        SI.MODE.clear(); SI.MODE.update(mode or {})
        codes.append(SI.run(S, raw, "ndr-2026-12-10", args, url, key=key, rx=rx)[0])
    json.dump({"title": "Stand-in threat", "as_of": "2026-12-10",
               "feed": "the stand-in advisory (https://example.com/advisory, read 2026-12-10)"},
              open(os.path.join(p, "data", "derived", "ndr-head.json"), "w"))
    return p, os.path.join(raw, "ndr-2026-12-10"), codes

def tool(p, *args):
    r = subprocess.run([sys.executable, "-I", os.path.join(S, args[0]), p, *args[1:]], capture_output=True, text=True)
    return r.returncode, r.stdout + r.stderr

def docs(p):
    return open(os.path.join(p, "ndr.md")).read(), open(os.path.join(p, "ndr-brief.md")).read()

# ---- settings ------------------------------------------------------------------------------------------------------
SI.MODE.clear()
rc, out, od = SI.run(S, T, "partial", ["access"], URL, rx={"url": URL, "id": SI.RX_ID})
check(f"settings: an ID with no secret is 'not set up' with what is missing, nothing sent to it, the appliance still runs (got {rc})",
      rc == 4 and js(od, "revealx360-access.json") == {"set_up": False, "searched": False, "why": "REVEALX360_SECRET (key_file) not given"}
      and os.path.isfile(os.path.join(od, "extrahop-access.json")) and not to_rx())
rc, out, od = SI.run(S, T, "none", ["access"], URL)
check("settings: no RevealX 360 setting at all: not searched and not mentioned",
      not os.path.exists(os.path.join(od, "revealx360-access.json")) and not to_rx())

# ---- access, both consoles ----------------------------------------------------------------------------------------
SI.MODE.clear()
rc, out, od = SI.run(S, T, "access", ["access"], URL, rx=RX)
a = js(od, "revealx360-access.json")
check(f"access: both consoles read; records not assessed (exit 4; got {rc})", rc == 4
      and a["appliance"] == {"platform": "ecm", "version": "26.9.9"} and a["console"] == "RevealX 360"
      and a["can_read"] == {"detections": True, "devices": True, "records": False})
check("access: RevealX 360's records gap is its 403, closing with Premium Investigation",
      any(g["status"] == "HTTP 403" and "specified path is invalid" in g["why"] and "Premium Investigation" in g["closes_with"]
          for g in a["not_assessed"]) and "NOT ASSESSED: RevealX 360: records search (HTTP 403" in out)
tok = [s for s in SI.SEEN if s["path"] == "/oauth2/token"]
check("access: one token request, Basic with the credential, client credentials",
      len(tok) == 1 and tok[0]["method"] == "POST" and tok[0]["auth"] == f"Basic {SI.RX_BASIC}"
      and tok[0]["body"] == {"form": "grant_type=client_credentials"})
api = [s for s in to_rx() if s["path"].startswith("/api/")]
check("access: every RevealX 360 API call carries the bearer token and nothing else",
      len(api) == 6 and all(s["auth"] == f"Bearer {SI.RX_TOKEN}" for s in api))
check("access: only reads were sent (and the token request)", only_reads())
check("access: no saved file carries the key, the ID, the secret, the Basic header or the token", nothing_secret(od))
check("access: the appliance is read as before", js(od, "extrahop-access.json")["appliance"] == {"platform": "extrahop", "version": "9.9.9"})

# ---- hunt, both consoles, and the documents ---------------------------------------------------------------------
p, od, codes = project("both", RX)
sm = js(od, "revealx360-summary.json")
check(f"hunt: both consoles searched, records not assessed (exit 4, 4; got {codes})", codes == [4, 4])
check("hunt: RevealX 360's 300 detections read, its one naming the IOC kept",
      sm["detections"] == 300 and sm["detections_complete"] and sm["ioc_detections"] == 1
      and [d["id"] for d in js(od, "revealx360_ioc_detections.json")["result"]] == [500042])
check("hunt: RevealX 360's device with the IOC address is found", sm["ioc_devices"] == 1 and sm["devices_complete"])
check("hunt: RevealX 360's records are not assessed, never 0",
      sm["records"] == "not assessed" and js(od, "revealx360_ioc_records.json")["http_status"] == "not assessed")
check("hunt: the appliance's own result is unchanged", js(od, "extrahop-summary.json")["ioc_detections"] == 2)
check("hunt: only reads, and no saved file carries a secret", only_reads() and nothing_secret(od))
rc, o = tool(p, "ndr_build.py")
check(f"build: ndr_build.py writes both documents (got {rc}: {o.strip()[:160]})", rc == 0)
md, br = docs(p)
check("build: the verdict gives each console's own figures and adds none",
      "**Verdict:** FOUND: in the ExtraHop appliance, 2 detections, 1 device and 0 records; in RevealX 360, 1 detection, "
      "1 device and 0 records name an indicator." in md and "they are not added (some parts not assessed, section 3)." in md
      and "Our appliance holds 2 detections" in br and "RevealX 360 holds 1 detection that names one" in br
      and "### Detections naming an indicator: ExtraHop appliance 2, RevealX 360 1" in md)
check("build: each detection and device names its console",
      "| 500042 | ti_tcp_outgoing |" in md and "| 77 | ti_tcp_outgoing |" in md and "| 77001 | 203.0.113.9 |" in md
      and md.count(" RevealX 360 |") >= 2 and md.count(" ExtraHop appliance |") >= 3)
s3 = md.split("## 3. Not assessed")[1].split("## 4.")[0]
check("build: section 3 has RevealX 360's records gap with Premium Investigation, and the appliance's",
      "**RevealX 360: flow, DNS and HTTP records** (HTTP 403" in s3 and "Premium Investigation" in s3
      and "**ExtraHop appliance: flow, DNS and HTTP records** (HTTP 422" in s3)
check("build: no figure adds the two consoles (1,800 detections, 1,790 unassigned, 3 found)",
      all(x not in md + br for x in ("1,800", "1,790", "Both consoles together", "FOUND: 3 detections"))
      and "detections our appliance raised in that time are assigned to no one" in br
      and "detections RevealX 360 raised in that time are assigned to no one" in br)
check("build: the brief says both were searched, and that Premium Investigation is a licence option not checked",
      "our ExtraHop appliance and RevealX 360" in br and "Premium Investigation is an ExtraHop licence option" in br)
check("build: the figures are said to be each console's own, never added",
      "none is added across the two" in md and "The consoles are not added together." in md)
check("build: no user name and no device name from either console",
      all(x not in md + br for x in ("jdoe", "rx.user", "rx-host", "srv-rx-01", "srv-standin-01")))
rc, o = tool(p, "check_ndr.py")
check(f"build: check_ndr.py passes (got {rc}: {o.strip()[:200]})", rc == 0)
open(os.path.join(p, "ndr.md"), "w").write(md + "\nSee rx.user.\n")
rc, o = tool(p, "check_ndr.py")
check("check: a RevealX 360 user name printed fails", rc == 1 and "user or device name" in o)
open(os.path.join(p, "ndr.md"), "w").write(md)
rows = what_ran.rows(p)
check("what ran: RevealX 360 has its own rows",
      rows.get(("ExtraHop detections naming an indicator", "RevealX 360")) == "found something"
      and rows.get(("ExtraHop flow, DNS and HTTP records naming an indicator", "RevealX 360"), "").startswith("NOT ASSESSED (HTTP 403")
      and rows.get(("ExtraHop detections naming an indicator", "ExtraHop")) == "found something")

# ---- a refused credential, a failed token, a token repeated back, RevealX 360 alone ----------------------------------
p, od, codes = project("refused", dict(RX, secret="not-the-secret"))
sm = js(od, "revealx360-summary.json")
check(f"refused: a 401 at the token leaves RevealX 360 not searched, the appliance searched (exit 4, 4; got {codes})",
      codes == [4, 4] and sm["searched"] is False and "refused the API credential (HTTP 401" in sm["why"]
      and js(od, "extrahop-summary.json")["ioc_detections"] == 2)
check("refused: nothing but the token request went to RevealX 360",
      all(s["path"] == "/oauth2/token" for s in to_rx()) and "not-the-secret" not in json.dumps(sm))
tool(p, "ndr_build.py")
md, br = docs(p)
check("refused: the documents say RevealX 360 was not searched, never that it holds nothing",
      "**RevealX 360:** not searched (RevealX 360 refused the API credential" in md and "RevealX 360 could not be searched" in br)
check("refused: check_ndr.py passes", tool(p, "check_ndr.py")[0] == 0)
check("refused: what ran says RevealX 360 was not assessed",
      what_ran.rows(p).get(("ExtraHop network detection", "RevealX 360"), "").startswith("NOT ASSESSED (RevealX 360 refused"))

SI.MODE.clear(); SI.MODE["rx_token"] = (500, {"error": "down"})
rc, out, od = SI.run(S, T, "token-500", ["access"], URL, rx=RX)
check(f"token: a 500 is FAILED, exit 3 (got {rc})", rc == 3 and "FAILED: revealx360_token in RevealX 360 (HTTP 500)" in out)

SI.MODE.clear(); SI.MODE["rx_det_status"] = 500
rc, out, od = SI.run(S, T, "echo", HUNT, URL, rx=RX)
check(f"echo: a 500 on RevealX 360's detections is FAILED (exit 3; got {rc}), and the token it repeated back is not kept",
      rc == 3 and nothing_secret(od) and "<key>" in json.dumps(js(od, "revealx360_detections_p0.json")))

p, od, codes = project("alone", RX, url="", key="")
check(f"alone: RevealX 360 with no appliance works (exit 4, 4; got {codes})", codes == [4, 4]
      and not os.path.exists(os.path.join(od, "extrahop-summary.json")) and js(od, "revealx360-summary.json")["ioc_detections"] == 1)
rc, o = tool(p, "ndr_build.py")
md, br = docs(p) if rc == 0 else ("", "")
check("alone: the documents are RevealX 360's, and check_ndr.py passes",
      "**RevealX 360:** ExtraHop ecm 26.9.9" in md and "ExtraHop appliance" not in md and tool(p, "check_ndr.py")[0] == 0)
srv.shutdown()

# ---- TLS: the strict profile is relaxed for RevealX 360, for a CA with no key usage, and nothing else -------------------
if not OPENSSL:
    print("skip the TLS checks: the openssl command is not installed here")
    sys.exit(bad)
C = os.path.join(T, "ca")
os.makedirs(C)
open(os.path.join(C, "index.txt"), "w").close()
open(os.path.join(C, "serial"), "w").write("1000\n")
cnf = os.path.join(C, "openssl.cnf")
open(cnf, "w").write(f"""
[ req ]
distinguished_name = dn
prompt = no
[ dn ]
CN = Stand-in inspection CA
[ v3ca_no_key_usage ]
basicConstraints = critical, CA:TRUE
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
[ ca ]
default_ca = standin
[ standin ]
database = {C}/index.txt
new_certs_dir = {C}
serial = {C}/serial
default_md = sha256
policy = any
unique_subject = no
[ any ]
commonName = supplied
[ leaf ]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = IP:127.0.0.1
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
[ elsewhere ]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:other.invalid
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
""")
def ossl(*a):
    subprocess.run([OPENSSL, *a], check=True, capture_output=True)
ossl("req", "-x509", "-config", cnf, "-extensions", "v3ca_no_key_usage", "-newkey", "rsa:2048", "-nodes", "-days", "30",
     "-keyout", f"{C}/ca.key", "-out", f"{C}/ca.pem")
def leaf(name, ext):
    ossl("req", "-new", "-config", cnf, "-newkey", "rsa:2048", "-nodes", "-subj", f"/CN={name}",
         "-keyout", f"{C}/{name}.key", "-out", f"{C}/{name}.csr")
    ossl("ca", "-batch", "-config", cnf, "-cert", f"{C}/ca.pem", "-keyfile", f"{C}/ca.key", "-in", f"{C}/{name}.csr",
         "-out", f"{C}/{name}.pem", "-extensions", ext, "-notext", "-days", "30")
leaf("good", "leaf")
leaf("elsewhere", "elsewhere")
CA = f"{C}/ca.pem"
STRICT = bool(ssl.create_default_context().verify_flags & ssl.VERIFY_X509_STRICT)
print(f"     (this Python's default TLS profile is {'strict' if STRICT else 'not strict'})")

def tls_server(name):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(f"{C}/{name}.pem", f"{C}/{name}.key")
    s = SI.serve(ctx)
    return s, f"https://127.0.0.1:{s.server_address[1]}"

srv, url = tls_server("good")
SI.MODE.clear()
rc, out, od = SI.run(S, T, "tls-rx", ["access"], "", key="", rx={"url": url, "id": SI.RX_ID, "secret": SI.RX_SECRET, "ca": CA})
how = js(od, "revealx360_info.json")["request"]["tls"] if os.path.exists(os.path.join(od, "revealx360_info.json")) else ""
want = ("verified (chain and name); X.509 strict profile off: a CA in the chain has no key usage extension (TLS inspection)"
        if STRICT else "verified (chain and name)")
check(f"tls: RevealX 360 behind a CA with no key usage is read, and says how (got {rc}: {how})", rc == 4 and how == want)
rc, out, od = SI.run(S, T, "tls-appliance", ["access"], url, ca=CA)
if STRICT:
    check(f"tls: the appliance with the same certificate is refused, nothing sent (got {rc})",
          rc == 2 and "key usage" in out and not SI.SEEN)
else:
    check(f"tls: (not strict here) the appliance with the same certificate is verified as usual (got {rc})", rc == 4)
srv.shutdown()
srv, url = tls_server("elsewhere")
rc, out, od = SI.run(S, T, "tls-rx-wrong-name", ["access"], "", key="", rx={"url": url, "id": SI.RX_ID, "secret": SI.RX_SECRET, "ca": CA})
check(f"tls: RevealX 360 with a certificate for another name is refused, nothing sent (got {rc})",
      rc == 2 and "REFUSED" in out and not SI.SEEN)
srv.shutdown()
sys.exit(bad)
PY
exit $fail
