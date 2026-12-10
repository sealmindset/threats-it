#!/usr/bin/env bash
# extrahop.py, the read-only ExtraHop (network detection and response) reads, against a stand-in on 127.0.0.1:
#   - only reads go out: GET, and POST only to the search endpoints; anything else is refused before a connection;
#   - the key goes in the Authorization header and nowhere else: no saved file carries it, even when the service
#     repeats it back in an error;
#   - every detection in the window is read (paged), and those naming an IOC are kept; an address matches whole;
#   - records kept in RevealX 360 (HTTP 422) and refusals (403) are NOT ASSESSED, exit 4, with what closes them;
#     a 500 is FAILED, exit 3, and the detections are marked not complete, never "0 detections";
#   - not set up, or a URL that would send the key in the clear: exit 2, nothing sent;
#   - TLS: a good certificate is verified; an EXPIRED one is used only when it is exactly the pinned one, and the key
#     is sent only after that; a wrong pin, no pin, or any fault other than the expiry: refused, nothing sent.
# The TLS part needs the openssl command; without it that part is skipped (said so).
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"; cd "$root"
t="$(mktemp -d)"; trap 'rm -rf "$t"' EXIT
OPENSSL="$(command -v openssl || true)"
python3 -I - "$root/support/scripts" "$t" "$OPENSSL" <<'PY'
import glob, hashlib, http.server, json, os, ssl, subprocess, sys, threading
S, T, OPENSSL = sys.argv[1], sys.argv[2], sys.argv[3]
sys.path.insert(0, S)
sys.dont_write_bytecode = True   # nothing written into the skill's own folder
import extrahop as X

KEY = "STANDIN-EXTRAHOP-KEY-7f3a"
bad = 0
def check(name, ok):
    global bad
    print(("ok   " if ok else "FAIL ") + name)
    bad |= not ok

# ---- the stand-in ------------------------------------------------------------------------------------------------
MODE, SEEN = {}, []
IOC_IP, NEAR, DOMAIN = "203.0.113.9", "203.0.113.90", "bad.example.net"
DETS = [{"id": i, "type": "standin", "participants": [{"object_type": "ipaddr", "ipaddr": f"10.1.{i // 250}.{i % 250}"}]}
        for i in range(1500)]
DETS[1234]["participants"].append({"object_type": "ipaddr", "ipaddr": IOC_IP})
DETS[5]["participants"].append({"object_type": "ipaddr", "ipaddr": NEAR})        # must not match 203.0.113.9
DETS[77]["properties"] = {"host": "WWW.BAD.Example.NET"}                            # matches the domain, any case

class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass
    def answer(self, status, obj):
        raw = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)
    def handle_one(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(n)) if n else {}
        auth = self.headers.get("Authorization") or ""
        SEEN.append({"method": self.command, "path": self.path, "auth": auth, "body": body})
        if MODE.get("all"):
            return self.answer(*MODE["all"])
        p = self.path
        if p == "/api/v1/extrahop":
            return self.answer(200, {"platform": "extrahop", "version": "9.9.9"})
        if p == "/api/v1/networks":
            return self.answer(200, [{"id": 1}])
        if p == "/api/v1/threatcollections":
            return self.answer(200, [])
        if p == "/api/v1/detections/search":
            if MODE.get("det_status"):   # an error that repeats the key back
                return self.answer(MODE["det_status"], {"error_message": f"boom, you sent {auth}"})
            off, lim = body.get("offset", 0), body.get("limit", 100)
            return self.answer(200, DETS[off:off + lim])
        if p == "/api/v1/devices/search":
            return self.answer(200, [{"id": 9, "ipaddr4": IOC_IP}])
        if p == "/api/v1/records/search":
            if MODE.get("records") is None:
                return self.answer(422, {"error_message": "You must query for records from RevealX Cloud Control Plane."})
            term = (body.get("filter") or {}).get("operand")
            rows = [r for r in MODE["records"] if term is None or term.lower() in json.dumps(r).lower()]
            return self.answer(200, {"records": rows, "total": len(rows)})
        return self.answer(404, {"error_message": "no such path"})
    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = handle_one

class Quiet(http.server.ThreadingHTTPServer):
    def handle_error(self, request, client_address):
        pass   # a refused client hangs up after the handshake: expected, not a fault of the stand-in

def serve(ctx=None):
    httpd = Quiet(("127.0.0.1", 0), H)
    if ctx:
        httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd

def run(name, args, url, pin="", ca="", key=KEY):
    od = os.path.join(T, name)
    env = dict(os.environ, EXTRAHOP_URL=url, EXTRAHOP_API_KEY=key, EXTRAHOP_PIN_SHA256=pin, EXTRAHOP_CA_FILE=ca,
               THREATS_IT_EXTRAHOP=os.path.join(T, "no-such-settings.json"))   # never this Mac's own settings
    SEEN.clear()
    r = subprocess.run([sys.executable, "-I", os.path.join(S, "extrahop.py"), od] + args, env=env,
                       capture_output=True, text=True, timeout=120)
    return r.returncode, r.stdout + r.stderr, od

def js(od, name):
    with open(os.path.join(od, name), encoding="utf-8") as f:
        return json.load(f)

def key_nowhere(od):
    return all(KEY not in open(f, encoding="utf-8").read() for f in glob.glob(os.path.join(od, "*.json")))

def only_reads():
    return all(s["method"] == "GET" or (s["method"] == "POST" and s["path"][len(X.API):] in X.READ_POSTS) for s in SEEN)

ioc = os.path.join(T, "ioc.json")
json.dump({"ips": [IOC_IP], "domains": [DOMAIN], "window_start": "2026-11-01"}, open(ioc, "w"))

# ---- unit: the pin rule, the matcher, the read-only guard, the scrub --------------------------------------------
check("pin: an expired certificate (code 10) that is the pinned one is accepted", X.accept_expired(10, "ab" * 32, "ab" * 32))
check("pin: an expired certificate that is not the pinned one is refused", not X.accept_expired(10, "ab" * 32, "cd" * 32))
check("pin: an expired certificate with no pin is refused", not X.accept_expired(10, "ab" * 32, ""))
for code, what in ((18, "self-signed"), (19, "untrusted root"), (20, "unknown issuer"), (62, "wrong host name"), (7, "bad signature")):
    check(f"pin: a {what} certificate (code {code}) is refused even when it is the pinned one", not X.accept_expired(code, "ab" * 32, "ab" * 32))
hits = X.matcher([IOC_IP], ["198.51.100."], [DOMAIN])
check("match: an address matches whole", hits({"a": IOC_IP}) == [IOC_IP])
check("match: 203.0.113.90 and 1203.0.113.9 are not 203.0.113.9", hits({"a": NEAR, "b": "1" + IOC_IP}) == [])
check("match: a prefix matches the start of an address", hits({"a": "198.51.100.7"}) == ["198.51.100."])
check("match: a domain matches in any case, inside a longer name", hits({"h": "x.BAD.example.NET"}) == [DOMAIN])
s0 = {"scheme": "http", "host": "127.0.0.1", "port": 9, "key": KEY, "ca": "", "pin": ""}
def refused(method, path):
    try:
        X.call(s0, method, path, {})
    except ValueError:
        return True
    return False
for m, p in (("DELETE", "/detections/1"), ("PATCH", "/detections/1"), ("PUT", "/detections/1"), ("POST", "/detections/1/notes"),
             ("POST", "/tags"), ("POST", "/threatcollections")):
    check(f"read-only: {m} {p} is refused before any connection", refused(m, p))
check("read-only: every POST allowed is a search or a query",
      all(p.endswith(("/search", "/metrics", "/metrics/total", "/query")) for p in X.READ_POSTS))
check("scrub: a key repeated in an answer is not kept", X.scrub({"m": f"bad {KEY}"}, KEY) == {"m": "bad <key>"})

# ---- over plain http to 127.0.0.1 --------------------------------------------------------------------------------
srv = serve()
URL = f"http://127.0.0.1:{srv.server_address[1]}"

MODE.clear()
rc, out, od = run("access", ["access"], URL)
a = js(od, "extrahop-access.json")
check(f"access: records kept in RevealX 360 are not assessed, exit 4 (got {rc})", rc == 4)
check("access: it says what it can read", a["can_read"] == {"detections": True, "devices": True, "records": False})
check("access: the gap closes with RevealX 360 REST API access",
      any("RevealX 360 REST API" in n["closes_with"] for n in a["not_assessed"]) and "NOT ASSESSED: records search" in out)
check("access: the version is read", a["appliance"] == {"platform": "extrahop", "version": "9.9.9"})
check("access: the key went in the Authorization header of every request",
      SEEN and all(s["auth"] == f"ExtraHop apikey={KEY}" for s in SEEN))
check("access: only reads were sent", only_reads())
check("access: no saved file carries the key", key_nowhere(od))

MODE.clear()
rc, out, od = run("hunt-422", ["hunt", ioc], URL)
sm = js(od, "extrahop-summary.json")
check(f"hunt: records in RevealX 360 means exit 4 (got {rc})", rc == 4)
check("hunt: all 1500 detections read, in pages of 1000", sm["detections"] == 1500 and sm["detections_complete"]
      and [s["body"].get("offset") for s in SEEN if s["path"].endswith("/detections/search")] == [0, 1000])
ids = sorted(d["id"] for d in js(od, "extrahop_ioc_detections.json")["result"])
check(f"hunt: the 2 detections naming an IOC are kept, not the near miss (got {ids})", ids == [77, 1234])
check("hunt: the device with the IOC address is found", sm["ioc_devices"] == 1 and sm["devices_complete"])
check("hunt: records are not assessed, never 0", sm["records"] == "not assessed"
      and js(od, "extrahop_ioc_records.json")["http_status"] == "not assessed")
check("hunt: only reads were sent", only_reads())
check("hunt: no saved file carries the key", key_nowhere(od))

MODE.clear(); MODE["records"] = [{"ipaddr": IOC_IP, "proto": "tcp"}, {"ipaddr": "10.9.9.9"}]
rc, out, od = run("hunt-records", ["hunt", ioc], URL)
sm = js(od, "extrahop-summary.json")
check(f"hunt: with records on the appliance everything answers, exit 0 (got {rc})", rc == 0)
check("hunt: the record naming the IOC is kept", sm["records"] == "searched" and sm["ioc_records"] == 1)

MODE.clear(); MODE["det_status"] = 500
rc, out, od = run("hunt-500", ["hunt", ioc], URL)
sm = js(od, "extrahop-summary.json")
check(f"hunt: a 500 on the detections is FAILED, exit 3 (got {rc})", rc == 3 and "FAILED: extrahop_detections_p0 in ExtraHop (HTTP 500)" in out)
check("hunt: the detections are marked not complete, never 0 complete", sm["detections_complete"] is False
      and js(od, "extrahop_detections.json")["http_status"] == "partial" and "NOT complete" in out)
check("hunt: the key the service repeated back is in no saved file", key_nowhere(od)
      and "<key>" in json.dumps(js(od, "extrahop_detections_p0.json")))

MODE.clear(); MODE["all"] = (403, {"error_message": "forbidden"})
rc, out, od = run("access-403", ["access"], URL)
check(f"access: a key that may read nothing is NOT ASSESSED, exit 4 (got {rc})", rc == 4
      and js(od, "extrahop-access.json")["can_read"] == {"detections": False, "devices": False, "records": False}
      and "ExtraHop administrator" in out)

rc, out, _ = run("not-set-up", ["access"], "")
check(f"not set up: exit 2, nothing sent (got {rc})", rc == 2 and "NOT SET UP" in out and not SEEN)
rc, out, _ = run("cleartext", ["access"], "http://192.0.2.1")
check(f"a URL that is not https (and not 127.0.0.1): exit 2, refused (got {rc})", rc == 2 and "REFUSED" in out)
srv.shutdown()

# ---- TLS: verified, or pinned when expired; nothing else -------------------------------------------------------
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
CN = Stand-in CA
[ v3ca ]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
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
ossl("req", "-x509", "-config", cnf, "-extensions", "v3ca", "-newkey", "rsa:2048", "-nodes", "-days", "30",
     "-keyout", f"{C}/ca.key", "-out", f"{C}/ca.pem")
def leaf(name, ext, dates):
    ossl("req", "-new", "-config", cnf, "-newkey", "rsa:2048", "-nodes", "-subj", f"/CN={name}",
         "-keyout", f"{C}/{name}.key", "-out", f"{C}/{name}.csr")
    ossl("ca", "-batch", "-config", cnf, "-cert", f"{C}/ca.pem", "-keyfile", f"{C}/ca.key", "-in", f"{C}/{name}.csr",
         "-out", f"{C}/{name}.pem", "-extensions", ext, "-notext", *dates)
    der = ssl.PEM_cert_to_DER_cert(open(f"{C}/{name}.pem").read())
    return hashlib.sha256(der).hexdigest()
fp_good = leaf("good", "leaf", ["-days", "30"])
fp_old = leaf("expired", "leaf", ["-startdate", "20200101000000Z", "-enddate", "20200201000000Z"])
fp_else = leaf("elsewhere", "elsewhere", ["-days", "30"])

def tls_server(name):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(f"{C}/{name}.pem", f"{C}/{name}.key")
    srv = serve(ctx)
    return srv, f"https://127.0.0.1:{srv.server_address[1]}"
CA = f"{C}/ca.pem"
MODE.clear()

srv, url = tls_server("good")
rc, out, od = run("tls-good", ["access"], url, ca=CA)
check(f"tls: a good certificate is verified (chain and name) (got {rc})", rc == 4
      and js(od, "extrahop_info.json")["request"]["tls"] == "verified (chain and name)" and bool(SEEN))
srv.shutdown()

srv, url = tls_server("expired")
rc, out, od = run("tls-pinned", ["access"], url, ca=CA, pin=fp_old)
how = js(od, "extrahop_info.json")["request"]["tls"] if os.path.exists(os.path.join(od, "extrahop_info.json")) else ""
check(f"tls: an expired certificate that is the pinned one is used, and says so (got {rc}: {how})",
      rc == 4 and how.startswith("pinned: certificate expired (code 10)") and bool(SEEN))
rc, out, _ = run("tls-wrong-pin", ["access"], url, ca=CA, pin=fp_good)
check(f"tls: an expired certificate that is not the pinned one is refused, nothing sent (got {rc})",
      rc == 2 and "not the pin" in out and not SEEN)
rc, out, _ = run("tls-no-pin", ["access"], url, ca=CA)
check(f"tls: an expired certificate with no pin is refused, nothing sent, and it says how to pin (got {rc})",
      rc == 2 and "EXTRAHOP_PIN_SHA256" in out and fp_old in out and not SEEN)
srv.shutdown()

srv, url = tls_server("elsewhere")
rc, out, _ = run("tls-wrong-name", ["access"], url, ca=CA, pin=fp_else)
check(f"tls: a certificate for another name is refused even when pinned, nothing sent (got {rc})",
      rc == 2 and "Only an expired certificate can be pinned" in out and not SEEN)
srv.shutdown()
sys.exit(bad)
PY
