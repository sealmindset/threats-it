"""A stand-in ExtraHop appliance and RevealX 360 on 127.0.0.1, for tests/test-threats-it-extrahop.sh,
tests/test-threats-it-ndr.sh and tests/test-threats-it-revealx360.sh.

The appliance answers requests carrying "ExtraHop apikey=..."; RevealX 360 answers /oauth2/token (Basic RX_ID:RX_SECRET,
client credentials) and then requests carrying "Bearer RX_TOKEN", with its own detection ids (DETS360), and its records
answer 403 "The specified path is invalid." (no Premium Investigation).
MODE steers it (cleared between runs): {"all": (status, body)} answers every call so; {"det_status": 500} fails the
appliance's detections search with an error that repeats the key back ({"rx_det_status": 500}: RevealX 360's, repeating
the token); {"records": [...]} holds the appliance's records (absent: they answer 422, kept in RevealX 360);
{"rx_token": (status, body)} answers the token request so. SEEN lists every request it got: method, path,
Authorization header, body.
"""
import base64, http.server, json, os, subprocess, sys, threading

KEY = "STANDIN-EXTRAHOP-KEY-7f3a"
# Stand-in RevealX 360 credentials. They open nothing real; built here so that no literal reads as a secret to a scanner.
RX_ID, RX_SECRET, RX_TOKEN = ("standin-revealx360-" + part for part in ("id", "secret", "token"))
RX_BASIC = base64.b64encode(f"{RX_ID}:{RX_SECRET}".encode()).decode()
MODE, SEEN = {}, []
IOC_IP, NEAR, DOMAIN = "203.0.113.9", "203.0.113.90", "bad.example.net"
DETS = [{"id": i, "type": "standin", "participants": [{"object_type": "ipaddr", "ipaddr": f"10.1.{i // 250}.{i % 250}"}]}
        for i in range(1500)]
DETS[1234]["participants"].append({"object_type": "ipaddr", "ipaddr": IOC_IP})
DETS[5]["participants"].append({"object_type": "ipaddr", "ipaddr": NEAR})        # must not match 203.0.113.9
DETS[77]["properties"] = {"host": "WWW.BAD.Example.NET"}                            # matches the domain, any case
# a participant carrying a user name and a device name: neither may be printed in ndr.md or ndr-brief.md
DETS[1234]["participants"].append({"object_type": "device", "object_id": 2291, "role": "offender",
                                   "hostname": "jdoe-laptop.corp.example", "username": "jdoe.smith"})
for i in (77, 1234):
    DETS[i].update(type="ti_tcp_outgoing", title="Outbound Connection to a Suspicious IP Address", start_time=1764979200000,
                   risk_score=60, status=None)
for i in range(10):
    DETS[i]["assignee"] = "standin-analyst"
for i in range(4):
    DETS[i]["ticket_id"] = f"T-{i}"
for i in range(20):
    DETS[i]["risk_score"] = 85
# RevealX 360: its own ids; one detection names the IOC, with a user name and a device name that may not be printed
DETS360 = [{"id": 500000 + i, "type": "standin360", "participants": [{"object_type": "ipaddr", "object_value": f"10.2.0.{i}"}]}
           for i in range(300)]
DETS360[42].update(type="ti_tcp_outgoing", title="Outbound Connection to a Suspicious IP Address", start_time=1764979200000,
                   risk_score=60, status=None)
DETS360[42]["participants"] += [{"object_type": "ipaddr", "object_value": IOC_IP, "external": True, "role": "victim"},
                                {"object_type": "device", "object_id": 77001, "role": "offender",
                                 "hostname": "rx-host.corp.example", "username": "rx.user"}]
for i in range(5):
    DETS360[i]["risk_score"] = 90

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
    def text(self, status, raw):
        raw = raw.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)
    def handle_one(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n).decode() if n else ""
        try:
            body = json.loads(raw) if raw else {}
        except ValueError:
            body = {"form": raw}
        auth = self.headers.get("Authorization") or ""
        SEEN.append({"method": self.command, "path": self.path, "auth": auth, "body": body})
        if MODE.get("all"):
            return self.answer(*MODE["all"])
        p = self.path
        if p == "/oauth2/token":
            if MODE.get("rx_token"):
                return self.answer(*MODE["rx_token"])
            if self.command != "POST" or auth != f"Basic {RX_BASIC}" or body.get("form") != "grant_type=client_credentials":
                return self.answer(401, {"error": "invalid_client"})
            return self.answer(200, {"access_token": RX_TOKEN, "token_type": "Bearer", "expires_in": 600})
        if auth.startswith("Bearer "):
            return self.rx(p, body, auth)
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
            op = (body.get("filter") or {}).get("operand")
            return self.answer(200, [{"id": 9, "ipaddr4": IOC_IP, "display_name": "srv-standin-01"}] if op in (None, IOC_IP) else [])
        if p == "/api/v1/records/search":
            if MODE.get("records") is None:
                return self.answer(422, {"error_message": "You must query for records from RevealX Cloud Control Plane."})
            term = (body.get("filter") or {}).get("operand")
            rows = [r for r in MODE["records"] if term is None or term.lower() in json.dumps(r).lower()]
            return self.answer(200, {"records": rows, "total": len(rows)})
        return self.answer(404, {"error_message": "no such path"})
    def rx(self, p, body, auth):
        if auth != f"Bearer {RX_TOKEN}":
            return self.answer(401, {"error_message": "invalid token"})
        if p == "/api/v1/extrahop":
            return self.answer(200, {"platform": "ecm", "version": "26.9.9"})
        if p == "/api/v1/networks":
            return self.answer(200, [{"id": 2}])
        if p == "/api/v1/threatcollections":
            return self.answer(200, [])
        if p == "/api/v1/detections/search":
            if MODE.get("rx_det_status"):   # an error that repeats the token back
                return self.answer(MODE["rx_det_status"], {"error_message": f"boom, you sent {auth}"})
            off, lim = body.get("offset", 0), body.get("limit", 100)
            return self.answer(200, DETS360[off:off + lim])
        if p == "/api/v1/devices/search":
            op = (body.get("filter") or {}).get("operand")
            return self.answer(200, [{"id": 77001, "ipaddr4": IOC_IP, "display_name": "srv-rx-01"}] if op in (None, IOC_IP) else [])
        if p.startswith("/api/v1/records"):
            return self.text(403, "The specified path is invalid.\n")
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


def run(S, T, name, args, url, pin="", ca="", key=KEY, rx=None):
    """extrahop.py against the stand-in. rx: RevealX 360 settings {"url", "id", "secret", "ca"}; none: not set up."""
    od = os.path.join(T, name)
    rx = rx or {}
    env = dict(os.environ, EXTRAHOP_URL=url, EXTRAHOP_API_KEY=key, EXTRAHOP_PIN_SHA256=pin, EXTRAHOP_CA_FILE=ca,
               REVEALX360_API_ENDPOINT=rx.get("url", ""), REVEALX360_ID=rx.get("id", ""), REVEALX360_SECRET=rx.get("secret", ""),
               REVEALX360_CA_FILE=rx.get("ca", ""),
               THREATS_IT_EXTRAHOP=os.path.join(T, "no-such-settings.json"))   # never this Mac's own settings
    SEEN.clear()
    r = subprocess.run([sys.executable, "-I", os.path.join(S, "extrahop.py"), od] + args, env=env,
                       capture_output=True, text=True, timeout=120)
    return r.returncode, r.stdout + r.stderr, od

