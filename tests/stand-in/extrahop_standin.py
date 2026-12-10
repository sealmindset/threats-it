"""A stand-in ExtraHop appliance on 127.0.0.1, for tests/test-threats-it-extrahop.sh and tests/test-threats-it-ndr.sh.

MODE steers it (cleared between runs): {"all": (status, body)} answers every call so; {"det_status": 500} fails the
detections search with an error that repeats the key back; {"records": [...]} holds records (absent: records answer 422,
kept in RevealX 360). SEEN lists every request it got: method, path, Authorization header, body.
"""
import http.server, json, os, subprocess, sys, threading

KEY = "STANDIN-EXTRAHOP-KEY-7f3a"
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
            op = (body.get("filter") or {}).get("operand")
            return self.answer(200, [{"id": 9, "ipaddr4": IOC_IP, "display_name": "srv-standin-01"}] if op in (None, IOC_IP) else [])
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


def run(S, T, name, args, url, pin="", ca="", key=KEY):
    od = os.path.join(T, name)
    env = dict(os.environ, EXTRAHOP_URL=url, EXTRAHOP_API_KEY=key, EXTRAHOP_PIN_SHA256=pin, EXTRAHOP_CA_FILE=ca,
               THREATS_IT_EXTRAHOP=os.path.join(T, "no-such-settings.json"))   # never this Mac's own settings
    SEEN.clear()
    r = subprocess.run([sys.executable, "-I", os.path.join(S, "extrahop.py"), od] + args, env=env,
                       capture_output=True, text=True, timeout=120)
    return r.returncode, r.stdout + r.stderr, od

