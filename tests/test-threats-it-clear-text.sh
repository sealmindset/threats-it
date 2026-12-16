#!/usr/bin/env bash
# Clear-text credentials in every run (owner, 2026-12-11): "A credential readable in clear text is a CRITICAL finding
# whether or not the threat being hunted calls it out. It is reported as its own finding, never folded into the
# threat's exposure counts, and never called critical without proof."
#   Part 1, never save a value: _common.save() classifies a read in memory and replaces each credential before the read
#           reaches the disk; no file of the run holds a value, an 8-character prefix or suffix of one, or its SHA-256,
#           SHA-1 or MD5; the record beside the read holds object id, element path, rule, length and entropy band only;
#           nothing printed holds a value; cleartext.py check fails a read saved with a value (and prints no value),
#           and scrub mends it.
#   Part 2, a pattern AND a place: each pattern rule is found where it sits; a reference to a vault, a placeholder, a
#           hash, a thumbprint, a GUID, a masked header and a word are not; a name hint alone needs owner confirmation;
#           a log row is held to the strong patterns only.
#   Part 3, the gate's clear-text set: CONFIRMED needs a pattern at a place read and a read within 7 days still showing
#           it; removed is NOT IN SCOPE, an older read LISTED, a name hint NOT ASSESSED; check_scope.py refuses it in a
#           VEX statement, the threat's answers and exposure counts, and holds its own question, messages, headline and
#           sentences to the ledger; the word is "readable in clear text", never exposed or compromised.
#   Part 4, the report: technical.md's section, the briefing's line, the appendix's places, a full build.
# The credentials are built when the test runs, from random bytes: no literal in this repository reads as a secret.
set -euo pipefail
export THREATS_IT_PDF=portrait
root="$(cd "$(dirname "$0")/.." && pwd)"; cd "$root"
TI="$root/support"
fail=0
t="$(mktemp -d)"; trap 'rm -rf "$t"' EXIT
mkdir -p "$t/bin"
cat > "$t/bin/pandoc" <<'SH'
#!/bin/sh
in="$1"; while [ $# -gt 0 ]; do [ "$1" = -o ] && { out="$2"; shift; }; shift; done
cp "$in" "$out"
SH
chmod +x "$t/bin/pandoc"

PATH="$t/bin:$PATH" python3 -I - "$TI" "$t" "$root" <<'PY' || fail=1
import base64, contextlib, copy, datetime as dt, glob, hashlib, io, json, os, re, secrets, shutil, string, subprocess, sys, time
TI, T, ROOT = sys.argv[1:4]
S = os.path.join(TI, "scripts")
sys.path.insert(0, S)
sys.dont_write_bytecode = True
import _common, cleartext  # noqa: E402
bad = 0


def check(name, ok):
    global bad
    print(("ok   " if ok else "FAIL ") + name)
    bad |= not ok


rnd = lambda n: "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(n))
b64 = lambda n: base64.b64encode(os.urandom(n)).decode()
url64 = lambda b: base64.urlsafe_b64encode(b).decode().rstrip("=")
V = {  # the credentials, made now
    "jwt": url64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode()) + "." + url64(json.dumps({"sub": rnd(12)}).encode()) + "." + url64(os.urandom(32)),
    "pem": "-----BEGIN " + "PRIVATE KEY-----\n" + b64(96) + "\n-----END " + "PRIVATE KEY-----",
    "prefix": "AKIA" + "".join(secrets.choice(string.ascii_uppercase + string.digits) for _ in range(16)),
    "account": b64(64),
    "sas": b64(32).replace("/", "x").replace("+", "y").rstrip("="),
    "basicpw": "Q" + rnd(9) + "!",
    "bearer": rnd(40),
    "namedkey": b64(48),
    "hexkey": secrets.token_hex(16),
    "hinted": "Ab" + rnd(6) + "#1",
}


def der(tag, body):
    n = len(body)
    return bytes([tag]) + (bytes([n]) if n < 128 else bytes([0x80 | (n.bit_length() + 7) // 8]) + n.to_bytes((n.bit_length() + 7) // 8, "big")) + body


ALG = der(0x30, der(0x06, bytes([0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B])))
V["rawkey"] = base64.b64encode(der(0x30, der(0x02, b"\x00") + ALG + der(0x04, os.urandom(600)))).decode()  # PKCS#8, no armour
V["dbpw"] = rnd(14)
V["shorttok"] = "Pt" + rnd(10)  # a short literal under a credential header's name, no pattern: the owner confirms
V["fnkey"] = url64(os.urandom(40)) + "Aa1"  # an Azure Functions key, in a URL's query string
V["fnkey2"] = url64(os.urandom(40)) + "Bb2"
V["slashkey"] = "/Aa1" + b64(45)  # base64's alphabet has '/': a key that opens with one is still a key
CERT = base64.b64encode(der(0x30, der(0x30, der(0x02, b"\x01") + der(0x04, os.urandom(600))) + ALG + der(0x03, b"\x00" + os.urandom(256)))).decode()
DECOY = rnd(44)  # high-entropy in a log row: not a credential on its own, so it stays
V["basic"] = base64.b64encode(b"svc:" + V["basicpw"].encode()).decode()
APIM = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg/providers/Microsoft.ApiManagement/service/apim1"
POLICY = ("<policies><inbound>"
          f'<set-header name="Authorization" exists-action="override"><value>Bearer {V["jwt"]}</value></set-header>'
          f'<set-header name="x-api-key"><value>{V["hexkey"]}</value></set-header>'
          '<set-header name="x-from-vault"><value>{{backend-key}}</value></set-header>'
          f'<set-header name="x-api-key-2"><value>{{{{Backend-Credentials--{secrets.token_hex(12)}}}}}</value></set-header>'
          '<set-header name="x-request"><value>@(context.RequestId)</value></set-header>'
          f'<authentication-basic username="svc" password="{V["basicpw"]}" />'
          f'<send-request mode="new"><set-url>https://store.example/c?sv=2024&amp;sig={V["sas"]}</set-url></send-request>'
          f'<set-body>{V["pem"]}</set-body><set-variable name="k" value="{V["prefix"]}" />'
          f'<set-header name="x-upstream"><value>Bearer {V["bearer"]}</value></set-header>'
          f'<set-backend-service base-url="https://fn1.azurewebsites.net/api/orders?code={V["fnkey"]}" />'
          '<set-header name="Proxy-Authorization"><value>Bearer {{upstream-token}}</value></set-header>'
          '<set-header name="X-Auth-Token"><value>Basic @(context.Variables.GetValueOrDefault<string>("c"))</value></set-header>'
          '<cache-store-value key="partner-session-key" value="@(context.Variables["s"])" duration="60" />'
          '<rate-limit-by-key calls="10" renewal-period="60" counter-key="partnerA-fixed-key" />'
          f'<set-header name="X-Partner-Token"><value>{V["shorttok"]}</value></set-header>'
          "</inbound></policies>")
ARM = {"value": [
    {"id": APIM + "/namedValues/nv-key", "properties": {"displayName": "partner-config", "value": V["namedkey"], "secret": False}},
    {"id": APIM + "/namedValues/nv-pass", "properties": {"displayName": "db-password", "value": V["hinted"], "secret": False}},
    {"id": APIM + "/namedValues/nv-region", "properties": {"displayName": "region", "value": "westeurope", "secret": False}},
    {"id": APIM + "/namedValues/nv-vault", "properties": {"displayName": "vault-backed", "secret": True,
                                                          "keyVault": {"secretIdentifier": "https://kv1.vault.azure.net/secrets/x"}}},
    {"id": APIM + "/namedValues/nv-sample", "properties": {"displayName": "sample-key", "value": "AKIA" + "IOSFODNN7" + "EXAMPLE"}},
    {"id": APIM + "/apis/api1/policies/policy", "properties": {"format": "rawxml", "value": POLICY}},
    {"id": APIM + "/backends/be1", "properties": {"url": "https://backend.example", "credentials": {
        "authorization": {"scheme": "Basic", "parameter": V["basic"]}, "certificate": [secrets.token_hex(20)],
        "header": {"x-functions-key": [V["account"]]}}}},
    {"id": APIM + "/loggers/eh1", "properties": {"loggerType": "azureEventHub", "credentials": {
        "name": "hub1", "connectionString": f"Endpoint=sb://ns1.servicebus.windows.net/;SharedAccessKeyName=send;SharedAccessKey={V['account']}"}}},
    {"id": APIM + "/loggers/ai1", "properties": {"loggerType": "applicationInsights",
                                                "credentials": {"instrumentationKey": "{{Logger-Credentials--" + secrets.token_hex(12) + "}}"}}},
    {"id": APIM + "/diagnostics/applicationinsights", "properties": {"loggerId": APIM + "/loggers/ai1", "frontend": {
        "request": {"headers": ["Authorization", "User-Agent", "Ocp-Apim-Subscription-Key"], "body": {"bytes": 8192}},
        "response": {"headers": ["Ocp-Apim-Subscription-Key"], "body": {"bytes": 0},
                     "dataMasking": {"headers": [{"value": "Ocp-Apim-Subscription-Key", "mode": "Hide"}]}}},
        "backend": {"response": {"headers": ["Set-Cookie", "Authorization"]}}}},
    {"id": APIM + "/certificates/c1", "properties": {"thumbprint": secrets.token_hex(20), "etag": secrets.token_hex(16),
                                                    "sha256": secrets.token_hex(32), "subject": "CN=api", "description": "A certificate"}},
    {"id": APIM + "/x/ref", "properties": {"settings": {"name": "DbConn", "value": "@Microsoft.KeyVault(SecretUri=https://kv1.vault.azure.net/secrets/db)"},
                                          "header": "Basic realm", "tenantId": "0f8fad5b-d9cb-469f-a165-70867728950e"}},
    {"id": APIM + "/x/sp1", "keyCredentials": [{"key": CERT, "type": "AsymmetricX509Cert", "usage": "Verify"}]},
    {"id": APIM + "/x/pk", "properties": {"privateKey": V["rawkey"]}},
    {"id": APIM + "/x/query", "properties": {"query": '| extend password = extract(@"pw=(\\S+)", 1, CommandLine)',
                                            "description": 'CommandLine has "Password=" or CommandLine has "pwd="'}},
    {"id": APIM + "/x/slash", "properties": {"displayName": "partner-config-2", "value": V["slashkey"], "secret": False}},
    {"id": APIM + "/x/path", "properties": {"displayName": "partner-path", "value": "/api/v1/orders/items", "secret": False}},
    {"id": APIM + "/x/url", "properties": {"serviceUrl": f"https://fn2.azurewebsites.net/api/x?code={V['fnkey2']}&page=2",
                                          "next": "https://x.example/list?state=" + rnd(40) + "&page=2"}},
    {"id": APIM + "/x/conn", "properties": {"connectionString": f"Server=tcp:db1,1433;User ID=app;Password={V['dbpw']};Encrypt=True"}},
]}
LOG = [{"TimeGenerated": "2026-12-11T09:00:00Z", "Url": "https://x.example/api", "Message": f"retry with Authorization: Bearer {V['jwt']}"},
       {"TimeGenerated": "2026-12-11T09:01:00Z", "Correlation": DECOY, "Message": "high-entropy in a log row is not a credential on its own"}]

P = os.path.join(T, "proj")
OD = os.path.join(P, "data", "raw", "tenant-2026-12-11")
out = io.StringIO()
with contextlib.redirect_stdout(out):
    _common.save(OD, "apim_config", "arm", APIM + "?api-version=2024-05-01", 200, copy.deepcopy(ARM))
    _common.save(OD, "apim_logs", "log_analytics", {"workspace": "ws", "query": "AppRequests | take 2"}, 200, copy.deepcopy(LOG))
printed = out.getvalue()


def every_file(base):
    for p in glob.glob(os.path.join(base, "**", "*"), recursive=True):
        if os.path.isfile(p):
            yield p, open(p, "rb").read().decode("utf-8", "replace")


def leaks(base, extra=""):
    """Every value, an 8-character prefix or suffix of one, or its SHA-256, SHA-1 or MD5, found in a file or text."""
    got = []
    for name, v in V.items():
        if name == "pem":
            v = v.split("\n")[1]  # the key itself; its BEGIN and END lines are the same in every key
        marks = {v, v[:8], v[-8:]} | {getattr(hashlib, h)(v.encode()).hexdigest() for h in ("sha256", "sha1", "md5")}
        for p, text in list(every_file(base)) + [("(printed)", extra)]:
            if any(m in text for m in marks):
                got.append(f"{name} in {os.path.relpath(p, base) if p != '(printed)' else p}")
    return got


# ---- Part 1: never save a value -------------------------------------------------------------------------------------
check(f"no saved read, record or printed line holds a value, a prefix, a suffix or a hash of one (got {leaks(P, printed)[:4]})",
      not leaks(P, printed))
side = json.load(open(os.path.join(OD, "clear-text", "apim_config.clear-text.json")))
check("the record beside the read keeps object id, element path, rule, length and entropy band only",
      side["found"] and all(set(f) == {"object", "path", "rule", "length", "entropy_band"} for f in side["found"]))
saved = json.load(open(os.path.join(OD, "apim_config.json")))
nv = saved["result"]["value"][0]["properties"]["value"]
check(f"a credential is replaced by a marker with its rule, length and band (got {nv})",
      nv == f"[clear-text: high-entropy, {len(V['namedkey'])} chars, high entropy; not saved]")
check("a non-credential value is saved as it was", saved["result"]["value"][2]["properties"]["value"] == "westeurope")
check("the save line says how many it found, never what", "clear-text=" in printed)

# ---- Part 2: a pattern and a place ---------------------------------------------------------------------------------
F = {}
for f in side["found"]:
    F.setdefault(f["object"].rsplit("/", 2)[-2] + "/" + f["object"].rsplit("/", 1)[-1], []).append((f["rule"], f["path"], f["length"]))
rules = lambda k: sorted(r for r, _, _ in F.get(k, []))
check(f"a high-entropy key in a non-secret named value is found (got {rules('namedValues/nv-key')})", rules("namedValues/nv-key") == ["high-entropy"])
check(f"a value under a password name alone needs owner confirmation (got {rules('namedValues/nv-pass')})", rules("namedValues/nv-pass") == ["name-hint"])
check("a word, a Key Vault reference and a documentation sample are not found",
      not F.get("namedValues/nv-region") and not F.get("namedValues/nv-vault") and not F.get("namedValues/nv-sample"))
want = ["basic", "bearer", "high-entropy", "high-entropy", "jwt", "key-prefix", "name-hint", "pem", "sas"]
check(f"in a policy: a JWT, a Bearer token, a hex key under x-api-key, a Basic password, a SAS signature, a private key, a "
      f"known key prefix and a key in a backend URL; never the vault reference or the expression (got {rules('policies/policy')})", rules("policies/policy") == want)
check("a policy finding says where in the policy", any("set-header[@name='Authorization']/value[1]" in p for _, p, _ in F["policies/policy"]))
check(f"a backend: a Basic parameter and a function key, never the certificate thumbprint (got {rules('backends/be1')})",
      rules("backends/be1") == ["basic", "high-entropy"])
check(f"a logger: the shared access key in its connection string, never its name; an instrumentation key by reference is not "
      f"(got {rules('loggers/eh1')}, {rules('loggers/ai1')})", rules("loggers/eh1") == ["connection-string"] and not F.get("loggers/ai1"))
check(f"a diagnostic: a request's credential headers logged are one place, bodies logged another; a response's Set-Cookie "
      f"is logged-header and its Authorization the owner's to confirm; never a masked header or zero bytes "
      f"(got {F.get('diagnostics/applicationinsights')})",
      sorted(F.get("diagnostics/applicationinsights", [])) == sorted([
          ("logged-header", "properties.frontend.request.headers (Authorization, Ocp-Apim-Subscription-Key)", None),
          ("logged-body", "properties.frontend.request.body.bytes (8192 bytes)", None),
          ("logged-header", "properties.backend.response.headers (Set-Cookie)", None),
          ("logged-response-header", "properties.backend.response.headers (Authorization)", None)]))
check("a scheme word before a reference, an expression, a cache entry's key and a counter key are not found; a short "
      "literal under a credential header's name needs owner confirmation",
      [p for r, p, _ in F["policies/policy"] if r == "name-hint"] == ["properties.value > set-header[@name='X-Partner-Token']/value[1]"])
check("a thumbprint, an etag, a SHA-256, a GUID, an app setting's vault reference and 'Basic realm' are not found",
      not F.get("certificates/c1") and not F.get("x/ref"))
check(f"a public certificate under a key's name is not found and is saved as it was; a private key with no PEM armour is "
      f"found (got {rules('x/sp1')}, {rules('x/pk')})",
      not F.get("x/sp1") and rules("x/pk") == ["high-entropy"] and CERT in open(os.path.join(OD, "apim_config.json")).read())
check(f"a query that names a password is not found; a password in a connection string is (got {rules('x/query')}, {rules('x/conn')})",
      not F.get("x/query") and rules("x/conn") == ["connection-string"])
check(f"a key that opens with a slash is found; a path is not (got {rules('x/slash')}, {rules('x/path')})",
      rules("x/slash") == ["high-entropy"] and not F.get("x/path"))
check(f"a key in a URL's query string (?code=) is found, in a policy and in a setting; a random value under a parameter "
      f"not named for a key is not (got {rules('x/url')}, {[r for r, p, _ in F['policies/policy'] if 'set-backend-service' in p]})",
      rules("x/url") == ["high-entropy"] and [r for r, p, _ in F["policies/policy"] if "set-backend-service" in p] == ["high-entropy"])
check("a read's kind is read as scripts write it: 'resource graph' and 'arm (reduced)' are configuration, a log query a log",
      [cleartext.mode_of(k) for k in ("resource graph", "resource_graph", "arm (reduced: see the script)", "log_analytics", "log analytics")]
      == ["config", "config", "config", "log", "log"])
check("each length is the value's own length", all(l == len(V["jwt"]) for r, _, l in F["policies/policy"] if r == "jwt"))
_sc = cleartext.Scan()
_sc.xml('<!-- e.g. <base /> <set-header name="Authorization"><value>' + V["basic"] + '</value></set-header> -->\n'
        '<policies><inbound><base /><check-header name="X-Partner" failed-check-httpcode="401"><value>Basic ' + V["basic"]
        + '</value></check-header></inbound></policies>', ["properties", "value"], "/x/where")
_paths = sorted(f["path"] for f in _sc.found)
check(f"a match inside an XML comment is named as in the comment, and a <value> by the element that holds it (got {_paths})",
      len(_paths) == 2 and any("comment[1] before <policies> > set-header[@name='Authorization']" in x for x in _paths)
      and any(x.endswith("check-header[@name='X-Partner']/value") for x in _paths)
      and not any("base[" in x for x in _paths))
lside = json.load(open(os.path.join(OD, "clear-text", "apim_logs.clear-text.json")))
check(f"a log row: a Bearer JWT is found, a high-entropy correlation id is not (got {[f['rule'] for f in lside['found']]})",
      [f["rule"] for f in lside["found"]] == ["jwt"] and lside["mode"] == "log"
      and DECOY in open(os.path.join(OD, "apim_logs.json")).read())


def tool(*args):
    r = subprocess.run([sys.executable, "-I", os.path.join(S, args[0]), *args[1:]], capture_output=True, text=True, cwd=P,
                       env=dict(os.environ, THREATS_IT=TI))
    return r.returncode, r.stdout + r.stderr


rc, o = tool("cleartext.py", "check", P)
check(f"cleartext.py check passes on what save() wrote (got {rc}: {o.strip()[:200]})", rc == 0)
OLD = os.path.join(P, "data", "raw", "tenant-2026-12-01")
os.makedirs(OLD)
json.dump({"name": "old_read", "kind": "arm", "request": "x", "run_at": "2026-12-01T09:00:00+00:00", "http_status": 200,
           "result": {"value": [{"id": APIM + "/namedValues/nv-key", "properties": {"displayName": "partner-config", "value": V["namedkey"]}}]}},
          open(os.path.join(OLD, "old_read.json"), "w"))
rc, o = tool("cleartext.py", "check", P)
check(f"a read saved with a value fails the check, which names where and never prints the value (got {rc})",
      rc == 1 and "old_read.json" in o and "high-entropy" in o and not leaks(os.path.join(T, "none"), o))
rc, o = tool("cleartext.py", "scrub", P)
rc2, o2 = tool("cleartext.py", "check", P)
check(f"scrub replaces it in place and writes its record; the check then passes (got {rc}, {rc2}: {o2.strip()[:160]})",
      rc == 0 and rc2 == 0 and not leaks(P, o + o2) and os.path.isfile(os.path.join(OLD, "clear-text", "old_read.clear-text.json")))

# ---- Part 2b: command lines: never saved from a log; a password on one is a finding --------------------------------
# No pattern set is complete, so from a log read a command line is never saved: only its length and the marker of each
# credential the rule recognises in it. The rule records the finding. In a configuration read (a start-up command) only
# the credential is replaced. No check below prints a saved line: a failure names the form, never what was saved.
pw = lambda: rnd(11) + "!"
CMARK = lambda line: f"[command line: {len(line)} chars; not saved]"
FORMS = [  # (form, command line with {v} where the password goes)
    ("net user <name> <password> /add", "net user svc_backup {v} /add"),
    ("net1 user, a switch before the name", "net1 user /domain svc_x {v}"),
    ("net.exe user, the password quoted", 'C:\\Windows\\System32\\net.exe user svc_y "{v}" /add'),
    ("net use <device> <target> <password> /user:", "net use Z: \\\\srv1\\share {v} /user:corp\\svc"),
    ("net use <target> <password>", "net use \\\\srv1\\ipc$ {v} /user:corp\\svc"),
    ("net use <target> /user:<x> <password>", "net use \\\\fs01\\ipc$ /user:corp\\admin {v}"),
    ("net use <target> /u:<x> <password>", "net use \\\\fs01\\c$ /u:corp\\admin {v}"),
    ("sqlcmd -P", "sqlcmd -S db -U sa -P {v}"),
    ("sqlcmd -P<password>, attached", "sqlcmd -S db -U sa -P{v}"),
    ('sqlcmd -P"<password>", attached and quoted', 'sqlcmd -S db -U sa -P"{v}" -Q x'),
    ("osql -P", "osql.exe -S db -U sa -P {v} -Q x"),
    ("bcp -P", "bcp db.dbo.t out t.dat -S db -U sa -P {v} -c"),
    ("psexec -p", "PsExec64.exe \\\\host1 -u corp\\adm -p {v} cmd.exe"),
    ("paexec -p", "paexec \\\\host1 -u adm -p '{v}' cmd"),
    ("plink -pw", "plink.exe -ssh root@10.0.0.5 -pw {v} uptime"),
    ("pscp -pw", "pscp -pw {v} f.txt root@10.0.0.5:/tmp"),
    ("schtasks /rp", "schtasks /create /tn t1 /tr c.exe /ru corp\\svc /rp {v}"),
    ("schtasks /p", "schtasks.exe /query /s host1 /u corp\\adm /p {v}"),
    ("cmdkey /pass:", "cmdkey /generic:host1 /user:adm /pass:{v}"),
    ("wmic /password:, quoted", 'wmic /node:host1 /user:adm /password:"{v}" process list'),
    ("mysql -p<password>", "mysql -u root -p{v} shop"),
    ("mysqldump -p<password>", "mysqldump -h db -u root -p{v} shop"),
    ("curl -u <user:password>", "curl -u admin:{v} https://x.example/y"),
    ("curl -u<user:password>, attached", "curl -uadmin:{v} https://x.example/y"),
    ("curl --user <user:password>", "curl.exe --user admin:{v} https://x.example/y"),
    ("wget --proxy-user=<user:password>", "wget --proxy-user=admin:{v} https://x.example/f"),
    ("--password <v>", "app.exe --password {v} --verbose"),
    ("-Password <v>", "New-Thing -Name x -Password {v}"),
    ("-AdminPassword, quoted", "Install.ps1 -AdminPassword '{v}' -Force"),
    ("/password:<v>", "tool.exe /user:x /password:{v}"),
    ("--passphrase <v>", "gpg --batch --passphrase {v} -d f.gpg"),
    ("-secret <v>", "tool -secret {v}"),
    ("-ClientSecret <v>", "Connect-Thing -ClientId abc -ClientSecret {v}"),
    ("-apikey <v>", "x.exe -apikey {v}"),
    ("--api-key <v>", "nuget push p.nupkg --api-key {v}"),
    ("--token <v>", "agent.exe --token {v} --url https://x.example"),
    ("-AccessKey <v>", "Set-Thing -AccessKey {v}"),
    ("ConvertTo-SecureString <v> -AsPlainText", 'ConvertTo-SecureString "{v}" -AsPlainText -Force'),
    ("ConvertTo-SecureString -AsPlainText -Force -String <v>", "ConvertTo-SecureString -AsPlainText -Force -String {v}"),
    ("a password in a URL's user part", "git clone https://deploy:{v}@git.example/r.git"),
]
NOT = ["net user john /domain", "net user john *", "net user", "net user administrator /active:yes", "ssh -p 2222 host",
       "mkdir -p /a/b", "netstat -p tcp", "sqlcmd -S db -E -p", "Set-ADUser x -PasswordNeverExpires $true",
       "New-Thing -Password $cred", "New-Thing -Password (Get-Secret x)", "curl -u %USER% https://x",
       "curl -X POST https://x/y -d @b.json", "app.exe --token-url https://x", "cmd /c dir /p", "tool -TokenType Bearer",
       "tool --password-file f.txt", "dotnet user-secrets set k v", "net use Z: \\\\srv1\\share /persistent:no",
       "net use * \\\\srv1\\share", "curl -u admin: https://x", "ConvertTo-SecureString $enc -Key $k",
       "ConvertTo-SecureString 01000000d08c9ddf0115d1118c7a00c04fc297eb", "tool --password -", "wget -U a:b https://x",
       "mysql -u root -p shop", "tool --token ''", "net user svc [clear-text: command-line, 12 chars, high entropy; not saved] /add",
       'PsExec.exe \\\\h1 -s cmd /c "app.exe -p 8080"', "paexec \\\\h1 -p 22 cmd", "ffmpeg -i a.mp4 -pass 1 -f null x",
       "x264 --pass 2 in.y4m", "app.exe --no-password x", "app.exe --no_token x", "app.exe --without-password x",
       "app.exe --skip-token x", "app.exe --token ab", "sqlcmd -S db -E -P -Q x"]
for i, (_, line) in enumerate(FORMS):
    V[f"cmd{i}"] = pw()
# a switch of any tool whose name ends in a credential word is a name hint only: its owner confirms
HINT = {"--password <v>", "-Password <v>", "-AdminPassword, quoted", "/password:<v>", "--passphrase <v>", "-secret <v>",
        "-ClientSecret <v>", "-apikey <v>", "--api-key <v>", "--token <v>", "-AccessKey <v>"}
rule_of = lambda i: "name-hint" if FORMS[i][0] in HINT else "command-line"
mark_of = lambda rule, v: cleartext.MARK.format(rule=rule, n=len(v), band=cleartext.band(v))
inline = lambda i: FORMS[i][1].format(v=mark_of(rule_of(i), V[f"cmd{i}"]))  # a configuration read: the rest is kept
CL = os.path.join(T, "cmdline")
CD = os.path.join(CL, "data", "raw", "tenant-2026-12-12")
ROWS = [{"Timestamp": "2026-12-12T09:00:00Z", "DeviceName": "dev-1", "ProcessCommandLine": line.format(v=V[f"cmd{i}"])}
        for i, (_, line) in enumerate(FORMS)]
ROWS += [{"Timestamp": "2026-12-12T09:00:00Z", "DeviceName": "dev-1", "ProcessCommandLine": line} for line in NOT]
ROWS += [{"Timestamp": "2026-12-12T09:00:00Z", "Description": line.format(v=pw())} for _, line in FORMS]  # kept, so not in V
# the forms an adversarial review found reaching the disk (1.21.4): the rule knows three; the line is never saved
LEAKED = [  # (form, line with {u} a user, {h} a host and {v} the password, the rule that records it or None)
    ("net use <target> /user:<x> <password>", "net use \\\\{h}\\ipc$ /user:corp\\{u} {v}", "command-line"),
    ("sqlcmd -P<password>", "sqlcmd -S {h} -U {u} -P{v}", "command-line"),
    ("curl -u<user:password>", "curl -u{u}:{v} https://{h}.example/y", "command-line"),
    ("7z a -p<password>", "7z.exe a -p{v} out.7z C:\\Users\\{u}\\docs", None),
    ("rar -hp<password>", "rar a -hp{v} out.rar \\\\{h}\\share", None),
    ("reg add Winlogon DefaultPassword", 'reg add "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon" /v '
                                         "DefaultPassword /t REG_SZ /d {v} /f", None),
    ("openssl -passout pass:", "openssl pkcs12 -export -in {u}.pem -out {h}.p12 -passout pass:{v}", None),
    ("az login -p", "az login -u {u}@{h}.example -p {v}", None),
    ("docker login -p", "docker login -u {u} -p {v} {h}.azurecr.io", None),
    ("sshpass -p", "sshpass -p {v} ssh {u}@{h}", None),
    ("winrs -p:", "winrs -r:{h} -u:{u} -p:{v} ipconfig", None),
    ("dsadd -pwd", "dsadd user cn={u},dc=corp,dc=local -pwd {v}", None),
    ("ConvertTo-SecureString, piped", "powershell -c \"'{v}' | ConvertTo-SecureString -AsPlainText -Force\"", None),
    ("java -D...keyStorePassword=", "java -Djavax.net.ssl.keyStorePassword={v} -jar {h}.jar", None),
    ("msbuild /p:DeployPassword=", "msbuild app.sln /p:DeployUser={u} /p:DeployPassword={v}", None),
    ("a webhook URL whose path is the secret", "curl -X POST https://{h}.example/services/{v} -d @m.json", None),
]
LK = []
for i, (_, line, _) in enumerate(LEAKED):
    V[f"lk_v{i}"], V[f"lk_u{i}"], V[f"lk_h{i}"] = pw(), "u" + rnd(9), "h" + rnd(9)
    LK.append(line.format(v=V[f"lk_v{i}"], u=V[f"lk_u{i}"], h=V[f"lk_h{i}"]))
ROWS += [{"Timestamp": "2026-12-12T09:00:00Z", "DeviceName": "dev-1", "ProcessCommandLine": line} for line in LK]
o_cl = io.StringIO()
with contextlib.redirect_stdout(o_cl):
    _common.save(CD, "proc_events", "log_analytics", {"workspace": "ws", "query": "DeviceProcessEvents | take 9"}, 200, copy.deepcopy(ROWS))
    _common.save(CD, "proc_config", "rest", "x", 200, [{"CommandLine": FORMS[0][1].format(v=V["cmd0"])}])
sv = json.load(open(os.path.join(CD, "proc_events.json")))["result"]
cs = json.load(open(os.path.join(CD, "clear-text", "proc_events.clear-text.json")))
byrow = {}
for f in cs["found"]:
    byrow.setdefault(int(f["path"][1:f["path"].index("]")]), []).append(f)
for i, (form, line) in enumerate(FORMS):
    f, v = byrow.get(i, []), V[f"cmd{i}"]
    check(f"command line, {form}: from a log only the line's length and a {rule_of(i)} marker are saved; its record names "
          f"the rule and the length (got {[(x['rule'], x['length'] == len(v)) for x in f]})",
          sv[i]["ProcessCommandLine"] == CMARK(line.format(v=v)) + " " + mark_of(rule_of(i), v) and sv[i]["DeviceName"] == "dev-1"
          and [(x["rule"], x["length"], x["path"]) for x in f] == [(rule_of(i), len(v), f"[{i}].ProcessCommandLine")])
for line, v, kw in (("chrome.exe --type=renderer --service-request-channel-token={v} --field-trial-handle=1", secrets.token_hex(16),
                     "a browser's --service-request-channel-token=<hex>"),
                    ("docker build --secret {v} .", "id=x,src=path", "docker build --secret id=x,src=path")):
    sc = cleartext.Scan("log")
    got = sc.run([{"ProcessCommandLine": line.format(v=v)}])[0]["ProcessCommandLine"]
    check(f"command line, {kw}: recorded as a name hint for its owner to confirm, never command-line "
          f"(got {[f['rule'] for f in sc.found]})",
          got == CMARK(line.format(v=v)) + " " + mark_of("name-hint", v) and [f["rule"] for f in sc.found] == ["name-hint"])
o0 = len(FORMS)
nf = [NOT[n - o0] for n in range(o0, o0 + len(NOT)) if byrow.get(n) or sv[n]["ProcessCommandLine"] != CMARK(NOT[n - o0])]
check(f"not a password on a command line: no finding, and from a log only the line's length is saved "
      f"(wrong for: {'; '.join(nf) or 'none'})", not nf)
o1 = o0 + len(NOT)
# a password in a URL is a strong pattern of its own (1.23.1): under any key it is a connection string, never saved
URLF = "a password in a URL's user part"
nd = [FORMS[n - o1][0] for n in range(o1, o1 + len(FORMS))
      if FORMS[n - o1][0] != URLF and (byrow.get(n) or sv[n]["Description"] != ROWS[n]["Description"])]
check(f"the same lines under a key that is not a command line (Description) are left alone (got {nd})", not nd)
nu = next(n for n in range(o1, o1 + len(FORMS)) if FORMS[n - o1][0] == URLF)
check(f"except a password in a URL, which is a connection string under any key (got {[f['rule'] for f in byrow.get(nu, [])]})",
      [f["rule"] for f in byrow.get(nu, [])] == ["connection-string"] and sv[nu]["Description"] != ROWS[nu]["Description"])
o2 = o1 + len(FORMS)
for i, (form, line, rule) in enumerate(LEAKED):
    f, v = byrow.get(o2 + i, []), V[f"lk_v{i}"]
    check(f"command line found reaching the disk, {form}: none of its text is saved, only the marker form; "
          f"{'its record names ' + rule if rule else 'the rule does not know it, so it has no record'} "
          f"(got {[x['rule'] for x in f]})",
          sv[o2 + i]["ProcessCommandLine"] == CMARK(LK[i]) + (" " + mark_of(rule, v) if rule else "")
          and [x["rule"] for x in f] == ([rule] if rule else []))
pc = json.load(open(os.path.join(CD, "proc_config.json")))["result"]
check("in a configuration read, a password under a CommandLine key is replaced and the rest of the line kept",
      pc[0]["CommandLine"] == inline(0))
V["app_v"] = pw()
AC = '/bin/sh -c "curl -u deploy:{v} https://x.example/warmup && node server.js"'
SITE = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg/providers/Microsoft.Web/sites/app1"
with contextlib.redirect_stdout(io.StringIO()):
    _common.save(CD, "site_config", "arm", "x", 200, {"id": SITE, "properties": {"siteConfig": {"appCommandLine": AC.format(v=V["app_v"])}}})
sc_ = json.load(open(os.path.join(CD, "site_config.json")))["result"]
scs = json.load(open(os.path.join(CD, "clear-text", "site_config.clear-text.json")))
check(f"a configured start-up command (appCommandLine) keeps its text, and only its recognised credential is replaced "
      f"(got {[x['rule'] for x in scs['found']]})",
      sc_["properties"]["siteConfig"]["appCommandLine"] == AC.format(v=mark_of("command-line", V["app_v"]))
      and [(x["rule"], x["length"]) for x in scs["found"]] == [("command-line", len(V["app_v"]))])
check(f"no saved read, record or printed line holds a password, a user or a host of a command line, a prefix, a suffix "
      f"or a hash of one (got {leaks(CL, o_cl.getvalue())[:4]})", not leaks(CL, o_cl.getvalue()))
sc2 = cleartext.Scan("log")
again = sc2.run(copy.deepcopy(sv))
sc3 = cleartext.Scan("config")
again3 = sc3.run(copy.deepcopy(sc_))
check("a line saved in the marker form, scanned again, is left as it is and records nothing (log and configuration)",
      again == sv and not sc2.found and not sc2.lines and again3 == sc_ and not sc3.found and not sc3.lines)
# 1.23.1: a password inside a URL in a configuration value; a logged access_key or token_id header
V["url_pw"] = pw()
scu = cleartext.Scan("config")
gotu = scu.run({"id": "/x/settings/s1", "properties": {"DATABASE_URL": f"postgres://app:{V['url_pw']}@db.example:5432/x",
                                                       "CACHE": "redis://:{{cache-pass}}@cache:6379", "SITE": "https://h.example:8443/p@x"}})
check(f"a password inside a URL in a setting is a connection string; a reference and a path are not (got {[f['rule'] for f in scu.found]})",
      [(f["rule"], f["length"]) for f in scu.found] == [("connection-string", len(V["url_pw"]))]
      and V["url_pw"] not in json.dumps(gotu) and gotu["properties"]["CACHE"] == "redis://:{{cache-pass}}@cache:6379")
V["url_cmd"] = pw()
scc = cleartext.Scan("log")
scc.run([{"ProcessCommandLine": f"psql postgres://app:{V['url_cmd']}@db.example/x"}])
check(f"the same in a command line stays command-line (got {[f['rule'] for f in scc.found]})",
      [f["rule"] for f in scc.found] == ["command-line"])
sch = cleartext.Scan("config")
sch.run({"id": "/x/diagnostics/d2", "properties": {"frontend": {"request": {"headers": ["access_key", "token_id", "X-Trace-Id"]}}}})
check(f"a logged access_key or token_id header is logged-header; a trace id is not (got {[(f['rule'], f['path']) for f in sch.found]})",
      [(f["rule"], f["path"]) for f in sch.found] == [("logged-header", "properties.frontend.request.headers (access_key, token_id)")])
V["after_mark"] = pw()
tail = f"[command line: 13 chars; not saved] {mark_of('command-line', pw())} net user a {V['after_mark']}"
sc4 = cleartext.Scan("log")
got4 = sc4.run([{"ProcessCommandLine": tail}])[0]["ProcessCommandLine"]
check(f"a line that only starts with the marker form and goes on is not saved already: it is replaced again and its "
      f"credential recorded (got {[(f['rule'], f['length']) for f in sc4.found]}, {len(sc4.lines)} lines)",
      got4 == CMARK(tail) + " " + mark_of("command-line", V["after_mark"]) and len(sc4.lines) == 1
      and [(f["rule"], f["length"]) for f in sc4.found] == [("command-line", len(V["after_mark"]))])
for line, kw in (("app.exe --password={v}", "--password=<v>"), ("wget --http-password={v} https://x.example/f", "--http-password=<v>")):
    v = pw()
    sc = cleartext.Scan("log")
    got = sc.run([{"ProcessCommandLine": line.format(v=v)}])[0]["ProcessCommandLine"]
    check(f"command line, {kw}: recorded as the connection string pattern it already was (got {[f['rule'] for f in sc.found]})",
          got == CMARK(line.format(v=v)) + " " + mark_of("connection-string", v) and [f["rule"] for f in sc.found] == ["connection-string"])
# the three lines an independent review found saved whole (1.21.4): in a log read, and nested in a derived record
R3 = ["net user svc_backup {v} /add", "sqlcmd -S db -U sa -P {v}", "curl -u admin:{v} https://x/y"]
R3V = [rnd(7) + "!" + rnd(2), rnd(10) + "!", rnd(13)]
for k, v in enumerate(R3V):
    V[f"r3_{k}"] = v
R3W = [CMARK(l.format(v=v)) + " " + mark_of("command-line", v) for l, v in zip(R3, R3V)]
with contextlib.redirect_stdout(io.StringIO()):
    _common.save(CD, "r3_log", "log_analytics", {"workspace": "ws", "query": "q"}, 200,
                 [{"ProcessCommandLine": l.format(v=v)} for l, v in zip(R3, R3V)])
    _common.save(CD, "r3_trees", "derived", "x", 200, [{"tree": 1, "processes": [{"pid": 7, "command_line": l.format(v=v)}]}
                                                      for l, v in zip(R3, R3V)])
r3l = [r["ProcessCommandLine"] for r in json.load(open(os.path.join(CD, "r3_log.json")))["result"]]
r3t = [t["processes"][0]["command_line"] for t in json.load(open(os.path.join(CD, "r3_trees.json")))["result"]]
check("the three lines found saved whole (net user, sqlcmd -P, curl -u): a ProcessCommandLine column keeps the marker form only",
      r3l == R3W)
check("and so does a command_line nested in a derived record", r3t == R3W)
check("no file holds one of the three", not leaks(CL))
before = {p: open(p, "rb").read() for p, _ in every_file(CL)}
rc, o = tool("cleartext.py", "check", CL)
rc2, o2 = tool("cleartext.py", "scrub", CL)
check(f"cleartext.py check passes on what save() wrote, and scrub changes nothing in it (got {rc}, {rc2}: {o.strip()[:160]})",
      rc == 0 and rc2 == 0 and before == {p: open(p, "rb").read() for p, _ in every_file(CL)})
CW = os.path.join(T, "cmdwhole")
RAW = os.path.join(CW, "data", "raw", "tenant-2026-12-12")
os.makedirs(RAW)
json.dump({"name": "proc", "kind": "log_analytics", "request": "q", "run_at": "2026-12-12T09:00:00+00:00", "http_status": 200,
           "result": [{"DeviceName": "dev-1", "ProcessCommandLine": "cmd /c whoami"}]}, open(os.path.join(RAW, "proc.json"), "w"))
rc, o = tool("cleartext.py", "check", CW)
check(f"cleartext.py check fails a log read holding a command line whole, with no credential in it: it names the file, the "
      f"element and the length, never the text, and says to scrub (got {rc})",
      rc == 1 and "proc.json: [0].ProcessCommandLine: a command line, 13 chars" in o and "whoami" not in o and "scrub" in o)
rc, o = tool("cleartext.py", "scrub", CW)
rc2, o2 = tool("cleartext.py", "check", CW)
check(f"scrub replaces it, and the check then passes (got {rc}, {rc2}: {o2.strip()[:160]})",
      rc == 0 and rc2 == 0 and json.load(open(os.path.join(RAW, "proc.json")))["result"][0]["ProcessCommandLine"]
      == "[command line: 13 chars; not saved]")
CK = os.path.join(T, "cmdcheck")
os.makedirs(os.path.join(CK, "data", "raw", "tenant-2026-12-12"))
os.makedirs(os.path.join(CK, "data", "derived"))
json.dump({"name": "proc", "kind": "log_analytics", "request": "q", "run_at": "2026-12-12T09:00:00+00:00", "http_status": 200,
           "result": [{"ProcessCommandLine": R3[0].format(v=R3V[0])}]},
          open(os.path.join(CK, "data", "raw", "tenant-2026-12-12", "proc.json"), "w"))
json.dump({"trees": [{"processes": [{"command_line": R3[0].format(v=R3V[0])}]}]}, open(os.path.join(CK, "data", "derived", "trees.json"), "w"))
rc, o = tool("cleartext.py", "check", CK)
check(f"cleartext.py check fails a saved read and a derived file still holding a password on a command line, names the "
      f"rule and the length, and never prints the value (got {rc})",
      rc == 1 and "proc.json" in o and "trees.json" in o and o.count(f"command-line, {len(R3V[0])} chars") == 2
      and not leaks(os.path.join(T, "none"), o))
CD = os.path.join(T, "cmdderived")
os.makedirs(os.path.join(CD, "data", "derived"))
json.dump({"trees": [{"processes": [{"command_line": "cmd /c whoami"}]}]}, open(os.path.join(CD, "data", "derived", "trees.json"), "w"))
rc, o = tool("cleartext.py", "check", CD)
check(f"cleartext.py check fails a derived file holding a command line whole, with no credential in it (got {rc})",
      rc == 1 and "trees.json: trees[0].processes[0].command_line: a command line, 13 chars" in o and "whoami" not in o)
check("command-line is a rule the gate knows, with words for the reports",
      "command-line" in cleartext.PATTERN_RULES and cleartext.WHAT.get("command-line") == "a password given on a command line")
# bounded work: a long line of a tool's name, or of URL-like text, over and over is scanned in linear time ("a." is
# the one a URL's scheme run made quadratic: 1.46 s on 32 KB)
for unit in ("curl ", "psexec ", "net user a ", "ConvertTo-SecureString ", "http://a ", "a:b@", "a."):
    big = unit * (200_000 // len(unit))
    t0 = time.perf_counter()
    cleartext.Scan("log").run([{"ProcessCommandLine": big}])
    took = time.perf_counter() - t0
    print(f"     (200 KB of {unit.strip()!r}: {took:.3f} s)")
    check(f"200 KB of repeated {unit.strip()!r} under ProcessCommandLine is scanned in under 1 second (took {took:.2f} s)", took < 1.0)
# a password typed on a command line is in a process log, not a stored value: the two counts say so, apart
COVL = {"reads": 3, "values": 9, "config_reads": 2, "log_reads": 1, "from": "2026-12-12T00:00:00Z", "to": "2026-12-12T00:00:00Z"}


def confirmed(*rules):
    rows = [{"id": f"o{k}|p{k}|{r}", "label": f"CT-{k:03d}", "class": "CONFIRMED"} for k, r in enumerate(rules, 1)]
    return rows, {w["id"]: {"rule": r, "object": f"o{k}", "path": f"p{k}", "place": "x", "length": 9, "entropy_band": "high",
                            "location": {}, "present": {}} for k, (w, r) in enumerate(zip(rows, rules), 1)}


LOGT = ("(a setting set to send a credential-bearing header to a log holds no value itself, and sends one only when a "
        "call carries it; no log was read, so whether one was written is not known)")
LOGB = ("1 is a logging setting set to write one into a log as plain text whenever a call carries one (the setting holds "
        "no value, and no log was read, so whether one was written is not known).")
STORED = "1 is a value stored as plain text rather than locked in a secrets vault"
for rules, tech_s, brief_s, what in (
        (("high-entropy", "logged-header", "command-line"),
         f"Of the 3 CONFIRMED, 1 are stored values, 1 was typed on a command line (the process log holds the command), and 1 "
         f"are logging settings {LOGT}.", f"Of them, {STORED}, 1 was typed on a command line and recorded in a process log, "
         f"and {LOGB}", "one stored value, one logging setting and one typed on a command line: each counted apart"),
        (("command-line", "command-line"),
         f"Of the 2 CONFIRMED, 0 are stored values, 2 were typed on a command line (the process log holds the command), and "
         f"0 are logging settings {LOGT}.", "Of them, 2 were typed on a command line and recorded in a process log.",
         "two typed on a command line: were"),
        (("high-entropy", "logged-header"), f"Of the 2 CONFIRMED, 1 are stored values and 1 are logging settings {LOGT}.",
         f"Of them, {STORED}, and {LOGB}", "no command-line item: the sentences read exactly as before")):
    rows_, items_ = confirmed(*rules)
    t_, b_ = cleartext.technical(rows_, items_, COVL), cleartext.briefing(rows_, COVL, items_)
    check(f"the counts, {what}", tech_s in t_ and brief_s in b_)

# ---- Part 3: the gate's clear-text set -----------------------------------------------------------------------------
now = dt.datetime.fromisoformat(side["read_at"])
op = os.path.join(OLD, "clear-text", "old_read.clear-text.json")
s3 = json.load(open(op))  # the read of 2026-12-01 holds one place no later read covers: it is older than 7 days
s3["read_at"] = (now - dt.timedelta(days=9)).isoformat()
s3["objects"] = [APIM + "/namedValues/nv-only-then"]
s3["found"][0]["object"] = APIM + "/namedValues/nv-only-then"
json.dump(s3, open(op, "w"))
rc, o = tool("cleartext.py", "ledger", P)
check(f"the ledger gets the clear-text set from the run's reads (got {rc}: {o.strip()[:200]})", rc == 0 and "into the clear-text set" in o)
der = os.path.join(P, "data", "derived")
L = json.load(open(os.path.join(der, "scope.json")))
cts = [i for i in L["items"] if i["kind"] == "clear-text"]
check("each item holds where it is and what matched, never a value", cts and not leaks(der) and
      all(i["label"].startswith("CT-") and "value" not in i for i in cts))


def classes():
    return {(r["id"].split("|")[0].rsplit("/", 1)[-1], r["id"].split("|")[2]): r for r in
            json.load(open(os.path.join(der, "scope-classified.json")))["items"]}


rc, o = tool("in_scope.py", P)
C = classes()
cls = lambda o_, r_: (C.get((o_, r_)) or {}).get("class")
check(f"a pattern at a place read, still there: CONFIRMED (got {cls('nv-key', 'high-entropy')}, {cls('policy', 'jwt')}, "
      f"{cls('eh1', 'connection-string')}, {cls('applicationinsights', 'logged-header')}: {o.strip()[:160]})",
      {cls("nv-key", "high-entropy"), cls("policy", "jwt"), cls("eh1", "connection-string"), cls("applicationinsights", "logged-header")} == {"CONFIRMED"})
check(f"a name hint alone, and bodies logged: NOT ASSESSED, needs owner confirmation (got {cls('nv-pass', 'name-hint')}, "
      f"{cls('applicationinsights', 'logged-body')})", cls("nv-pass", "name-hint") == cls("applicationinsights", "logged-body") == "NOT ASSESSED"
      and "needs owner confirmation" in " ".join(C[("nv-pass", "name-hint")]["why"]))
check(f"found only in a read more than 7 days before the run's read time: LISTED, NOT CONFIRMED (got {cls('nv-only-then', 'high-entropy')})",
      cls("nv-only-then", "high-entropy") == "LISTED, NOT CONFIRMED")
md = open(os.path.join(P, "scope.md")).read()
check("scope.md lists them by label and place, with no object id and no value", "| Clear-text | Place |" in md and "/subscriptions/" not in md
      and not leaks(os.path.join(T, "none"), md))

# removed since: a later read of the same object, without it
NEW = os.path.join(P, "data", "raw", "tenant-2026-12-12")
gone = copy.deepcopy(ARM)
gone["value"][0]["properties"]["value"] = "{{partner-config-vault}}"
with contextlib.redirect_stdout(io.StringIO()):
    _common.save(NEW, "apim_config", "arm", "x", 200, gone)
sp = os.path.join(NEW, "clear-text", "apim_config.clear-text.json")
s2 = json.load(open(sp))
s2["read_at"] = (now + dt.timedelta(hours=2)).isoformat()
json.dump(s2, open(sp, "w"))
rc, o = tool("cleartext.py", "ledger", P)
rc2, o2 = tool("in_scope.py", P)
C = classes()
check(f"no longer there at a later read: NOT IN SCOPE (got {cls('nv-key', 'high-entropy')}: {o.strip()[:120]} {o2.strip()[:120]})",
      cls("nv-key", "high-entropy") == "NOT IN SCOPE")
check(f"still there at the later read: CONFIRMED (got {cls('policy', 'jwt')})", cls("policy", "jwt") == "CONFIRMED")

# the ledger refuses a value, a hash, an object id as a label, and an id in what scope.md publishes
L = json.load(open(os.path.join(der, "scope.json")))


def fault(name, mutate, needle):
    L2 = copy.deepcopy(L)
    mutate(next(i for i in L2["items"] if i["kind"] == "clear-text"))
    json.dump(L2, open(os.path.join(der, "scope.json"), "w"))
    rc, o = tool("in_scope.py", P)
    check(f"{name} (got {rc}: {o.strip()[:160]})", rc == 1 and needle in o and not leaks(os.path.join(T, "none"), o))


fault("a clear-text item that keeps its value is refused", lambda it: it.update(value=V["namedkey"]), "never keeps a value")
fault("one that keeps a hash of it is refused", lambda it: it.update(sha256=hashlib.sha256(V["namedkey"].encode()).hexdigest()), "never keeps a value")
fault("one with a credential in any field is refused", lambda it: it.update(path="x " + V["jwt"]), "holds a credential value")
fault("an object id as its label is refused", lambda it: it.update(label=it["object"]), "object ids go in the appendix only")
fault("an object id in its place is refused", lambda it: it.update(place=it["object"]), "object ids go in the appendix only")
fault("a rule the run does not have is refused", lambda it: it.update(rule="looks-secret"), "is not one of")
json.dump(L, open(os.path.join(der, "scope.json"), "w"))
tool("in_scope.py", P)
rows = json.load(open(os.path.join(der, "scope-classified.json")))["items"]
conf = sorted(r["label"] for r in rows if r["kind"] == "clear-text" and r["class"] == "CONFIRMED")
na = next(r["label"] for r in rows if r["kind"] == "clear-text" and r["class"] == "NOT ASSESSED")
out_ = next(r["label"] for r in rows if r["kind"] == "clear-text" and r["class"] == "NOT IN SCOPE")
n = len(conf)
RULE = {i["label"]: i["rule"] for i in L["items"] if i["kind"] == "clear-text"}
why = {r["label"]: " ".join(r.get("why") or []) + " " + " ".join(r.get("closes") or []) for r in rows if r["kind"] == "clear-text"}
check("a logging setting that is CONFIRMED says it holds no value and no log was read, never that its working was not tested",
      all("no log was read" in why[c] and "still works" not in why[c] for c in RULE if RULE[c] == "logged-header" and c in conf)
      and any(RULE[c] == "logged-header" for c in conf))
check("an owner item says which kind it is, and what its owner settles",
      all("message bodies logged" in why[c] and "bodies carry a credential" in why[c] for c in RULE if RULE[c] == "logged-body"
          and c in why)
      and all("response header logged" in why[c] and "responses carry a credential" in why[c] for c in RULE
              if RULE[c] == "logged-response-header" and c in why)
      and any(RULE[c] == "logged-response-header" for c in why))
for d in ("ir", "dm"):
    os.makedirs(os.path.join(der, d), exist_ok=True)
VEX = [{"id": "V01", "vulnerabilities": ["CVE-2026-0001"], "product": "p", "status": "affected", "action_statement": "a", "assets": [conf[0]]}]
HEAD = {"subject": "s", "extra": [{"id": "Q17", "text": "Is a credential readable in clear text in what this run read?",
                                   "yes_means": "y", "no_means": "n", "gate": "clear-text"}]}
QCT = {"id": "Q17", "answer": "YES", "finding": "f", "clear_text": conf}
MSG = {"id": "ct-apim", "topic": "t", "area": "hygiene", "kind": "precaution", "text": "t", "record": "r", "clear_text": conf}


def reset():
    for d in ("ir", "dm"):
        for f in os.listdir(os.path.join(der, d)):
            os.remove(os.path.join(der, d, f))
    for f in ("vex.json", "headline.json"):
        if os.path.exists(os.path.join(der, f)):
            os.remove(os.path.join(der, f))
    json.dump(HEAD, open(os.path.join(der, "ir-head.json"), "w"))
    json.dump({"title": "t"}, open(os.path.join(der, "dm-head.json"), "w"))
    json.dump(QCT, open(os.path.join(der, "ir", "Q17.json"), "w"))
    json.dump(MSG, open(os.path.join(der, "dm", "ct-apim.json"), "w"))
    open(os.path.join(P, "briefing.md"), "w").write("# Briefing\n\n## 2. Should you be concerned?\n\nYes.\n\n## 3. Next\n\nText.\n")
    open(os.path.join(P, "technical.md"), "w").write("# Technical\n\nSee briefing.md.\n")


reset()
rc, o = tool("check_scope.py", P)
check(f"check_scope passes: the clear-text question lists each CONFIRMED one, a precaution message carries them (got {rc}: {o.strip()[:300]})", rc == 0)


def refused(name, mutate, needle):
    reset()
    mutate()
    rc, o = tool("check_scope.py", P)
    check(f"{name} (got {rc}: {o.strip()[:220]})", rc == 1 and needle in o)


W = lambda name, obj, sub="": (lambda: json.dump(obj, open(os.path.join(der, sub, name), "w")))
refused("a clear-text item in an affected VEX statement is refused", W("vex.json", VEX), "a credential readable in clear text: it is reported as its own finding")
refused("in a YES to the threat's own question (Q2, assets) it is refused",
        W("Q2.json", {"id": "Q2", "answer": "YES", "finding": "f", "assets": [conf[0]]}, "ir"), "never in the threat's statements")
refused("stated as exposed then (Q7) it is refused",
        W("Q7.json", {"id": "Q7", "answer": "YES", "finding": "f", "exposed_then": [conf[0]]}, "ir"), "never in the threat's statements")
refused("clear_text on another question is refused",
        W("Q2.json", {"id": "Q2", "answer": "NO", "finding": "f", "clear_text": [conf[0]]}, "ir"), "only the clear-text question does")
refused("the clear-text question counting one that needs owner confirmation is refused",
        W("Q17.json", dict(QCT, clear_text=conf + [na]), "ir"), "which is NOT ASSESSED")
refused("the clear-text question listing fewer than the ledger's CONFIRMED is refused",
        W("Q17.json", dict(QCT, clear_text=conf[:-1]), "ir"), "list each one")
refused("a NO while the ledger holds CONFIRMED ones is refused",
        W("Q17.json", dict(QCT, answer="NO", clear_text=[]), "ir"), "the answer is YES")
refused("a run with incident-response answers and no clear-text question is refused",
        W("ir-head.json", {"subject": "s"}), "add the clear-text question")
refused("a clear-text place in a flag message is refused", W("ct-apim.json", dict(MSG, kind="flag"), "dm"), "goes in a precaution message")
refused("a message that misses a CONFIRMED one is refused", W("ct-apim.json", dict(MSG, clear_text=conf[:-1]), "dm"), "no precaution message lists")
refused("a message counting one not in scope is refused", W("ct-apim.json", dict(MSG, clear_text=conf + [out_]), "dm"), "which is NOT IN SCOPE")
refused("a headline counting the clear-text set as exposed is refused",
        W("headline.json", [{"label": "Credentials exposed", "value": str(n), "in_brief": True, "counts": {"set": "clear-text", "class": "CONFIRMED"}}]),
        "says readable in clear text")


def doc(name, text, needle=None):
    reset()
    open(os.path.join(P, "briefing.md"), "a").write("\n" + text + "\n")
    rc, o = tool("check_scope.py", P)
    if needle is None:
        check(f"passes: {name} (got {rc}: {o.strip()[:200]})", rc == 0)
    else:
        check(f"refused: {name} (got {rc}: {o.strip()[:200]})", rc == 1 and needle in o)


doc("the CONFIRMED count, readable in clear text", f"{n} credentials are readable in clear text.")
doc("a count that is not the ledger's", f"{n + 3} credentials are readable in clear text.", f"of {n + 3}")
doc("readable in clear text, called exposed", f"{n} credentials readable in clear text were exposed.", "never exposed or compromised")
doc("compromised beside clear text", "The keys stored in clear text are compromised.", "never exposed or compromised")
doc("the clear-text count passed off as the threat's exposure", f"{n} credentials were exposed.", f"of {n}")
doc("a label that needs owner confirmation called readable in clear text", f"{na} is readable in clear text.", f"calls {na}")
n_na = sum(1 for r in rows if r["kind"] == "clear-text" and r["class"] == "NOT ASSESSED")
doc("the class named for the ones that need owner confirmation", f"{n_na} values are readable in clear text: they need owner confirmation.")
doc("a table row", f"| Set | Count |\n|---|---|\n| Readable in clear text | {n + 1} |", f"of {n + 1}")
# 1.21.2: a part of the set the ledger gives may be counted; beside a clear-text first cell only a value cell is its
# count (a long cell is prose); a row whose first cell opens with one of the run's own labels is a title
parts = {}
for c in conf:
    parts.setdefault(RULE[c], []).append(c)
part_rule, part = next(((r, v) for r, v in sorted(parts.items()) if 0 < len(v) < n), (None, None))
check("(control) the ledger has a part of the clear-text set smaller than the set", part is not None)
if part:
    doc("a part the ledger gives, by rule", f"{len(part)} credentials are readable in clear text as {part_rule} places.")
doc("a long cell beside a clear-text first cell is prose, not its count",
    "| Topic | Area | Record |\n|---|---|---|\n| Credentials readable in clear text, one team | Post-incident hygiene | "
    "Read on 2026-12-11; the gateway records are kept 91 days, and it served requests in the 7 days to the read |")
doc("a short value cell beside it is still its count", f"| Topic | Places |\n|---|---|\n| Credentials readable in clear text, one team | {n + 2} |", f"of {n + 2}")
doc("a threat title naming a theft is a title, not a count",
    "| Threat | Pairs | Days |\n|---|---|---|\n| TM20 Misuse of a stolen key through the gateway leaves no record | 1 | 90 |")
doc("a title row does not call the row's labels stolen", f"| Threat | Where |\n|---|---|\n| TM20 Misuse of a stolen key through the gateway | {na} |")
doc("a count label that only looks like a label is still a count", f"| Set | Count |\n|---|---|\n| V2 keys stolen | {n + 4} |", f"of {n + 4}")

# ---- Part 4: the report and a full build ---------------------------------------------------------------------------
reset()
for f in ("ir-head.json", "dm-head.json", "ir/Q17.json", "dm/ct-apim.json"):  # a run with no answers and no messages
    os.remove(os.path.join(der, f))
rc, o = tool("cleartext.py", "report", P)
tech, brief = open(os.path.join(P, "technical.md")).read(), open(os.path.join(P, "briefing.md")).read()
app = open(os.path.join(P, "appendix.md")).read()
check(f"report writes the section into technical.md (got {rc}: {o.strip()[:160]})",
      rc == 0 and "## Clear-text credentials found while hunting" in tech and tech.count(cleartext.BEGIN) == 1)
check("each CONFIRMED one is CRITICAL, readable in clear text, and its working was not tested; nothing else is CRITICAL",
      tech.count("| CRITICAL |") == n
      and all((f"- {c}: set to log" in tech) if RULE[c] in cleartext.LOGGING else (f"- {c}: readable in clear text at" in tech)
              for c in conf)
      and any(RULE[c] in cleartext.LOGGING for c in conf) and "the setting holds no value itself" in tech
      and "whether it still works was not tested" in tech)
check("technical.md holds no object id and no value", "/subscriptions/" not in tech and not leaks(os.path.join(T, "none"), tech))
check("the briefing's line is in 'Should you be concerned?', with the count, plain words and where to look",
      brief.index(cleartext.BEGIN) < brief.index("## 3. Next") and f"{n} critical findings of passwords and keys readable in clear text" in brief and "no log was read" in brief
      and "counts once for each" in brief and "logging setting" in brief and "items need their owner" in brief
      and "replace it at its issuer first" in tech and "Threat: ." not in open(os.path.join(P, "scope.md")).read()
      and "Nobody tried them" in brief and "Clear-text credentials found while hunting" in brief)
# 1.21.3: a logging setting is set to write a credential into a log; it writes one only when a call carries one, and
# on a gateway that served no call it wrote nothing. Neither document says it sends one.
check("the briefing and the technical companion say a logging setting is set to write one, never that it sends one",
      "set to write one into a log as plain text whenever a call carries one" in brief
      and "whether one was written is not known" in brief
      and "set to send a credential-bearing header to a log" in tech
      and not re.search(r"\bsends? one into a log|that sends a credential-bearing", brief + tech))
check("the appendix holds the object id of each, by label, and says it leaves out the values",
      all(c in app for c in conf) and APIM in app and "deliberately leaves out the values" in app)
rc, o = tool("check_scope.py", P)
check(f"what report wrote passes check_scope (got {rc}: {o.strip()[:300]})", rc == 0)
tool("cleartext.py", "report", P)
check("a second report replaces its blocks, never adds them", open(os.path.join(P, "technical.md")).read().count(cleartext.BEGIN) == 1
      and open(os.path.join(P, "briefing.md")).read().count(cleartext.BEGIN) == 1)

os.makedirs(os.path.join(P, "scripts"))
shutil.copy(os.path.join(TI, "templates", "build.sh"), os.path.join(P, "scripts", "build.sh"))
subprocess.run([sys.executable, "-I", os.path.join(ROOT, "tests", "stand-in", "add_references.py"), P], check=True)
r = subprocess.run(["sh", "scripts/build.sh"], capture_output=True, text=True, cwd=P, env=dict(os.environ, THREATS_IT=TI))
bo = r.stdout + r.stderr
check(f"a full build classifies, writes and checks it, and passes (got {r.returncode}: {bo.strip()[-400:]})",
      r.returncode == 0 and "cleartext ledger:" in bo and "cleartext report:" in bo and "cleartext check passed" in bo)
check("after the build no file of the project, and nothing the build printed, holds a value", not leaks(P, bo))
sys.exit(bad)
PY

# ---- wired in, and written down where the run and the reader look ------------------------------------------------
C=commands/threats-it.md
chk() { if grep -qF -- "$2" "$1"; then echo "ok   $3"; else echo "FAIL $3"; fail=1; fi; }
RULE='A credential readable in clear text is a CRITICAL finding whether or not the threat being hunted calls it out.'
chk "$TI/references/clear-text.md" "$RULE" "the clear-text reference quotes the owner's rule"
chk CHANGELOG.md "$RULE" "the CHANGELOG quotes the owner's rule"
chk "$TI/scripts/_common.py" 'cleartext.Scan' "every read saved through _common.save() is classified first"
chk "$TI/templates/build.sh" 'cleartext.py" ledger' "the build puts the clear-text set in the ledger"
chk "$TI/templates/build.sh" 'cleartext.py" report' "the build writes the section, the line and the places"
chk "$TI/templates/build.sh" 'cleartext.py" check' "the build fails on a saved value"
if awk '/cleartext.py" check/{c=NR} /openvex.py/{o=NR} END{exit !(c && o && c < o)}' "$TI/templates/build.sh"; then
  echo "ok   the build checks for values before anything goes to dist/"
else echo "FAIL the build writes dist/ before it checks for values"; fail=1; fi
if awk '/cleartext.py" ledger/{l=NR} /in_scope.py/{if (!i) i=NR} END{exit !(l && i && l < i)}' "$TI/templates/build.sh"; then
  echo "ok   the clear-text set is in the ledger before the gate classifies it"
else echo "FAIL the gate classifies before the clear-text set is in the ledger"; fail=1; fi
chk "$C" '**5g — Clear-text credentials.**' "phase 5g is in the command"
chk "$C" '| `cleartext.py' "the command's tool table lists cleartext.py"
chk "$TI/references/in-scope.md" '"kind": "clear-text"' "the gate reference shows a clear-text item"
chk "$TI/references/ir.md" 'clear_text' "the IR reference gives the clear-text question its list"
chk "$TI/references/dm.md" 'clear_text' "the DM reference gives the precaution message its list"
chk "$TI/references/report-standard.md" 'Clear-text credentials found while hunting' "the report standard names the section"
chk "$TI/references/fact-check.md" 'readable in clear text' "the fact-check reads the clear-text set"
for doc in README.md docs/overview.md "$C"; do
  chk "$doc" '**A credential readable in clear text is a finding of its own.**' "$doc says clear-text credentials are their own finding"
done
if grep -rniE 'sleep ?number|\bsnip\b' support/references/clear-text.md support/scripts/cleartext.py >/dev/null; then
  echo "FAIL an organisation's own name is in the public files"; fail=1
else echo "ok   no organisation's own name in the clear-text files"; fi
exit $fail
