"""Hunt what an attacker DOES, not what it is called: behaviour packs, read-only, across every readable workspace.

  python3 -I hunt_behaviour.py <outdir> <ioc.json>

Needs <outdir>/access.json from tenant_access.py. ioc.json picks the packs with one key ("window_start" is hunt.py's):
  "behaviours": {"web-server-shell": {"workers": ["w3wp.exe"], "request_regex": [...], "artefact_regex": [...],
                                      "command_markers": [...]}}
Every parameter is optional ({} runs a pack on its defaults). ioc.json that is not a JSON object, no "behaviours", an
unknown pack or parameter (never echoed: it came from a feed), a value that is not allowed, or a window_start that is
not a date or is later than today: exit 2, nothing run and nothing written. Regexes are RE2, matched case-insensitively.
Every feed value reaches a query only as a quoted KQL string, or as a checked date.

web-server-shell, "a web server's worker process starts a shell" (IIS w3wp.exe; CVE-2026-142748 "NemesIIS"). It
counts, the way stack counting does: what ran under a worker is summed inside each query by chain (grandparent, parent,
program and the program's folder) per server and app pool, with a count of each kind of command, and set against the
same chain on the same site (app pool and server) before the window. No command line is read out of the tenant: the kinds of command are counted inside the
query, and a row carries no more of a command than the host[:port] of a URL in it. Per workspace, each query only when
its tables are there:
  tree_coverage       devices with worker telemetry, and how far back it goes (the denominator)
  worker_chains       processes started in the window at depth 1-2 under a worker, compiles from Windows' own folders out
  worker_baseline     the same chains on the same site before the window (window_start)
  worker_deep         the children's children of every process in worker_chains (depth 3-4)
  worker_files        files the worker (depth 0) or its children (depth 1) wrote, per folder, set against before the window
  tree_files          files written at depth 2-3
  tree_network        public connections made at depth 1-3, each address against the same program's before the window
  worker_own_network  public addresses the worker itself first reached in the window (window_start)
  request_shape       the threat's request (request_regex)
then request_origin (the requests in flight at each moment worth asking about: the first run of a chain that is new or
not compared, the first time a chain ran each kind of command; each chain on one server before any on a second; in pages
of 500, at most 10) and origin_elsewhere (every IIS server a public sender reached).
The script never says a server is compromised, or that it is not. It writes one sorted list of findings, each rolled up
across the servers where it was seen, for people to work through:
  STOP AND VERIFY  evidence tied to the threat (its marker in a command, a file it names, credential dumping, its request
                   in flight when a compared chain first did something new): a person reads the rows now
  ASK THE OWNER    new on that site, or not compared (deeper than depth 2, or the server has no baseline)
  SEEN BEFORE      ran there before the window the same way: listed, never called the application's own, never clean
Each finding says what to check, and carries rows_query: a query a person runs in the tenant to read the rows (it is
never run here). A server has a baseline only with window_start, full answers from tree_coverage and worker_baseline, and
worker telemetry from at least 7 days before the window. A chain is established on a site when it first ran at least 7 days
before the window: one that first ran in the last days before window_start may be the attack itself.
Writes behaviour_<pack>_<workspace>_<step>.json per query (through save()), behaviour_<pack>_findings.json and
behaviour_<pack>_indicators.json (addresses and hosts to hunt everywhere, each naming its findings), both put through the same clear-text scan as
every saved read, and behaviour-summary.json (counts and results). Nothing but counts and results is printed: no device,
account, address or command. A failed query is FAILED (exit 3); an answer past its step's cap (5,000 rows; 20,000 for
worker_chains, worker_deep and worker_files, 50,000 for worker_baseline), or more than 5,000 moments to look up, is
partial (exit 3); what rests on either reads NOT ASSESSED, never "found nothing".
"""
import collections
import datetime as dt
import ipaddress
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cleartext  # noqa: E402  (what is derived from the reads is scanned like them before it reaches disk)
from _common import failed, failures, finish, la, read_access, save, status_text, unread, was_partial  # noqa: E402

# ponytail: a row is a chain on a site, not a process; an estate with thousands of app pools that each start many
# programs can still pass a step's cap (it reads partial). Upgrade: page by device.
CAP, FOLLOW, ELSEWHERE = 5000, 500, 200
CAPS = {"worker_chains": 20000, "worker_deep": 20000, "worker_baseline": 50000, "worker_files": 20000}  # every other step: CAP
PAGES = 10  # the sender lookup: at most this many pages of FOLLOW moments
BASELINE_DAYS = 7  # a weekly job shows within 7 days before the window; a day or two of "before" proves nothing ran
LOOKBACK = 90  # the baseline needs weeks, not years, and a full-retention scan of process events can time out
BENIGN = ["vbc.exe", "csc.exe", "cvtres.exe", "conhost.exe", "werfault.exe"]  # a worker compiling a page or crashing: normal alone
TIME = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.(\d{1,7}))?Z?")
HALF_HOUR = dt.timedelta(minutes=30)
MINUTE = dt.timedelta(minutes=1)
Q = lambda x: json.dumps(x, ensure_ascii=False)  # a KQL string literal: a " or \ in a feed value cannot end it
L = lambda xs: ", ".join(Q(x) for x in xs)
READS = []
# A compile or a crash is normal only from where Windows keeps it, under its own name: conhost.exe run from
# C:\Windows\Temp, or from C:\Windows\System32\x, is not one
SYSDIR = (r"^[a-z]:\\windows\\(?:microsoft\.net\\framework(?:64)?\\v[0-9.]+|system32|syswow64)(?:\\(?:"
          + "|".join(re.escape(b) for b in BENIGN) + "))?$")
COMPILED = f"not(FileName in~ (BENIGN) and tolower(FolderPath) matches regex {Q(SYSDIR)})"
ACTIONS = '| where ActionType in ("FileCreated", "FileModified", "FileRenamed")'
NO_WINDOW = "no window_start in ioc.json: with none there is no before to compare with"


def when(s):
    """A time as the service gives it, as a naive UTC datetime cut to microseconds (it keeps 100 ns); None if not one."""
    m = TIME.fullmatch(str(s or ""))
    return m and dt.datetime.fromisoformat(m.group(0)[:19]) + dt.timedelta(microseconds=int(((m.group(1) or "") + "000000")[:6]))


def iso(t):
    return t.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def addr(x):
    try:
        return ipaddress.ip_address(str(x).strip())
    except ValueError:
        return None


def is_proxy(ip):
    a = addr(ip)
    return bool(a and not a.is_global)  # private, carrier-grade NAT, loopback, link-local: a hop in front, never the sender


def num(x):
    return x if isinstance(x, (int, float)) and not isinstance(x, bool) else 0


def starts(word, shortest):
    """Every start of a PowerShell parameter's name: PowerShell takes any of them."""
    return "|".join(word[:n] for n in range(len(word), shortest - 1, -1))


# Each pattern runs in the tenant (RE2: no lookaround, backreference, \Z, possessive or atomic group) against
# "<program> <command line>", lowercased. Python compiles them, ASCII as RE2 reads \s and \b, only so the tests can run
# them: this script never sees a command line.
CMD = r"""(?:^|[\s"'&|;(])"""  # where a command name starts: so --hostname and DownloadFileWorker.exe are not one
DASH = "[-/\u2013\u2014\u2015]"  # PowerShell takes a parameter after -, /, an en dash, an em dash or a horizontal bar
PS = r"\b(?:powershell|pwsh)(?:\.exe)?\b.*\s" + DASH
OUT = r"\s(?:-[a-z]*o|--output|--output-document|--remote-name|--remote-name-all)(?:[\s=]|$)"  # curl/wget writing a file
RX = {
    "discovery": CMD + r"(?:whoami|hostname|ipconfig|systeminfo|tasklist|netstat|nltest|quser|qwinsta|nslookup|dsquery|wmic"
                       r"|query(?:\.exe)?\s+(?:user|session)|arp(?:\.exe)?\s+-a|route(?:\.exe)?\s+print"
                       r"|net1?(?:\.exe)?\s+(?:user|group|localgroup|view|share|accounts|config|time|use|session|start))\b",
    "bypass": PS + f"(?:(?:ep|{starts('executionpolicy', 2)})\\s+(?:bypass|unrestricted)|(?:{starts('windowstyle', 1)})\\s+hidden)\\b",
    "download": r"\bcertutil(?:\.exe)?\b.*[-/](?:urlcache|verifyctl|decode|decodehex|encode)\b|\bbitsadmin(?:\.exe)?\b.*/(?:transfer|addfile)\b"
                r"|\.download(?:file|string|data)\s*\(|\b(?:invoke-webrequest|iwr|invoke-restmethod|irm|start-bitstransfer)\b"
                + "|" + CMD + r"(?:curl|wget)(?:\.exe)?\b(?:.*" + OUT + r".*https?://|.*https?://.*" + OUT + ")"
                r"|\bmshta(?:\.exe)?\b.*(?:https?://|javascript:|vbscript:)|\bmsiexec(?:\.exe)?\b.*https?://"
                r"|\bregsvr32(?:\.exe)?\b.*(?:[-/]i:https?:|scrobj)",
    # -EncodedCommand is followed by base64: a script's own "-e prod" is not one
    "encoded": PS + f"(?:ec|{starts('encodedcommand', 1)})\\s+[\"']?[a-z0-9+/=]{{16,}}|frombase64string|" + CMD + r"(?:iex|invoke-expression)\b"
               r"|net\.sockets\.tcpclient|reflection\.assembly\]::load",
    "account": CMD + r"net1?(?:\.exe)?\s+(?:user|localgroup)\b.*\s/add\b|\bnew-localuser\b|\badd-localgroupmember\b",
    # dumping: credentials read out of lsass or a registry hive; the hive, lsass and mimikatz's words must be the target
    "dumping": r"""\breg(?:\.exe)?\s+save\s+"?(?:hklm|hkey_local_machine)\\(?:sam|system|security)(?:["\s]|$)"""
               r"""|\bprocdump(?:64)?(?:\.exe)?\s.*[\s"']lsass(?:\.exe)?(?:["'\s]|$)|\bcomsvcs(?:\.dll)?\W.*\blsass\b"""
               r"""|^mimikatz(?:\.exe)? |\binvoke-mimikatz\b|[\s"'](?:sekurlsa|lsadump)::""",
    # access: reaching for secrets, which an administrator or a deployment also does
    "access": r"\b(?:machinekey|validationkey|decryptionkey|autogenkeys?)\b|\baspnet_regiis(?:\.exe)?\b.*\s-pdf?\b|\bfindstr(?:\.exe)?\b.*\bpassword"
              r"|\buselogoncredential\b|\bprocdump.*\s-ma\b|\bvssadmin(?:\.exe)?\s+create\s+shadow\b|\bntdsutil\b"
              + "|" + CMD + r"(?:type|more|get-content|gc|cat)\s+[^&|;]*(?:web|applicationhost|machine)\.config\b"
              + r"|\bcomsvcs(?:\.dll)?\W.*(?:\bminidump\b|#\+?24\b)",
    "persistence": r"\bschtasks(?:\.exe)?\b.*\s/create\b|" + CMD + r"sc(?:\.exe)?\s+(?:\\\\\S+\s+)?(?:create|config)\b|\bnew-service\b"
                   r"|\breg(?:\.exe)?\s+add\s.*\\currentversion\\run|\b(?:set|new)-itemproperty\b.*\\currentversion\\run",
    "build": r"^msbuild\.exe ",  # msbuild has no reason to run under a web worker
    "webshell": r""">\s*"?[^>&|]*\.(?:aspx|ashx|asmx|asp|cshtml|ascx)(?:["\s]|$)""",  # a shell redirect into a web script
    "cleanup": r"\bwevtutil(?:\.exe)?\s+cl\b|\bclear-eventlog\b",
}
CATEGORIES = {k: re.compile(v, re.ASCII) for k, v in RX.items()}
CATS = [*RX, "marker"]
# host[:port] of a URL in a command, never more: a URL with a user or a password before an @ gives nothing at all
URLHOST = r"""https?://((?:\[[0-9a-f:.]+\]|[a-z0-9._-]+)(?::[0-9]+)?)(?:[^a-z0-9._:@\s"'-][^\s"'@]*)?(?:[\s"']|$)"""
RHOST = r"""^(?:[a-z][a-z0-9+.-]*://)?(\[[0-9a-f:.]+\]|[a-z0-9._-]+)(?::[0-9]+)?(?:[/?#][^@]*)?$"""  # the host of a connection's RemoteUrl, the same way

STOP, ASK, SEEN = "STOP AND VERIFY", "ASK THE OWNER", "SEEN BEFORE"
TIERS = [STOP, ASK, SEEN]
ORDER = ["marker", "named file", "credential dumping", "request at first run", "request", "download", "account", "webshell",
         "persistence", "encoded", "access", "cleanup", "build", "bypass", "discovery", "file", "network", "new program",
         "worker network", "not compared"]
CHECK = {"marker": "Read the command in the tenant. Rule out request text passed into one of the application's own commands, "
                   "such as a URL or a title in a helper's arguments.",
         "named file": "Read the file's events in the tenant. Rule out an application or tool of ours that writes files of that name.",
         "credential dumping": "Read the command in the tenant. Rule out a security or diagnostics tool the application runs itself, and "
                               "request text passed into one of the application's own commands, such as a title or a search word in a helper's arguments.",
         "request at first run": "Read the command and the request in the tenant. Rule out a release, inside the window or in the days before "
                                 "it, whose program first ran as a scanner's request woke the site, and request text passed into a helper's arguments.",
         SEEN: "It ran here before the window in the same way. That is not proof it is the application's own: the owner's answer "
               "is still needed before a server is called not compromised."}
COMMANDS = ["marker", "credential dumping", *(k for k in RX if k != "dumping")]  # the kinds that are a kind of command
SEEN_CHECK = {"file": "The same writer wrote files of these names here before the window. A changed file reads the same as a routine one: the "
                      "owner's answer is still needed before a server is called not compromised.",
              "network": "It reached these addresses before the window too. That is not proof they are the application's own: the owner's answer "
                         "is still needed before a server is called not compromised."}
SIDS = {"S-1-5-18": "SYSTEM", "S-1-5-19": "LOCAL SERVICE", "S-1-5-20": "NETWORK SERVICE"}
LIMITS = ["A clean result does not clear a server: a payload can run inside the worker process and start nothing at all.",
          "A device with no worker telemetry (not in tree_coverage) was not looked at.",
          "A process started through WMI, a service or a scheduled task is not under the worker, so it is not counted here.",
          "Processes are followed to depth 4, files and connections to depth 3, and only depth 1-2 is compared with before the window."]


def account_of(sid):
    """The worker's account, decided on its SID, never on a name."""
    s = str(sid or "").upper()
    return ("not read" if not s else "app pool identity" if s.startswith("S-1-5-82-") else SIDS.get(s)
            or ("domain or local account" if s.startswith("S-1-5-21-") else "other"))


def pattern(times):
    """A site's first runs: the distinct first times of the kinds of its chains not seen before. No command line is read,
    so no retyping."""
    # ponytail: timing only. A timer-driven poller also leaves minute gaps: "hands-on" is a lead, never proof of a person.
    ts = sorted({t for t in map(when, times) if t})
    if len(ts) < 2:
        return "one first run"
    gaps = [(b - a).total_seconds() for a, b in zip(ts, ts[1:])]
    return "automated" if all(g < 1 for g in gaps) else "hands-on" if any(60 <= g <= 1800 for g in gaps) else "unclear"


def plural(n, word):
    return f"{n} {word}" + ("" if n == 1 else "s")


def query(pack, w, step, q, s, page=1):
    """One query in one workspace, saved. A failure is recorded; one row more than the step's cap is a cut answer
    (partial). A step run in pages is one step: its rows summed, failed or partial when any page was. Its rows, or []."""
    name = f"{step} ({pack})"  # with the pack: failed_queries and what_ran.py's row are then one key
    st, rows = la(w["customerId"], q, name, w["name"])
    rec = f"behaviour_{pack}_{w['name']}_{step}" + (f"_{page}" if page > 1 else "")  # a second pack's steps must not overwrite the first's
    save(od, rec, "log_analytics", {"workspace": w["name"], "query": q}, st, rows)
    READS.append(rec + ".json")
    old = s["queries"].get(step) if page > 1 else None
    n = len(rows) if st == 200 else None
    s["queries"][step] = ({"status": st, "rows": n} if not old
                          else {"status": old["status"] if old["status"] != 200 else st, "rows": None if None in (old["rows"], n) else old["rows"] + n})
    if st != 200:
        failed(name, w["name"], st)
        return []
    cap = CAPS.get(step, CAP)
    if len(rows) > cap:
        failed(name, w["name"], f"more than {cap:,} rows", "partial")
    return rows


def derived(name, sources, status, obj):
    """A read worked out from other reads, in a saved read's shape. Not through save(): the reads it repeats were
    classified when they were saved, and a second record would count each credential twice, under the wrong source. The
    same scan still replaces every credential its rules know before anything reaches disk."""
    rec = {"name": name, "kind": "derived", "request": {"from": sources},
           "run_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"), "http_status": status,
           "result": cleartext.Scan("log").run(obj, root=name)}
    json.dump(rec, open(os.path.join(od, name + ".json"), "w", encoding="utf-8"), indent=1, ensure_ascii=False)
    print(f"{name:44s} {status}  rows={len(obj) if isinstance(obj, list) else sum(map(len, obj.values()))}")
    return rec["result"]


def merge(rows, key):
    """The rows of one step from every workspace. The same key twice is a copy (two workspaces can hold one device's
    logs): keep the larger count and the earliest first, never the sum."""
    out = {}
    for _, r in rows:
        k = tuple(Q(r.get(c)) for c in key)
        if k not in out:
            out[k] = dict(r)
            continue
        o = out[k]
        for c, v in r.items():
            w = o.get(c)
            if c in key or v is None or w is None:
                o[c] = w if w is not None else v
            elif c in ("First", "FirstIn") or c.startswith("first_"):
                o[c] = v if when(v) and when(w) and when(v) < when(w) else w
            elif c == "Last":
                o[c] = v if when(v) and when(w) and when(v) > when(w) else w
            elif num(v) or num(w):
                o[c] = max(num(v), num(w))
    return list(out.values())


# ---- pack: web-server-shell --------------------------------------------------------------------------------------------
P_, F_, N_, I_ = "DeviceProcessEvents", "DeviceFileEvents", "DeviceNetworkEvents", "W3CIISLog"
NEEDS = {"tree_coverage": (P_,), "worker_chains": (P_,), "worker_baseline": (P_,), "worker_deep": (P_,), "worker_files": (F_,),
         "tree_files": (P_, F_), "tree_network": (P_, N_), "worker_own_network": (N_,), "request_shape": (I_,),
         "request_origin": (I_,), "origin_elsewhere": (I_,)}
CHAIN_KEY = ("DeviceId", "DeviceName", "AppPool", "WorkerSid", "Depth", "Grand", "Parent", "Child", "Folder")


def lacks(step, tables):
    return next((t for t in NEEDS[step] if t not in tables), None)


def web_server_shell(pack, p):
    workers = p.get("workers") or ["w3wp.exe"]
    shape_rx, markers = p.get("request_regex") or [], [m.lower() for m in p.get("command_markers") or []]
    shape = " or ".join(f"Uri matches regex {Q('(?i)' + r)}" for r in shape_rx) or "false"
    art = " or ".join(f"Full matches regex {Q('(?i)' + r)}" for r in p.get("artefact_regex") or [])
    art = f'{art}, "named by the threat",\n                     ' if art else ""
    # every file query classifies a written file the same way; a file the feed names is kept even where pages compile
    kinds = rf"""| extend Path = tolower(FolderPath), Name = tolower(FileName)
| extend Full = iff(Path endswith Name, Path, strcat(Path, @"\", Name))
| extend Kind = case({art}Full contains @"\temporary asp.net files\" and (InitiatingProcessFileName in~ (WORKERS) or InitiatingProcessFileName in~ (BENIGN)), "",
                     Name matches regex @"\.(aspx|ashx|asmx|asp|cshtml|vbhtml|ascx|asax|master|svc|php|phtml|jsp|jspx|cfm)$", "web script",
                     Name in ("web.config", "applicationhost.config"), "web configuration",
                     Name matches regex @"\.(exe|dll|ps1|bat|cmd|vbs|js|hta|msi|b64)$", "program or script",
                     Name matches regex @"\.(dmp|mdmp)$", "memory dump",
                     Name matches regex @"\.(zip|7z|rar|cab|tar|gz|tgz)$", "archive",
                     "")
| where isnotempty(Kind)
| extend Dir = iff(Full endswith strcat(@"\", Name), substring(Full, 0, strlen(Full) - strlen(Name) - 1), Full)"""
    # the kinds of command, counted in the tenant: the command line itself never leaves it
    chain = (r"""| extend Grand = tolower(InitiatingProcessParentFileName), Parent = tolower(InitiatingProcessFileName), Child = tolower(FileName), Path = tolower(FolderPath)
| extend Folder = iff(Path endswith strcat(@"\", Child), substring(Path, 0, strlen(Path) - strlen(Child) - 1), Path)
| extend Text = strcat(Child, " ", tolower(ProcessCommandLine))
""" + "| extend " + ",\n         ".join([f"is_{c} = Text matches regex {Q(v)}" for c, v in RX.items()]
                                    + [f"is_marker = {' or '.join(f'Text contains {Q(m)}' for m in markers) or 'false'}"]))
    counts = ", ".join(f"{c}=countif(is_{c})" for c in CATS)
    firsts = ", ".join(f"first_{c}=minif(ProcessCreationTime, is_{c})" for c in CATS)
    # a cut answer keeps the rows of the threat's marker and of credential dumping
    stack = lambda step: f"""| extend UrlHost = extract({Q(URLHOST)}, 1, Text)
| summarize Count=count(), First=min(ProcessCreationTime), Last=max(ProcessCreationTime),
            Accounts=make_set(AccountSid, 5), Hashes=make_set(SHA256, 5), Hosts=make_set_if(UrlHost, isnotempty(UrlHost), 10),
            {counts},
            {firsts}
  by DeviceId, DeviceName, AppPool, WorkerSid, Depth, Grand, Parent, Child, Folder
| order by marker + dumping desc, First asc
| take {CAPS[step] + 1}"""

    def phase1(since):
        # no materialize(): its cache is capped per node, and a busy estate would abort the query
        tree = f"""let W = DeviceProcessEvents
| where TimeGenerated >= datetime({since})
| where InitiatingProcessFileName in~ (WORKERS) or InitiatingProcessParentFileName in~ (WORKERS)
| extend Depth = iff(InitiatingProcessFileName in~ (WORKERS), 1, 2)
| extend WorkerPid = iff(Depth == 1, InitiatingProcessId, InitiatingProcessParentId),
         WorkerStart = iff(Depth == 1, InitiatingProcessCreationTime, InitiatingProcessParentCreationTime);
let POOLS = W
| where Depth == 1
| summarize AppPool = take_any(extract(@'-ap\\s+"([^"]+)"', 1, InitiatingProcessCommandLine)),
            WorkerSid = take_any(InitiatingProcessAccountSid) by DeviceId, WorkerPid, WorkerStart;
"""
        # every process at depth 1-2, compiles included: w3wp > cmd > conhost > payload is followed. A root started before
        # the window is still a root; only this estate's web servers (DEVS) are joined
        keys = tree + """let DEVS = W | distinct DeviceId;
let K = W
| lookup kind=leftouter POOLS on DeviceId, WorkerPid, WorkerStart
| project DeviceId, AppPool, WorkerSid, RootPid=ProcessId, RootStart=ProcessCreationTime, RootDepth=Depth;
"""
        return {
            "tree_coverage": f"""DeviceProcessEvents
| where TimeGenerated >= datetime({since})
| where FileName in~ (WORKERS) or InitiatingProcessFileName in~ (WORKERS)
| summarize Count=count(), First=min(TimeGenerated), Last=max(TimeGenerated) by DeviceId, DeviceName
| take 5001""",
            "worker_chains": tree + f"""W
| where ProcessCreationTime >= WINDOW
| where {COMPILED}
| lookup kind=leftouter POOLS on DeviceId, WorkerPid, WorkerStart
{chain}
{stack("worker_chains")}""",
            # ponytail: one row per chain per folder per server; an estate that deploys into a folder per version can pass
            # 50,000 rows, and then no server has a baseline (it says so). Upgrade: keep only chains also seen in the window,
            # or trust the servers sorted before the last row.
            # a site's baseline is its own app pool on its own server: another site's history is not this one's
            "worker_baseline": tree + f"""W
| where TimeGenerated < WINDOW + 1d
| where ProcessCreationTime < WINDOW
| where {COMPILED}
| lookup kind=leftouter POOLS on DeviceId, WorkerPid, WorkerStart
{chain}
| summarize Before=count(), First=min(ProcessCreationTime), {counts}
  by DeviceId, AppPool, Grand, Parent, Child, Folder
| order by DeviceId asc, Before desc
| take 50001""",
            "worker_deep": keys + f"""K
| join kind=inner (DeviceProcessEvents
    | where TimeGenerated >= WINDOW
    | where DeviceId in (DEVS)
    | where {COMPILED}) on DeviceId, $left.RootPid == $right.InitiatingProcessParentId, $left.RootStart == $right.InitiatingProcessParentCreationTime
| extend Depth = RootDepth + 2
{chain}
{stack("worker_deep")}""",
            "worker_files": f"""DeviceFileEvents
| where TimeGenerated >= datetime({since})
{ACTIONS}
| where InitiatingProcessFileName in~ (WORKERS) or InitiatingProcessParentFileName in~ (WORKERS)
{kinds}
| extend Writer = tolower(InitiatingProcessFileName), WriterDepth = iff(InitiatingProcessFileName in~ (WORKERS), 0, 1)
| summarize Before=countif(TimeGenerated < WINDOW), InWindow=countif(TimeGenerated >= WINDOW),
            FirstIn=minif(TimeGenerated, TimeGenerated >= WINDOW), Last=max(TimeGenerated)
  by DeviceId, DeviceName, Kind, Dir, Name, Writer, WriterDepth
| summarize Before=sum(Before), InWindow=sum(InWindow), Files=count(), NewFiles=countif(Before == 0 and InWindow > 0),
            Sample=make_set_if(Name, Before == 0 and InWindow > 0, 5), FirstIn=min(FirstIn), Last=max(Last)
  by DeviceId, DeviceName, Kind, Dir, Writer, WriterDepth
| order by Kind in ("program or script", "archive") asc, FirstIn asc
| take {CAPS["worker_files"] + 1}""",
            "tree_files": keys + f"""K
| join kind=inner (DeviceFileEvents
    | where TimeGenerated >= WINDOW
    | where DeviceId in (DEVS)
    {ACTIONS}
{kinds}) on DeviceId, $left.RootPid == $right.InitiatingProcessParentId, $left.RootStart == $right.InitiatingProcessParentCreationTime
| extend Writer = tolower(InitiatingProcessFileName), WriterDepth = RootDepth + 1
| summarize InWindow=count(), Files=dcount(Name), Sample=make_set(Name, 5), FirstIn=min(TimeGenerated), Last=max(TimeGenerated)
  by DeviceId, DeviceName, AppPool, Kind, Dir, Writer, WriterDepth
| order by Kind in ("program or script", "archive") asc, FirstIn asc
| take 5001""",
            # each address against the same program's before the window: N from the look-back
            "tree_network": keys + f"""let N = DeviceNetworkEvents
| where TimeGenerated >= datetime({since})
| where DeviceId in (DEVS)
| where RemoteIPType == "Public";
union
  (K | where RootDepth == 1 | join kind=inner N on DeviceId, $left.RootPid == $right.InitiatingProcessId, $left.RootStart == $right.InitiatingProcessCreationTime | extend Depth = 1),
  (K | join kind=inner N on DeviceId, $left.RootPid == $right.InitiatingProcessParentId, $left.RootStart == $right.InitiatingProcessParentCreationTime | extend Depth = RootDepth + 1)
| extend Process = tolower(InitiatingProcessFileName), PPath = tolower(InitiatingProcessFolderPath)
| extend Folder = iff(PPath endswith strcat(@"\\", Process), substring(PPath, 0, strlen(PPath) - strlen(Process) - 1), PPath)
| extend UrlHost = extract({Q(RHOST)}, 1, tolower(RemoteUrl))
| extend In = TimeGenerated >= WINDOW
| summarize Before=countif(not(In)), Count=countif(In), First=minif(TimeGenerated, In), Last=maxif(TimeGenerated, In),
            Actions=make_set_if(ActionType, In, 8), Ports=make_set_if(RemotePort, In, 10), Hosts=make_set_if(UrlHost, In and isnotempty(UrlHost), 5)
  by DeviceId, DeviceName, AppPool, Depth, Process, Folder, RemoteIP
| where Count > 0
| order by First asc
| take 5001""",
            "worker_own_network": f"""DeviceNetworkEvents
| where TimeGenerated >= datetime({since})
| where InitiatingProcessFileName in~ (WORKERS)
| where RemoteIPType == "Public"
| where ActionType in ("ConnectionSuccess", "ConnectionRequest", "ConnectionFailed")
| extend UrlHost = extract({Q(RHOST)}, 1, tolower(RemoteUrl))
| summarize Count=count(), First=min(TimeGenerated), Last=max(TimeGenerated), Host=take_anyif(UrlHost, isnotempty(UrlHost))
  by DeviceId, DeviceName, RemoteIP
| where First >= WINDOW
| summarize Count=sum(Count), First=min(First), Last=max(Last), NewAddresses=count(), Addresses=make_set(RemoteIP, 100),
            Hosts=make_set_if(Host, isnotempty(Host), 20)
  by DeviceId, DeviceName
| order by First asc
| take 5001""",
            "request_shape": f"""W3CIISLog
| where TimeGenerated >= datetime({since})
| extend Uri = tolower(strcat(csUriStem, "?", csUriQuery))
| where {shape}
| summarize Count=count(), First=min(TimeGenerated), Last=max(TimeGenerated), Statuses=make_set(scStatus, 10), Methods=make_set(csMethod, 5),
            NoUserAgent=countif(isempty(csUserAgent) or csUserAgent == "-"), MaxLength=max(strlen(csUriStem)), MaxTimeTaken=max(TimeTaken),
            Sample=take_any(substring(csUriStem, 0, 240)), Sources=dcount(cIP)
  by Computer, sSiteName
| order by First asc
| take 5001"""}

    W, R, ctx, TABLES = {}, collections.defaultdict(list), [], {}  # R[step]: (workspace, row) from every workspace
    w0 = dt.date.fromisoformat(ws0) if ws0 else None
    W0 = dt.datetime.combine(w0, dt.time()) if w0 else None
    for w in access["workspaces_with_security_tables"]:
        tables = TABLES[w["name"]] = set(w["security_tables_mb_30d"])
        since = max(today - dt.timedelta(days=min(int(w["retentionInDays"] or 30), 730)), (w0 or today) - dt.timedelta(days=LOOKBACK)).isoformat()
        head = (f"let WORKERS = dynamic([{L(workers)}]);\nlet BENIGN = dynamic([{L(BENIGN)}]);\n"
                f"let WINDOW = datetime({ws0 or since});\n")
        text = phase1(since)
        s = W[w["name"]] = {"retentionInDays": w["retentionInDays"], "since": since, "queries": {}, "not_run": {}, "nothing_to_follow": {},
                            "query_text": {k: head + q for k, q in text.items()}}  # run or not: someone else can run it
        ctx.append((w, tables, since, head))
        for step, q in text.items():
            why = (f"the workspace has no {lacks(step, tables)}" if lacks(step, tables)
                   else NO_WINDOW if step in ("worker_own_network", "worker_baseline") and not ws0
                   else "no request_regex in ioc.json: the technique has no request shape of its own" if step == "request_shape" and not shape_rx
                   else None)
            if why:
                s["not_run"][step] = why
            else:
                R[step] += [(w["name"], r) for r in query(pack, w, step, head + q, s)]

    ok = lambda wn, step: W[wn]["queries"][step]["status"] == 200 and not was_partial(f"{step} ({pack})", wn)

    def gaps(step):
        """(why it was not run, where it failed or answered in part). A workspace without the step's tables is no gap
        when another workspace assessed the step."""
        done = [wn for wn in W if step in W[wn]["queries"] or step in W[wn]["nothing_to_follow"]]
        miss = sorted({W[wn]["not_run"][step] for wn in W if step in W[wn]["not_run"] and (not lacks(step, TABLES[wn]) or not done)})
        bad = [f"{step} in {wn}" for wn in W if step in W[wn]["queries"] and not ok(wn, step)]
        return (miss or ([] if done else ["no workspace was read"])), bad

    complete = lambda step: not any(gaps(step))

    def follow(step, items, dropped, build, deps, reason, cap=FOLLOW, pages=1):
        """A phase-2 step in every workspace with its table, on at most `pages` pages of `cap` items (in the order
        given). With nothing to follow after steps that all answered in full, it found nothing (and says why); otherwise
        it was not run. True when it ran somewhere and every page answered in full."""
        short = next((d for d in deps if not complete(d)), None)
        full = []
        for w, tables, since, head in ctx:
            s = W[w["name"]]
            if lacks(step, tables):
                s["not_run"][step] = f"the workspace has no {lacks(step, tables)}"
                continue
            if items:
                for n in range(0, min(len(items), cap * pages), cap):
                    rows = query(pack, w, step, head + build(items[n:n + cap], since), s, n // cap + 1)
                    R[step] += [(w["name"], r) for r in rows]
                    full.append(len(rows) <= CAP and s["queries"][step]["status"] == 200)
            elif short:
                s["not_run"][step] = f"{short} was not fully assessed"
            else:
                s["nothing_to_follow"][step] = f"nothing to follow: {reason}"
            cut = max(0, len(items) - cap * pages) + dropped
            if cut:
                failed(f"{step} ({pack})", w["name"], f"{cut} of {len(items) + dropped} not followed (at most {cap * pages:,}, each with a usable time)", "partial")
        return bool(full) and all(full)

    # ---- the baseline of each device, and of each chain on it ------------------------------------------------------------
    cov = {}
    for _, r in R["tree_coverage"]:
        if when(r.get("First")):
            cov[r.get("DeviceId")] = min(cov.get(r.get("DeviceId"), when(r["First"])), when(r["First"]))
    # a site is an app pool on a server; a worker with no app pool name (a blank pool) is matched only with a blank one
    base = {(r.get("DeviceId"), r.get("AppPool") or "", *(r.get(c) for c in ("Grand", "Parent", "Child", "Folder"))): r
            for r in merge(R["worker_baseline"], ("DeviceId", "AppPool", "Grand", "Parent", "Child", "Folder"))}

    def baseline(dev):
        """(days of worker telemetry before the window or None, "compared" or "none: <why>")."""
        days = (w0 - cov[dev].date()).days if w0 and dev in cov else None
        why = ("no window_start in ioc.json" if not w0
               else "tree_coverage was not fully assessed" if not complete("tree_coverage")
               else "worker_baseline was not fully assessed" if not complete("worker_baseline")
               else "no worker telemetry for this server in tree_coverage" if days is None
               else f"this server's worker logs start {plural(days, 'day')} before the window (at least {BASELINE_DAYS} needed)" if 0 <= days < BASELINE_DAYS
               else "this server's worker logs start after the window began" if days < 0
               else None)
        return days, f"none: {why}" if why else "compared"

    def ahead(b):
        """How long before the window a baseline row's chain first ran, or None."""
        t = when((b or {}).get("First"))
        return W0 - t if W0 and t else None

    established = lambda b: bool(b) and (ahead(b) or dt.timedelta(0)) >= dt.timedelta(days=BASELINE_DAYS)
    # how long before the window a chain that is not established first ran
    first_ran = lambda b: (f"first ran {plural(ahead(b).days, 'day')} before the window (under {BASELINE_DAYS})" if ahead(b) is not None
                           else "ran before the window, at a first time not known")
    short = lambda name: str(name or "").split(".")[0].lower()

    # ---- each chain: what it did in the window, against the same chain before it ----------------------------------------
    chains = merge(R["worker_chains"], CHAIN_KEY) + merge(R["worker_deep"], CHAIN_KEY)
    for c in chains:
        dev, depth = c.get("DeviceId"), int(num(c.get("Depth")) or 1)
        days, why = baseline(dev)
        compared = why == "compared" and depth <= 2
        b = base.get((dev, c.get("AppPool") or "", c.get("Grand"), c.get("Parent"), c.get("Child"), c.get("Folder"))) if compared else None
        est = compared and established(b)
        n = {k: int(num(c.get(k))) for k in CATS}
        c["_k"] = ks = []
        c.update(_depth=depth, _days=days, _baseline=why, _compared=compared, _est=est,
                 _before={"program": int(num((b or {}).get("Before"))), "first": (b or {}).get("First")}
                 | {k: int(num((b or {}).get(k))) for k in CATS if n[k]} if compared else None)

        def kind(k, tier, what, first, new=True):
            ks.append({"kind": k, "tier": tier, "what": what, "first": first, "_new": new})

        older = lambda k: (f"; this chain ran it {plural(int(num(b.get(k))), 'time')} before the window: the attack may have begun before window_start"
                           if b and num(b.get(k)) else "")
        if n["marker"]:
            kind("marker", STOP, "the threat's marker is in its commands" + older("marker"), c.get("first_marker"), not (b and num(b.get("marker"))))
        if n["dumping"]:
            kind("credential dumping", STOP, "a credential-dumping command" + older("dumping"), c.get("first_dumping"), not (b and num(b.get("dumping"))))
        where = (f"at depth {depth}, not compared" if why == "compared" and depth > 2 else f"not compared ({why[6:]})" if not compared
                 else "new on this site: the chain itself is new" if not b else f"new on this site: the chain {first_ran(b)}" if not est
                 else "new on this chain: it never ran one before the window")
        for k in RX:
            if k != "dumping" and n[k] and (not est or not num(b.get(k))):
                kind(k, ASK, f"{'an' if k[0] in 'aeiou' else 'a'} {k} command, {where}", c.get(f"first_{k}"))
        if compared and not est:
            kind("new program", ASK, f"{c.get('Child')} from {c.get('Folder') or 'no folder'} under {c.get('Parent')} never ran under this "
                 "site's web worker in the logs before the window" if not b else f"{c.get('Child')} under {c.get('Parent')} {first_ran(b)}: "
                 "it may be the attack itself, with window_start chosen too late", c.get("First"))
        if not compared:
            kind("not compared", ASK, f"at depth {depth}: a program this deep is not compared with before" if why == "compared"
                 else f"the server has no baseline: {why[6:]}", c.get("First"))

    # ---- who sent it: the requests in flight at each first time worth asking about ---------------------------------------
    # A chain (depth, grandparent, parent, program, folder) is looked up on one server before any chain is looked up on a
    # second; a compared chain's moment first (only it can make STOP AND VERIFY), then the earliest
    moments, ident = set(), collections.defaultdict(dict)  # ident[chain][(host, time)]: compared
    for c in chains:
        for k in c["_k"]:
            if k["first"]:
                m = (short(c.get("DeviceName")), k["first"])
                moments.add(m)
                if TIME.fullmatch(str(k["first"])):
                    ms = ident[c["_depth"], c.get("Grand"), c.get("Parent"), c.get("Child"), c.get("Folder")]
                    ms[m] = ms.get(m, False) or c["_compared"]
    rank = {}
    for ms in ident.values():
        for n, m in enumerate(sorted(ms, key=lambda m: (not ms[m], when(m[1]), m[0]))):
            rank[m] = min(rank.get(m, (n, not ms[m])), (n, not ms[m]))
    it = sorted(rank, key=lambda m: (*rank[m], when(m[1]), m[0]))
    none = "worker_chains found no chain"
    full = follow("request_origin", it, len(moments) - len(it), lambda it, since: (
        "let SHELLS = datatable(Host:string, T:datetime) [\n" + ",\n".join(f"  {Q(h)}, datetime({t})" for h, t in it) + "\n];\n"
        + f"""let S = SHELLS
| extend B = range(bin(T - 1h, 1h), bin(T + 1h, 1h), 1h)
| mv-expand B to typeof(datetime);
W3CIISLog
| where TimeGenerated between (datetime({iso(min(when(t) for _, t in it) - HALF_HOUR)}) .. datetime({iso(max(when(t) for _, t in it) + HALF_HOUR)}))
| extend Host = tolower(tostring(split(Computer, ".")[0])), B = bin(TimeGenerated, 1h)
| join kind=inner S on Host, B
| extend Uri = tolower(strcat(csUriStem, "?", csUriQuery))
| extend Took = coalesce(TimeTaken, long(0)) * 1ms
| where T between ((TimeGenerated - Took - 2s) .. (TimeGenerated + Took + 2s))
| extend Shape = ({shape})
| extend One = iff(Shape, strcat(cIP, " ", csMethod, " ", scStatus, " ", tostring(TimeGenerated)), "")
| summarize InFlight=count(), arg_min(TimeGenerated, sSiteName, cIP, csMethod, csUriStem, scStatus, TimeTaken, csUserAgent) by T, Host, Computer, Shape, One
| project T, Host, Computer, sSiteName, Logged=TimeGenerated, cIP, csMethod, Shape, InFlight, UriStart=iff(Shape, substring(csUriStem, 0, 240), ""),
          UriLength=strlen(csUriStem), scStatus, TimeTaken, NoUserAgent=(isempty(csUserAgent) or csUserAgent == "-")
| order by Shape desc, T asc, Logged asc
| take 5001"""), ["worker_chains", "worker_deep"], "no chain is new or uncompared" if chains else none, pages=PAGES)
    looked = set(it[:FOLLOW * PAGES])
    cands, seen = collections.defaultdict(list), set()
    for _, r in R["request_origin"]:
        k, logged, took = (str(r.get("Host") or "").lower(), when(r.get("T"))), when(r.get("Logged")), num(r.get("TimeTaken"))
        # the query's own interval, again: the IIS log's time can mark either end of a request
        if k[1] and logged and abs((k[1] - logged).total_seconds()) <= took / 1000 + 2 and Q(r) not in seen:
            seen.add(Q(r))
            cands[k].append(r)
    shaped_ = lambda r: str(r.get("Shape")).lower() == "true"
    for c in chains:
        name = str(c.get("DeviceName") or "")
        mine = {(short(name), k["first"]) for k in c["_k"] if k["first"]}
        past = any(m in rank and m not in looked for m in mine)
        assessed = full and mine <= looked  # every page answered in full, and every moment of this chain was looked up
        got = []  # (kind, request) in flight at that kind's first time on this very server
        for k in c["_k"]:
            for r in cands.get((short(name), when(k["first"])), []):
                comp = str(r.get("Computer") or "")
                if "." in comp and "." in name and comp.lower() != name.lower():
                    continue  # two servers can share a short name
                got.append((k, r))
        reqs = list({Q(r): r for _, r in got}.values())
        shaped = [r for r in reqs if shaped_(r)]
        flight = sum(int(num(r.get("InFlight"))) or 1 for r in reqs)  # a row stands for InFlight unshaped requests; none said is one
        pick = shaped or (reqs if flight == 1 and assessed else [])
        c["_sender"] = {"assessed": assessed, "by": "not looked up" if not c["_k"] else "request shape" if shaped
                        else f"not looked up (past the first {FOLLOW * PAGES:,} first runs)" if past else "not assessed" if not assessed else "the only request in flight" if pick else f"not identified ({flight} in flight)",
                        "requests": [{"cIP": r.get("cIP"), "proxy": is_proxy(r.get("cIP")), "method": r.get("csMethod"), "status": r.get("scStatus"),
                                      "time_taken_ms": r.get("TimeTaken"), "logged": r.get("Logged"), "site": r.get("sSiteName"),
                                      "uri_length": r.get("UriLength"), "no_user_agent": r.get("NoUserAgent")}
                                     | ({"uri_start": r.get("UriStart")} if shaped_(r) else {})
                                     | ({"note": "a proxy or load balancer: the real sender is in the proxy's own log"} if is_proxy(r.get("cIP")) else {})
                                     for r in pick]}
        hit = [(k, r) for k, r in got if shaped_(r)]
        if c["_compared"] and any(k["_new"] for k, _ in hit):
            first = min((k["first"] for k, _ in hit if k["_new"]), key=when)
            c["_k"].append({"kind": "request at first run", "tier": STOP, "first": first, "_new": True,
                            "what": "a request of the threat's shape was in flight when this chain first did something new here"})
        elif not c["_compared"] and hit:
            c["_k"].append({"kind": "request", "tier": ASK, "first": min((k["first"] for k, _ in hit), key=when), "_new": True,
                            "what": "a request of the threat's shape was in flight at one of its first runs; it could not be compared"})
    public = sorted({str(addr(q["cIP"])) for c in chains for q in c["_sender"]["requests"] if not q["proxy"] and addr(q["cIP"])})
    follow("origin_elsewhere", public, 0, lambda it, since: f"""W3CIISLog
| where TimeGenerated >= datetime({since})
| where cIP in~ ({L(it)})
| summarize Count=count(), First=min(TimeGenerated), Last=max(TimeGenerated), Statuses=make_set(scStatus, 10), Methods=make_set(csMethod, 5) by Computer, sSiteName, cIP
| order by First asc
| take 5001""", ["worker_chains", "worker_deep", "request_origin"], "no public sender was identified" if chains else none, ELSEWHERE)

    # ---- the account of each site, and the pattern of its first runs -----------------------------------------------------
    tier = lambda ks: min((TIERS.index(k["tier"]) for k in ks), default=2)
    sids, times = {}, collections.defaultdict(list)
    for c in chains:
        sids.setdefault((c.get("DeviceId"), c.get("AppPool") or ""), c.get("WorkerSid") or "")
        sids.setdefault((c.get("DeviceId"), None), c.get("WorkerSid") or "")
        if tier(c["_k"]) < 2:
            times[c.get("DeviceId"), c.get("AppPool") or ""] += [k["first"] for k in c["_k"]]
    pats = {site: pattern(ts) for site, ts in times.items()}

    def server(dev, name, pool, **k):
        sid = sids.get((dev, pool)) or sids.get((dev, None)) or ""
        days, why = baseline(dev)
        acct = account_of(sid)
        return {"device_id": dev, "device_name": name, "account": acct, "worker_privileged": acct in ("SYSTEM", "domain or local account"),
                "account_changed": False, "count": None, "first": None, "last": None, "before": None, "compared": False, "baseline": why,
                "sender": {"assessed": False, "by": "not looked up", "requests": []}, "pattern": None, "hashes": [], "firsts": {}} | k

    # ---- findings: rolled up across servers -------------------------------------------------------------------------------
    found = {}

    def add(key, subject, fields, kinds_, srv):
        ks = sorted({k["kind"] for k in kinds_}, key=ORDER.index)
        f = found.setdefault(key, {"tier": TIERS[tier(kinds_)], "kinds": ks, "subject": subject} | fields | {"_what": {}, "servers": []})
        for k in kinds_:
            f["_what"].setdefault(k["kind"], {})[k["what"]] = 1
        f["servers"].append(srv)

    for c in chains:
        dev, pool, ks = c.get("DeviceId"), c.get("AppPool") or "", c["_k"]
        t = TIERS[tier(ks)]
        srv = server(dev, c.get("DeviceName"), pool, count=c.get("Count"), first=c.get("First"), last=c.get("Last"), before=c["_before"],
                     compared=c["_compared"], sender=c["_sender"], pattern=pats.get((dev, pool)) if t != SEEN else None,
                     hashes=c.get("Hashes") or [], hosts=sorted({h for h in c.get("Hosts") or [] if h}), firsts={k["kind"]: k["first"] for k in ks},
                     account_changed=bool(c.get("WorkerSid")) and any(a and str(a).upper() != str(c["WorkerSid"]).upper() for a in c.get("Accounts") or []))
        fields = {"app_pool": pool, "depth": c["_depth"], "grand": c.get("Grand"), "parent": c.get("Parent"), "child": c.get("Child"), "folder": c.get("Folder")}
        add((t, tuple(sorted({k["kind"] for k in ks})), "process", *fields.values()), "process", fields, ks, srv)

    # ---- files: a file the threat names, names a writer never wrote there before, or files it rewrote (SEEN BEFORE) -----
    wf = merge(R["worker_files"], ("DeviceId", "DeviceName", "Kind", "Dir", "Writer", "WriterDepth"))
    tf = merge(R["tree_files"], ("DeviceId", "DeviceName", "AppPool", "Kind", "Dir", "Writer", "WriterDepth"))
    for step, rows in (("worker_files", wf), ("tree_files", tf)):
        for r in rows:
            dev, d = r.get("DeviceId"), int(num(r.get("WriterDepth")))
            fb = step == "worker_files" and baseline(dev)[1] == "compared" and complete("worker_files")
            before = int(num(r.get("Before")))
            if r.get("Kind") == "named by the threat":
                if not num(r.get("InWindow")):
                    continue  # written only before the window: before_window counts it
                k = {"kind": "named file", "tier": STOP, "what": f"{r.get('Writer')} wrote a file the threat names into this folder in the window"
                     + (f"; it was written {plural(before, 'time')} before the window: the attack may have begun before window_start" if before else "")}
            elif step == "tree_files":
                k = {"kind": "file", "tier": ASK, "what": f"{r.get('Writer')} wrote {r.get('Kind')} files here at depth {d}, not compared"}
            elif not num(r.get("InWindow")):
                continue  # written only before the window
            elif fb and num(r.get("NewFiles")):
                k = {"kind": "file", "tier": ASK, "what": f"{r.get('Writer')} wrote {int(num(r.get('NewFiles')))} new {r.get('Kind')} file(s) into this "
                     "folder: names it never wrote before the window" + ("" if before else ", a folder it never wrote that kind into before")}
            elif not fb:
                k = {"kind": "file", "tier": ASK, "what": f"{r.get('Writer')} wrote {r.get('Kind')} files here in the window, not compared ("
                     + (baseline(dev)[1][6:] if baseline(dev)[1] != "compared" else "worker_files was not fully assessed") + ")"}
            else:
                k = {"kind": "file", "tier": SEEN, "what": f"{r.get('Writer')} rewrote {r.get('Kind')} files it had written here before the window; "
                     "a changed file reads the same as a routine one"}
            srv = server(dev, r.get("DeviceName"), r.get("AppPool") or "", count=r.get("InWindow"), first=r.get("FirstIn"), last=r.get("Last"),
                         before=before if step == "worker_files" else None, compared=fb, files=r.get("Files"),
                         new_files=r.get("NewFiles") if step == "worker_files" else None, sample=r.get("Sample") or [], firsts={k["kind"]: r.get("FirstIn")})
            fields = {"file_kind": r.get("Kind"), "dir": r.get("Dir"), "writer": r.get("Writer"), "writer_depth": d}
            add((k["tier"], k["kind"], "file", *fields.values()), "file", fields, [k], srv)

    # ---- network: a public connection by a program not established on that server; one established is SEEN BEFORE -------
    known = {(dev, pool, ch, fo) for (dev, pool, gr, pa, ch, fo), b in base.items() if established(b)}
    nets = collections.defaultdict(list)
    for r in merge(R["tree_network"], ("DeviceId", "DeviceName", "AppPool", "Depth", "Process", "Folder", "RemoteIP")):
        nets[r.get("DeviceId"), r.get("DeviceName"), r.get("AppPool") or "", int(num(r.get("Depth"))), r.get("Process"), r.get("Folder")].append(r)
    for (dev, name, pool, d, proc, folder), rows in nets.items():
        why, who = baseline(dev)[1], f"{proc} from {folder or 'no folder'}"
        if d <= 2 and why == "compared" and (dev, pool, proc, folder) in known:  # established on this site: address by address
            groups = [(ASK, [r for r in rows if not num(r.get("Before"))],
                       lambda n: f"{who}, established on this site, reached {n} public address(es) it never reached before the window"),
                      (SEEN, [r for r in rows if num(r.get("Before"))],
                       lambda n: f"{who}, established on this site, reached {n} public address(es) it also reached before the window")]
        else:
            groups = [(ASK, rows, lambda n: f"{who} reached {n} public address(es), "
                       + (f"at depth {d}, not compared" if d > 2 and why == "compared" else f"not compared ({why[6:]})" if why != "compared"
                          else "and it never ran on this site before the window, or first ran in the last days before it"))]
        for t, rs, what in groups:
            if not rs:
                continue
            ips = sorted({str(r.get("RemoteIP")) for r in rs if r.get("RemoteIP")})
            first = min((r.get("First") for r in rs), key=lambda x: when(x) or dt.datetime.max)
            srv = server(dev, name, pool, count=sum(num(r.get("Count")) for r in rs), first=first,
                         last=max((r.get("Last") for r in rs), key=lambda x: when(x) or dt.datetime.min), compared=why == "compared" and d <= 2,
                         addresses=ips, hosts=sorted({h for r in rs for h in r.get("Hosts") or [] if h}), firsts={"network": first})
            fields = {"app_pool": pool, "depth": d, "process": proc, "folder": folder}
            add((t, "network", "network", *fields.values()), "network", fields, [{"kind": "network", "tier": t, "what": what(len(ips))}], srv)
    for r in merge(R["worker_own_network"], ("DeviceId", "DeviceName")):  # one row per server
        dev, name = r.get("DeviceId"), r.get("DeviceName")
        ips = sorted({str(a) for a in r.get("Addresses") or [] if a})  # at most 100 listed; NewAddresses counts them all
        k = {"kind": "worker network", "tier": ASK,
             "what": f"the worker itself first reached {int(num(r.get('NewAddresses'))) or len(ips)} public address(es) in the window"}
        srv = server(dev, name, None, count=r.get("Count"), first=r.get("First"), last=r.get("Last"), compared=True, addresses=ips,
                     hosts=sorted({h for h in r.get("Hosts") or [] if h}), firsts={"worker network": r.get("First")})
        fields = {"app_pool": "", "depth": 0, "process": ", ".join(workers), "folder": ""}
        add((ASK, "worker network", "network", *fields.values()), "network", fields, [k], srv)

    # ---- sorted for people: tier, then the best kind, then the fewest servers, then the earliest -------------------------
    earliest = lambda f: min((when(s["first"]) for s in f["servers"] if when(s["first"])), default=dt.datetime.max)
    # one server before thirty: a web shell on one server does not sit under a content site's pages on many
    out = sorted(found.values(), key=lambda f: (TIERS.index(f["tier"]), ORDER.index(f["kinds"][0]) if f["kinds"] else len(ORDER), len(f["servers"]),
                                                earliest(f)))
    for f in out:
        f["what"] = [w for k in f["kinds"] for w in f["_what"][k]] or [CHECK[SEEN].split(".")[0] + "."]
        del f["_what"]
        f["servers"].sort(key=lambda s: when(s["first"]) or dt.datetime.max)
        best = f["kinds"][0] if f["kinds"] else None
        f["check"] = (SEEN_CHECK.get(f["subject"], CHECK[SEEN]) if f["tier"] == SEEN else CHECK[best] if f["tier"] == STOP
                      else f"Ask the application's owner: does this application start {f['child']} from {f['folder']}"
                           + (", and run this kind of command" if set(f["kinds"]) & set(COMMANDS) else "") + "? Their no makes it a real indicator."
                      if f["subject"] == "process"
                      else f"Ask the application's owner: does {f['writer']} write this kind of file into {f['dir']}?" if f["subject"] == "file"
                      else f"Ask the application's owner: does {f['process']} connect to the internet from this server?")
        f["rows_query"] = rows_query(f, workers, markers)
    out = [{"id": f"F{i:03d}"} | f for i, f in enumerate(out, 1)]
    same = collections.defaultdict(list)  # the same chain's other findings: other servers, other tiers
    for f in out:
        if f["subject"] == "process":
            same[f["depth"], f["grand"], f["parent"], f["child"], f["folder"]].append(f)
    for fs_ in same.values():
        for f in fs_:
            f["elsewhere"] = [{"id": o["id"], "tier": o["tier"], "servers": len(o["servers"])} for o in fs_ if o is not f]
    status = ("not assessed" if not any("worker_chains" in W[wn]["queries"] for wn in W)
              else "failed" if all(W[wn]["queries"]["worker_chains"]["status"] != 200 for wn in W if "worker_chains" in W[wn]["queries"])
              else 200 if all(ok(wn, q) for wn in W for q in W[wn]["queries"]) else "partial")
    fname = f"behaviour_{pack}_findings"
    derived(fname, list(dict.fromkeys(READS)), status, out)
    ind = {"addresses": collections.defaultdict(set), "hosts": collections.defaultdict(set)}  # to hunt everywhere, each naming its findings
    for f in out:
        if f["tier"] != SEEN:
            for srv in f["servers"]:
                for k in ind:
                    for v in srv.get(k) or []:
                        ind[k][v].add(f["id"])
    ind = derived(f"behaviour_{pack}_indicators", [fname + ".json"], status, {k: {v: sorted(ids) for v, ids in sorted(d.items())} for k, d in ind.items()})

    # ---- what each step found ---------------------------------------------------------------------------------------------
    def verdict(found_, *deps):
        """found something; found nothing; or NOT ASSESSED: a step it rests on was not run, failed or answered in part."""
        if found_:
            return "found something"
        g = [gaps(d) for d in deps]
        miss, bad = [m for x, _ in g for m in x], [b for _, x in g for b in x]
        return (f"NOT ASSESSED (not run: {'; '.join(dict.fromkeys(miss))})" if miss
                else f"NOT ASSESSED (failed or answered in part: {', '.join(bad)})" if bad else "found nothing")

    by_tier = collections.Counter(f["tier"] for f in out)
    devs = lambda t: len({s["device_id"] for f in out if f["tier"] == t for s in f["servers"]})
    sites = {(s["device_id"], f.get("app_pool")): s for f in out if f["subject"] == "process" for s in f["servers"]}
    cats = collections.Counter({k: sum(int(num(c.get(k))) for c in chains) for k in CATS})
    counting = collections.Counter()  # the commands of each kind that made a finding
    for c in chains:
        for k in c["_k"]:
            col = "dumping" if k["kind"] == "credential dumping" else k["kind"]
            counting[k["kind"]] += int(num(c.get(col))) if col in CATS else 0
    shp, ownr = [r for _, r in R["request_shape"]], merge(R["worker_own_network"], ("DeviceId", "DeviceName"))
    snd = [c["_sender"] for c in chains if c["_k"]]
    days = [baseline(d)[0] for d in {c.get("DeviceId") for c in chains} if baseline(d)[0] is not None]
    bw = {"marker": [k for k, b in base.items() if num(b.get("marker"))], "dumping": [k for k, b in base.items() if num(b.get("dumping"))],
          "named_file": [(r.get("DeviceId"), r.get("Dir"), r.get("Writer"), r.get("WriterDepth")) for r in wf
                         if w0 and r.get("Kind") == "named by the threat" and num(r.get("Before"))]}  # with no window_start, Before means nothing
    chain_deps = ("worker_chains", "worker_deep")
    steps = {
        "tried": {"requests": sum(int(num(r.get("Count"))) for r in shp), "servers": len({r.get("Computer") for r in shp}),
                  "most_sources_on_one_site": max((int(num(r.get("Sources"))) for r in shp), default=0), "result": verdict(shp, "request_shape")},
        "got_in": {"findings": len(out), "stop_and_verify": by_tier[STOP], "ask_the_owner": by_tier[ASK], "seen_before": by_tier[SEEN],
                   "servers_to_verify": devs(STOP), "servers_to_ask": devs(ASK),
                   "by_kind": dict(collections.Counter(k for f in out for k in f["kinds"])),
                   "privileged_workers": sum(s["worker_privileged"] for s in sites.values()),
                   "account_changed": sum(s["account_changed"] for s in sites.values()), "baseline_days": min(days) if days else None,
                   "result": verdict(out, *chain_deps)},
        "what_next": {"processes_by_category": {k: v for k, v in cats.items() if v}, "counting_by_category": {k: v for k, v in counting.items() if v},
                      "result": verdict(+cats, *chain_deps)},
        "files": {"rows": len(wf) + len(tf), "by_kind": dict(collections.Counter(r.get("Kind") for r in wf + tf)),
                  "findings": sum(f["subject"] == "file" for f in out), "new_files": sum(int(num(r.get("NewFiles"))) for r in wf),
                  "result": verdict(wf + tf, "worker_files", "tree_files", *chain_deps)},
        "network": {"worker_new_public_addresses": sum(int(num(r.get("NewAddresses"))) for r in ownr),
                    "tree_public_addresses": len({r.get("RemoteIP") for _, r in R["tree_network"]}),
                    "findings": sum(f["subject"] == "network" for f in out),
                    "result": verdict(ownr or R["tree_network"], "tree_network", "worker_own_network", *chain_deps)},
        "sender": {"identified": sum(bool(s["requests"]) for s in snd), "by_request_shape": sum(s["by"] == "request shape" for s in snd),
                   "not_identified": sum(s["by"].startswith("not identified") for s in snd), "not_assessed": sum(s["by"] == "not assessed" for s in snd),
                   "proxies": sum(any(q["proxy"] for q in s["requests"]) for s in snd), "other_servers_reached": len(R["origin_elsewhere"]),
                   "result": verdict([s for s in snd if s["requests"]], "request_origin", *chain_deps, "origin_elsewhere")},
        "pattern": dict(collections.Counter(pats.values())) | {"result": verdict(pats, *chain_deps)},
        # processes in the window only are counted above: an attack that began earlier shows only in what came before it
        "before_window": {"marker": len(bw["marker"]), "dumping": len(bw["dumping"]), "named_file": len(bw["named_file"]),
                          "devices": len({k[0] for v in bw.values() for k in v}), "read": "worker_baseline, worker_files",
                          "result": verdict(any(bw.values()), "worker_baseline", "worker_files")},
        "coverage": {"devices_with_worker_telemetry": len(cov), "iis_computers_matched": len({r.get("Computer") for r in shp}),
                     "result": verdict(cov, "tree_coverage")},
    }
    return {"workspaces": W, "steps": steps, "limits": LIMITS, "findings": {"count": len(out), "read": fname + ".json"},
            "derived_indicators": {"addresses": len(ind["addresses"]), "hosts": len(ind["hosts"]), "read": f"behaviour_{pack}_indicators.json"}}


def rows_query(f, workers, markers):
    """A query a person runs in the tenant to read a finding's rows. It is never run here. With a request at first run,
    the minute either side of those first runs; a process finding's rows of its kinds of command come first, with why."""
    note = ""
    if "request at first run" in f["kinds"]:
        ts = [when(s["firsts"].get("request at first run")) for s in f["servers"]]
        t0 = t1 = None
        if all(ts):
            t0, t1 = min(ts), max(ts)
            note = ("// From a minute before the earliest of these first runs to a minute after the latest. Widen the time filter to read what "
                    "else the chain did.\n")
    else:
        t0 = min((when(s["first"]) for s in f["servers"] if when(s["first"])), default=None)
        t1 = max((when(s["last"]) for s in f["servers"] if when(s["last"])), default=None)
    head = (f"| where TimeGenerated between (datetime({iso(t0 - MINUTE)}) .. datetime({iso(t1 + MINUTE)}))\n" if t0 and t1 else "")
    head += f"| where DeviceId in ({L(sorted({s['device_id'] for s in f['servers']}))})\n"
    if f["subject"] == "process":
        arms = [(" or ".join(f"Text contains {Q(m)}" for m in markers) if k == "marker"
                 else f"Text matches regex {Q(RX['dumping' if k == 'credential dumping' else k])}") + f", {Q(k)}"
                for k in f["kinds"] if k in COMMANDS]
        why = ('| extend Text = strcat(tolower(FileName), " ", tolower(ProcessCommandLine))\n| extend Why = case('
               + ",\n                    ".join(arms + ['""']) + ")\n") if arms else ""
        return (f"{note}DeviceProcessEvents\n{head}| where FileName =~ {Q(f['child'])} and InitiatingProcessFileName =~ {Q(f['parent'])}"
                f" and InitiatingProcessParentFileName =~ {Q(f['grand'])}\n{why}"
                f"| project {'Why, ' if arms else ''}ProcessCreationTime, DeviceName, FolderPath, ProcessCommandLine, AccountName, ProcessId, InitiatingProcessId, InitiatingProcessCommandLine\n"
                f"| order by {'isempty(Why) asc, ' if arms else ''}ProcessCreationTime asc")
    if f["subject"] == "file":
        return (f"DeviceFileEvents\n{head}| where tolower(FolderPath) startswith {Q(f['dir'])} and InitiatingProcessFileName =~ {Q(f['writer'])}\n"
                "| project TimeGenerated, DeviceName, ActionType, FolderPath, FileName, SHA256, InitiatingProcessFileName, InitiatingProcessId, InitiatingProcessCommandLine\n"
                "| order by TimeGenerated asc")
    who = (f"InitiatingProcessFileName in~ ({L(workers)})" if f["kinds"] == ["worker network"] else f"InitiatingProcessFileName =~ {Q(f['process'])}")
    return (f"DeviceNetworkEvents\n{head}| where {who}\n| where RemoteIPType == \"Public\"\n"
            "| project TimeGenerated, DeviceName, ActionType, RemoteIP, RemotePort, RemoteUrl, InitiatingProcessFolderPath, InitiatingProcessId, InitiatingProcessCommandLine\n"
            "| order by TimeGenerated asc")


# ponytail: packs live in this file; split into a file per pack when there are more than a handful.
WORKER = (lambda v: isinstance(v, str) and re.fullmatch(r"[A-Za-z0-9._-]+\.exe", v), "a file name ending .exe, of letters, digits, '.', '_' and '-'")
TEXT = (lambda v: isinstance(v, str) and 0 < len(v) <= 500 and not re.search(r"[\x00-\x1f\x7f]", v), "a string of 1 to 500 characters, no control character")
PACKS = {"web-server-shell": {
    "title": "A web server's worker process starts a shell (IIS w3wp.exe)",
    "attack": ["T1190", "T1505.003", "T1059.001", "T1059.003", "T1127.001", "T1105", "T1033", "T1016", "T1087.002", "T1136.001",
               "T1003.002", "T1552.001", "T1053.005", "T1543.003", "T1070.001"],
    "params": {"workers": WORKER, "request_regex": TEXT, "artefact_regex": TEXT, "command_markers": TEXT},
    "run": web_server_shell}}


def refuse(why):
    print(f"REFUSED: {why}. Nothing was run and nothing was written (exit 2).")
    sys.exit(2)


if __name__ == "__main__":
    od, cfg_path = sys.argv[1], sys.argv[2]
    today = dt.datetime.now(dt.timezone.utc).date()
    try:
        cfg = json.load(open(cfg_path, encoding="utf-8"))
    except (OSError, ValueError):
        cfg = None
    if not isinstance(cfg, dict):
        refuse("ioc.json is not a JSON object")
    asked = cfg.get("behaviours")
    if not isinstance(asked, dict) or not asked:
        print('ioc.json asks for no behaviour hunt (no "behaviours" object naming a pack): nothing was run (exit 2).')
        sys.exit(2)
    # A name or value that fails is never echoed: it came from a feed. A known pack or parameter is named by its own name.
    for pack, params in asked.items():
        if pack not in PACKS:
            refuse(f"ioc.json asks for a behaviour pack this script does not have (it has: {', '.join(PACKS)})")
        if not isinstance(params, dict):
            refuse(f'behaviours "{pack}" is not an object of parameters')
        for k, v in params.items():
            if k not in PACKS[pack]["params"]:
                refuse(f'behaviours "{pack}" has a parameter it does not take (it takes: {", ".join(PACKS[pack]["params"])})')
            check, rule = PACKS[pack]["params"][k]
            if not isinstance(v, list) or not v or not all(check(x) for x in v):
                refuse(f'behaviours "{pack}" "{k}" holds a value that is not allowed (a non-empty list, each {rule}; leave the key out for none)')
    ws0 = cfg.get("window_start")
    if ws0:
        try:
            ws0 = dt.date.fromisoformat(ws0).isoformat()
        except (TypeError, ValueError):
            refuse("window_start is not a date (YYYY-MM-DD)")
        if ws0 > today.isoformat():
            refuse("window_start is later than today")

    access = read_access(od)
    if not access["workspaces_with_security_tables"] and not unread("workspace list") and not unread("every workspace"):
        failed("every behaviour hunt", "every workspace", "no readable workspace holds a security table")
    summary = {"ioc_name": cfg.get("name"), "window_start": ws0 or None, "packs": {}}
    for pack, params in asked.items():
        P = PACKS[pack]
        summary["packs"][pack] = {"title": P["title"], "attack": P["attack"], "params": params} | P["run"](pack, params)
    summary["failed_queries"] = failures()
    summary["workspaces_not_assessed"] = unread() | ({"every workspace": "NOT ASSESSED (workspace list not read)"} if unread("workspace list") else {})
    json.dump(summary, open(os.path.join(od, "behaviour-summary.json"), "w", encoding="utf-8"), indent=1, ensure_ascii=False)
    partial = {(f["where"], f["query"]) for f in failures() if f["kind"] == "partial"}
    for pack, ps in summary["packs"].items():
        for wn, s in ps["workspaces"].items():
            print(pack, wn, {q: f"FAILED ({status_text(v['status'])})" if v["status"] != 200 else f"{v['rows']} (partial)" if (wn, f"{q} ({pack})") in partial
                             else v["rows"] for q, v in s["queries"].items()}, "| not run:", sorted(s["not_run"]))
        g = ps["steps"]["got_in"]
        print(f"{pack}: findings {g['findings']}: stop and verify {g['stop_and_verify']}, ask the owner {g['ask_the_owner']}, "
              f"seen before {g['seen_before']} |", {k: v["result"] for k, v in ps["steps"].items()})
    finish()
