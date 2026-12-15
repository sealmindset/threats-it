#!/usr/bin/env python3
"""The in-scope gate (references/in-scope.md): classify every asset, indicator, identity and clear-text credential in
data/derived/scope.json.

  python3 -I in_scope.py <project>

Reads the ledger the project's assess script wrote from saved reads, works out each item's class from its evidence
(CONFIRMED, LISTED, NOT CONFIRMED, NOT IN SCOPE, NOT ASSESSED), and writes data/derived/scope-classified.json and
scope.md. Offline: it reads saved files only, and never connects to anything. Exit 0 when written, 1 when the ledger
does not hold (each fault listed; nothing written, and an earlier scope.md or scope-classified.json is removed).
"""
import datetime as dt
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cleartext as CT  # noqa: E402  (clear-text credentials: references/clear-text.md)

CONFIRMED, LISTED, OUT, NA = "CONFIRMED", "LISTED, NOT CONFIRMED", "NOT IN SCOPE", "NOT ASSESSED"
ORDER = (CONFIRMED, LISTED, OUT, NA)
DAYS = 7                       # owner, 2026-12-10: last seen within 7 days of the read
READ_HOW = {"software inventory", "file version", "running kernel", "product call", "package list", "vendor record"}
OFF = {"off", "deallocated", "decommissioned", "deleted"}
RUNNING, NOT_RUNNING = {"running", "listening"}, {"stopped", "not running", "installed only"}
KINDS = {"service", "listening", "process", "ndr", "running-kernel"}
COMPONENTS, REACHES = {"application", "kernel", "client", "code"}, {"network", "local"}
# Code (owner, 2026-12-15): a dependency in a repository. Its lockfile at the default branch head, read within the 7
# days, holding an affected release is CONFIRMED as affected in code: counted apart from running assets (its rows are
# kind "code", and a set never mixes the two), and never called exposed or running
CODE_HOW = {"lockfile"}
PASSIVE = {"dns": "our DNS logs", "proxy": "our proxy logs", "feed": "the feed's own tag"}
DEAD_DEST, DEST = {"parked", "sinkholed", "expired"}, {"active", "parked", "sinkholed", "expired"}
CONN = {"completed", "attempted", "failed"}
CHECKS = {"asset": ("inventory", "version", "seen", "power", "service"), "indicator": ("connection", "destination"),
          "identity": ("inventory", "tie", "state"), "clear-text": ("location", "present", "owner")}
# A check's "status" is the gate's own marker, never a system's status field (store that as agent_status, or similar)
MARKERS = ("not read", "absent", "decommissioned", "deleted")
# Identities, credentials, grants and cloud objects (owner, 2026-12-11): in a directory read, tied to the threat by a
# record, and live (enabled, or holding a valid credential) at the read
TIE_HOW = {"vendor record", "id match"}
ID_LIVE, ID_DORMANT = {"enabled", "valid"}, {"disabled"}
ID_DEAD = {"expired", "revoked", "no credential", "deleted", "never created"}
ID_TYPES = {"user", "service principal", "application", "managed identity", "credential", "group", "grant", "resource"}
SECRET_TYPES = {"service principal", "application", "credential"}  # they sign in with their own secret or certificate
# Clear-text credentials (owner, 2026-12-11; references/clear-text.md): a pattern rule matched at a place this run read,
# and a read within 7 days still shows it there. Its own finding: never the threat's exposure. Never a value of it.
CT_PRESENT = {"present", "removed"}
CT_NEVER = {"value", "values", "prefix", "suffix", "hash", "sha1", "sha256", "sha512", "md5", "sample", "snippet", "excerpt",
            "plain", "plaintext", "cleartext", "hint", "first", "last", "secret", "secrettext", "password", "token"}


def ts(s):
    """An ISO time or date, as UTC; None when it is not one."""
    try:
        t = dt.datetime.fromisoformat(str(s).replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=dt.timezone.utc)


def day(s):
    return str(s or "")[:10]


def was_read(c):
    """A check that holds evidence (not "not read", "absent" or missing)."""
    return isinstance(c, dict) and "status" not in c


def evidence(who, k, c, project):
    """The faults of one check's evidence: its source, its saved read under data/, and its read time."""
    bad = []
    for f in ("source", "read", "read_at"):
        if not c.get(f):
            bad.append(f"{who}: {k} needs {f}")
    r = str(c.get("read") or "")
    if r and (not r.startswith("data/") or ".." in r.split("/") or not os.path.isfile(os.path.join(project, r))):
        bad.append(f"{who}: {k} read {r} is not a saved read under data/")
    if c.get("read_at") and not ts(c["read_at"]):
        bad.append(f"{who}: {k} read_at is not a time")
    return bad


def allowed_kinds(item, threat):
    """What shows the thing running, for this item: a kernel flaw reached over the network needs a listening port read
    per machine (owner, 2026-12-10); client software, the program started; anything else, a service, port or process."""
    comp = item.get("component") or threat.get("component") or "application"
    reach = item.get("reach") or threat.get("reach") or "network"
    if comp == "code":
        return set(), comp, reach  # nothing runs: the lockfile is the evidence
    if comp == "kernel":
        return ({"listening", "ndr"} if reach == "network" else {"running-kernel", "listening", "ndr"}), comp, reach
    if comp == "client":
        return {"process"}, comp, reach
    return {"service", "listening", "process", "ndr"}, comp, reach


def after(who, what, t, limit, name):
    """A time after the read that holds it (or after the run's read time) is not evidence of anything."""
    a, b = ts(t), ts(limit)
    return [f"{who}: {what} {t} is after {name} {limit}"] if a and b and a > b else []


def faults(project, L):
    """What makes the ledger unusable: every one, so the analyst fixes them in one go."""
    bad = []
    if not ts(L.get("as_of")) or "T" not in str(L.get("as_of")):
        bad.append("as_of is not a time (YYYY-MM-DDTHH:MM:SSZ)")
    w = L.get("window") or []
    if len(w) != 2 or not all(ts(x) and "T" in str(x) for x in w):
        bad.append("window is not [from, to] as times (YYYY-MM-DDTHH:MM:SSZ): a date alone would end the window at midnight")
    n = L.get("last_seen_days", DAYS)
    if not isinstance(n, int) or isinstance(n, bool) or n < 1 or n > DAYS:
        bad.append(f"last_seen_days is {n}: the owner's rule is {DAYS} days (2026-12-10); only a shorter window may be "
                   "chosen, with its reason")
    elif n != DAYS and not L.get("last_seen_why"):
        bad.append(f"last_seen_days is {n}, not {DAYS} (owner, 2026-12-10): give last_seen_why")
    th = L.get("threat") or {}
    if th.get("component", "application") not in COMPONENTS:
        bad.append(f"threat component {th.get('component')} is not one of {sorted(COMPONENTS)}")
    if th.get("reach", "network") not in REACHES:
        bad.append(f"threat reach {th.get('reach')} is not one of {sorted(REACHES)}")
    sets, seen_ids = L.get("sets") or {}, set()
    for s in sets:  # a count of a set is one kind of thing: affected in code is never added to running assets
        members = [it for it in L.get("items") or [] if s in (it.get("sets") or [])]
        if any(is_code(it) for it in members) and not all(is_code(it) for it in members):
            bad.append(f"set {s}: mixes code items (affected in code) with other items; give code its own set")
    for i, it in enumerate(L.get("items") or []):
        who = f"item {it.get('label') or it.get('id') or i}"
        if not it.get("id") or not it.get("label"):
            bad.append(f"{who}: needs id and label")
        if it.get("id") in seen_ids:
            bad.append(f"{who}: id {it.get('id')} is listed twice")
        seen_ids.add(it.get("id"))
        if it.get("kind") not in CHECKS:
            bad.append(f"{who}: kind must be asset, indicator, identity or clear-text")
            continue
        for s in it.get("sets") or []:
            if s not in sets:
                bad.append(f"{who}: set {s} is not in sets")
        for k in CHECKS[it["kind"]]:
            c = it.get(k)
            if c is None:
                continue
            if not isinstance(c, dict):
                bad.append(f"{who}: {k} must be an object")
                continue
            if "status" in c:
                st = c["status"]
                if st not in MARKERS:
                    bad.append(f"{who}: {k} status '{st}': 'status' is the gate's marker ({', '.join(MARKERS)}); "
                               f"store the system's own status under another key (for example agent_status)")
                elif st in ("not read", "absent"):
                    if not c.get("closes"):
                        bad.append(f"{who}: {k} was not read: say what closes it (closes)")
                elif k != "inventory":
                    bad.append(f"{who}: {k} status '{st}' belongs on the inventory check")
                else:  # decommissioned or deleted takes the item out of scope, so it carries its evidence
                    bad += evidence(who, k, c, project)
                continue
            bad += evidence(who, k, c, project)
            bad += after(who, f"{k} read_at", c.get("read_at"), L.get("as_of"), "the run's read time (as_of)")
        e = it.get("exposed_then")
        if e is not None:
            if it["kind"] != "identity":
                bad.append(f"{who}: exposed_then is for identities, credentials and grants")
            elif not isinstance(e, dict) or "status" in e:
                bad.append(f"{who}: exposed_then is evidence; leave it out when it was not read")
            else:
                bad += evidence(who, "exposed_then", e, project)
                at, w = ts(e.get("at")), [ts(x) for x in (L.get("window") or [])]
                if not at:
                    bad.append(f"{who}: exposed_then needs its time (at)")
                elif len(w) == 2 and all(w) and not (w[0] <= at <= w[1]):
                    bad.append(f"{who}: exposed_then at {day(e['at'])} is outside the window")
                bad += after(who, "exposed_then at", e.get("at"), e.get("read_at"), "its read")
        if it["kind"] == "clear-text":
            bad += clear_text_faults(who, it)
        elif it["kind"] == "identity":
            t, s = it.get("tie"), it.get("state")
            if it.get("type") not in ID_TYPES:
                bad.append(f"{who}: type {it.get('type')} is not one of {sorted(ID_TYPES)} (it decides whether "
                           "enabled is enough, or the credential must be valid)")
            for k in ("component", "reach"):
                if k in it:
                    bad.append(f"{who}: {k} is for assets")
            if was_read(t) and not isinstance(t.get("matches"), bool):
                bad.append(f"{who}: tie needs matches true or false")
            if was_read(s):
                if s.get("state") not in ID_LIVE | ID_DORMANT | ID_DEAD:
                    bad.append(f"{who}: state {s.get('state')} is not one of {sorted(ID_LIVE | ID_DORMANT | ID_DEAD)}")
                elif it.get("type") in SECRET_TYPES and s["state"] == "enabled":
                    bad.append(f"{who}: a {it['type']} signs in with its own secret or certificate: its state is valid, "
                               "expired, revoked, no credential, disabled or deleted, not enabled")
        elif it["kind"] == "asset":
            if it.get("component", "application") not in COMPONENTS or it.get("reach", "network") not in REACHES:
                bad.append(f"{who}: component {it.get('component')} / reach {it.get('reach')} is not one of "
                           f"{sorted(COMPONENTS)} / {sorted(REACHES)}")
            elif it.get("component") == "code" and was_read(it.get("version")) and it["version"].get("how") not in CODE_HOW:
                bad.append(f"{who}: a code item's version is read from its lockfile (how: lockfile), not {it['version'].get('how')}")
            elif not allowed_kinds(it, th)[0] <= allowed_kinds({}, th)[0]:
                bad.append(f"{who}: its component or reach would count as running what the threat's does not "
                           f"({sorted(allowed_kinds(it, th)[0])} against {sorted(allowed_kinds({}, th)[0])}): an item may "
                           "narrow that, never widen it")
            if was_read(it.get("version")) and not isinstance(it["version"].get("affected"), bool):
                bad.append(f"{who}: version needs affected true or false")
            if was_read(it.get("seen")):
                if not ts(it["seen"].get("last_seen")):
                    bad.append(f"{who}: seen needs last_seen")
                bad += after(who, "last_seen", it["seen"].get("last_seen"), it["seen"].get("read_at"), "its read")
            if was_read(it.get("power")) and it["power"].get("state") not in OFF | {"on"}:
                bad.append(f"{who}: power state {it['power'].get('state')} is not on, off, deallocated, decommissioned or deleted")
            s = it.get("service")
            if was_read(s):
                if s.get("state") not in RUNNING | NOT_RUNNING:
                    bad.append(f"{who}: service state {s.get('state')} is not one of {sorted(RUNNING | NOT_RUNNING)}")
                if s.get("kind") not in KINDS:
                    bad.append(f"{who}: service kind {s.get('kind')} is not one of {sorted(KINDS)}")
                if s.get("state") in RUNNING and not ts(s.get("at")):
                    bad.append(f"{who}: a service shown {s.get('state')} needs the time it was seen so (at): the read "
                               "time is not when it ran")
                elif s.get("at") is not None and not ts(s.get("at")):
                    bad.append(f"{who}: service at {s.get('at')} is not a time")
                bad += after(who, "service at", s.get("at"), s.get("read_at"), "its read")
        else:
            c, d = it.get("connection"), it.get("destination")
            if was_read(c) and c.get("state") not in CONN:
                bad.append(f"{who}: connection state {c.get('state')} is not completed, attempted or failed")
            if was_read(c) and c.get("state") == "completed" and not ts(c.get("at")):
                bad.append(f"{who}: a completed connection needs its time (at)")
            elif was_read(c) and c.get("at") is not None and not ts(c.get("at")):
                bad.append(f"{who}: connection at {c.get('at')} is not a time")
            if was_read(c):
                bad += after(who, "connection at", c.get("at"), c.get("read_at"), "its read")
            if was_read(d):
                if d.get("from") not in PASSIVE:
                    bad.append(f"{who}: destination state from '{d.get('from')}' is refused: passive sources only "
                               "(dns, proxy, feed); nothing of the indicator's is contacted or resolved")
                if d.get("state") not in DEST:
                    bad.append(f"{who}: destination state {d.get('state')} is not one of {sorted(DEST)}")
    return bad


def classify(item, L):
    """(class, why, closes) from the evidence alone."""
    threat, as_of = L.get("threat") or {}, ts(L["as_of"])
    days = L.get("last_seen_days", DAYS)
    cut = as_of - dt.timedelta(days=days)
    listed, unread, closes = [], [], []
    if item["kind"] == "indicator":
        c, d = item.get("connection"), item.get("destination")
        if was_read(d) and d.get("state") in DEAD_DEST:
            return OUT, [f"destination {d['state']} per {PASSIVE[d['from']]} ({d['source']}, read {day(d['read_at'])})"], []
        if was_read(c):
            at = ts(c.get("at"))
            w0, w1 = (ts(x) for x in L["window"])
            if c["state"] != "completed":
                listed.append(f"connection {c['state']}, not completed ({c['source']})")
            elif not (at and w0 <= at <= w1):
                listed.append(f"connection completed {day(c.get('at'))}, outside the window")
        if listed:
            return LISTED, listed, []
        for k, what in (("connection", "whether the connection completed"), ("destination", "the destination's state from a passive source")):
            if not was_read(item.get(k)):
                unread.append(f"{what} not read")
                closes.append((item.get(k) or {}).get("closes") or f"a read of {what}")
        if unread:
            return NA, unread, closes
        return CONFIRMED, [f"connection completed {day(c.get('at'))}; destination active per {PASSIVE[d['from']]}"], []
    if item["kind"] == "clear-text":
        return clear_text(item, cut, days)
    if is_code(item):
        return code(item, cut, days)
    if item["kind"] == "identity":
        cls, why, closes = identity(item, cut, days)
        e = item.get("exposed_then")
        if was_read(e):
            why = why + [f"exposed then {day(e['at'])} ({e.get('detail') or e['source']}); never counted as live"]
        return cls, why, closes
    inv, ver, seen, power, svc = (item.get(k) for k in CHECKS["asset"])
    if was_read(power) and power["state"] in OFF:
        return OUT, [f"{power['state']} ({power['source']}, read {day(power['read_at'])})"], []
    if isinstance(inv, dict) and inv.get("status") in ("decommissioned", "deleted"):
        return OUT, [f"{inv['status']} in the inventory"], []
    if was_read(ver) and ver.get("how") in READ_HOW and ver.get("affected") is False:
        return OUT, [f"version {ver.get('value')} read ({ver['how']}) is not affected"], []
    ok_kinds, comp, reach = allowed_kinds(item, threat)
    running = was_read(svc) and svc["state"] in RUNNING
    svc_at = ts(svc.get("at")) if running else None
    last = max([t for t in (ts(seen.get("last_seen")) if was_read(seen) else None, svc_at) if t], default=None)
    if was_read(inv):
        if last and last < cut:
            listed.append(f"last seen {day(last.isoformat())}, more than {days} days before the read")
        if was_read(svc):
            if svc["state"] in NOT_RUNNING:
                listed.append(f"service {svc['state']} ({svc['source']}): installed is not running")
            elif svc_at and svc_at < cut:
                listed.append(f"service last seen {svc['state']} {day(svc_at.isoformat())}, more than {days} days before the read")
            elif svc["kind"] not in ok_kinds:
                listed.append(f"shown only as {svc['kind']}; a {comp} flaw reached {'over the network' if reach == 'network' else 'locally'} "
                              f"needs {' or '.join(sorted(ok_kinds))}")
        if listed:
            return LISTED, listed, []
    else:
        unread.append("in no inventory read" if isinstance(inv, dict) and inv.get("status") == "absent" else "inventory not read")
        closes.append((inv or {}).get("closes") or "an inventory read that holds it (Defender, Resource Graph, vCenter)")
    if not (was_read(ver) and ver.get("how") in READ_HOW):
        unread.append("version not read" + (f" (only {ver.get('how')})" if was_read(ver) else ""))
        closes.append((ver if isinstance(ver, dict) else {}).get("closes") or
                      "a version read: software inventory, file version or the running kernel")
    if not last:
        unread.append("last seen not read")
        closes.append((seen if isinstance(seen, dict) else {}).get("closes") or "a last-seen read (Defender DeviceInfo, Arc status)")
    if not was_read(svc):
        unread.append("service state not read")
        closes.append((svc if isinstance(svc, dict) else {}).get("closes") or
                      f"a read of the service running or listening ({' or '.join(sorted(ok_kinds))})")
    if unread:
        return NA, unread, closes
    return CONFIRMED, [f"version {ver.get('value')} ({ver['how']}), seen {day(last.isoformat())}, {svc['kind']} {svc['state']}"
                       f" {day(svc_at.isoformat())}"], []


def is_code(it):
    return it.get("kind") == "asset" and it.get("component") == "code"


def code(item, cut, days):
    """A dependency in a repository: the repository read, and its lockfile at the default branch head read within the
    days. Affected there is CONFIRMED as affected in code, never as running: nothing here shows it runs anywhere."""
    inv, ver = item.get("inventory"), item.get("version")
    if isinstance(inv, dict) and inv.get("status") in ("decommissioned", "deleted"):
        return OUT, [f"repository {inv['status']}"], []
    if not was_read(inv):
        return NA, ["repository not read"], [(inv or {}).get("closes") or "a read of the repository (its host's API)"]
    if inv.get("archived") is True:
        return LISTED, [f"repository archived ({inv['source']}, read {day(inv['read_at'])}): nothing is built from it"], []
    if not (was_read(ver) and ver.get("how") in CODE_HOW):
        return NA, ["lockfile not read"], [(ver if isinstance(ver, dict) else {}).get("closes") or
                                            "a read of the repository's lockfile at its default branch head"]
    at = ver["ref"] if ver.get("ref") else "the default branch head"
    if ver.get("affected") is False:
        return OUT, [f"lockfile at {at} holds {ver.get('value')}, not affected (read {day(ver['read_at'])})"], []
    if ts(ver["read_at"]) < cut:
        return LISTED, [f"lockfile read {day(ver['read_at'])}, more than {days} days before the read"], []
    return CONFIRMED, [f"lockfile at {at} holds {ver.get('value')} (read {day(ver['read_at'])}): affected in code, "
                       "not shown running"], []


def identity(item, cut, days):
    """An identity, credential, grant or cloud object: in a directory read, tied to the threat by a record, and live."""
    inv, tie, st = (item.get(k) for k in CHECKS["identity"])
    listed, unread, closes = [], [], []
    if isinstance(inv, dict) and inv.get("status") in ("decommissioned", "deleted"):
        return OUT, [f"{inv['status']} in the directory ({inv['source']}, read {day(inv['read_at'])})"], []
    if was_read(st) and st["state"] in ID_DEAD:
        return OUT, [f"{st['state']} ({st['source']}, read {day(st['read_at'])})"], []
    if was_read(tie) and tie.get("how") in TIE_HOW and tie.get("matches") is False:
        return OUT, [f"not tied to the threat by {tie['how']} ({tie['source']}, read {day(tie['read_at'])})"], []
    if was_read(inv):
        if was_read(st):
            if st["state"] in ID_DORMANT:
                listed.append(f"{st['state']} ({st['source']}): it exists, and is not live")
            elif ts(st["read_at"]) < cut:
                listed.append(f"state read {day(st['read_at'])}, more than {days} days before the run's read time")
        if listed:
            return LISTED, listed, []
    else:
        unread.append("in no directory read" if isinstance(inv, dict) and inv.get("status") == "absent" else "directory not read")
        closes.append((inv or {}).get("closes") or "a directory read that holds it (Entra ID, Resource Graph)")
    if not (was_read(tie) and tie.get("how") in TIE_HOW):
        unread.append("tie to the threat not read" + (f" (only {tie.get('how')})" if was_read(tie) else ""))
        closes.append((tie if isinstance(tie, dict) else {}).get("closes") or
                      "a record that ties it to the threat: the vendor's own list, or an app or credential id match")
    if not was_read(st):
        unread.append("state not read")
        closes.append((st if isinstance(st, dict) else {}).get("closes") or
                      "a read of its state: enabled, or its credential valid")
    if unread:
        return NA, unread, closes
    return CONFIRMED, [f"tied by {tie['how']}; {st['state']}, read {day(st['read_at'])}"], []


def keys_of(x):
    if isinstance(x, dict):
        for k, v in x.items():
            yield k
            yield from keys_of(v)
    elif isinstance(x, list):
        for v in x:
            yield from keys_of(v)


def strings_of(x):
    if isinstance(x, dict):
        for v in x.values():
            yield from strings_of(v)
    elif isinstance(x, list):
        for v in x:
            yield from strings_of(v)
    elif isinstance(x, str):
        yield x


def clear_text_faults(who, it):
    """A clear-text item holds where it is and what matched, never the value or any part or hash of it."""
    bad = []
    for k in ("object", "path", "place"):
        if not isinstance(it.get(k), str) or not it.get(k):
            bad.append(f"{who}: needs {k}")
    if it.get("rule") not in CT.RULES:
        bad.append(f"{who}: rule {it.get('rule')} is not one of {list(CT.RULES)}")
    logged = it.get("rule") in ("logged-header", "logged-body", "logged-response-header")  # a setting: no value, no length
    n = it.get("length")
    if not (n is None and logged) and (not isinstance(n, int) or isinstance(n, bool) or n < 0):
        bad.append(f"{who}: length is the value's length in characters (a whole number), never the value")
    if not (it.get("entropy_band") is None and logged) and it.get("entropy_band") not in CT.BANDS:
        bad.append(f"{who}: entropy_band {it.get('entropy_band')} is not one of {list(CT.BANDS)}")
    never = sorted({str(k) for k in keys_of(it)} & CT_NEVER)
    if never:
        bad.append(f"{who}: holds {', '.join(never)}: a clear-text item never keeps a value, a part or a hash of one "
                   "(object id, element path, rule, length and entropy band only)")
    if any(CT.strong(x) for x in strings_of(it)):
        bad.append(f"{who}: one of its fields holds a credential value: never save a value (references/clear-text.md)")
    if it.get("label") in (it.get("id"), it.get("object")) or "/subscriptions/" in str(it.get("label", "")).lower():
        bad.append(f"{who}: its label is an object id: give it a label (CT-001); object ids go in the appendix only")
    for k in ("place", "location", "present"):
        if "/subscriptions/" in json.dumps(it.get(k) or "").lower():
            bad.append(f"{who}: {k} holds an object id, which scope.md would publish: object ids go in the appendix only")
    for k in ("component", "reach", "exposed_then", "type"):
        if k in it:
            bad.append(f"{who}: {k} is not for a clear-text item: it is its own finding, never the threat's exposure")
    p = it.get("present")
    if was_read(p) and p.get("state") not in CT_PRESENT:
        bad.append(f"{who}: present state {p.get('state')} is not present or removed")
    o = it.get("owner")
    if was_read(o) and not isinstance(o.get("confirms"), bool):
        bad.append(f"{who}: owner needs confirms true or false (the owner's own record, never a trial of the value)")
    return bad


def clear_text(item, cut, days):
    """A credential readable in clear text: a pattern rule matched at a place this run read, and a read within 7 days
    still shows it there. A name hint, or logged bodies, needs the owner to confirm it, never a trial of the value."""
    loc, pr, own = (item.get(k) for k in CHECKS["clear-text"])
    place = f"{item['place']}, {item['path']}"
    if was_read(pr) and pr.get("state") == "removed":
        return OUT, [f"no longer at {place} ({pr['source']}, read {day(pr['read_at'])})"], []
    ot = item.get("own_tooling")
    if isinstance(ot, dict) and ot.get("tool") and ot.get("match"):
        return OUT, [f"our own security testing ({ot['tool']}, matched by {ot['match']}), excluded as before"], []
    if was_read(own) and own.get("confirms") is False:
        return OUT, [f"the owner confirmed it is not a credential ({own['source']}, read {day(own['read_at'])})"], []
    if not was_read(loc):
        return NA, ["its place not read"], [(loc or {}).get("closes") or "a read of the place this run found it in"]
    owner_ok = was_read(own) and own.get("confirms") is True
    if item["rule"] in CT.OWNER_RULES and not owner_ok:
        what, closes = {
            "name-hint": ("a value under a credential's name only",
                          "the owner confirms whether it is a credential, from their own records, never by trying it"),
            "logged-body": ("message bodies logged",
                            "the owner confirms whether the logged bodies carry a credential (a sign-in form, a token "
                            "response), from the API's own design, never by querying the log for one"),
            "logged-response-header": ("a credential-named response header logged",
                                       "the owner confirms whether the API's responses carry a credential in that "
                                       "header, from the API's own design, never by querying the log for one"),
        }.get(item["rule"], ("needs its owner", "the owner confirms whether it is a credential, never by trying it"))
        return NA, [f"{what}: needs owner confirmation"], [(own if isinstance(own, dict) else {}).get("closes") or closes]
    if ts(loc["read_at"]) < cut:
        return LISTED, [f"found in a read of {day(loc['read_at'])}, more than {days} days before the run's read time"], []
    if not was_read(pr):
        return NA, ["still there not read"], [(pr if isinstance(pr, dict) else {}).get("closes") or
                                              f"a read of the same place within {days} days of the run's read time"]
    if ts(pr["read_at"]) < cut:
        return LISTED, [f"still there at a read of {day(pr['read_at'])}, more than {days} days before the run's read time"], []
    how = f"the owner confirmed it ({own['source']})" if item["rule"] in CT.OWNER_RULES else item["rule"]
    size = f", {item['length']} chars, {item['entropy_band']} entropy" if item.get("length") is not None else ""
    if item["rule"] in CT.LOGGING:  # a setting: it holds no value, so there is nothing to test
        return CONFIRMED, [f"set to log a credential-bearing header, readable in clear text where the log goes ({how}), read "
                           f"{day(loc['read_at'])}; still set at a read of {day(pr['read_at'])}; the setting holds no value "
                           "and no log was read"], []
    return CONFIRMED, [f"readable in clear text ({how}{size}), read {day(loc['read_at'])}; still there at a read of "
                       f"{day(pr['read_at'])}; whether it still works was not tested"], []


def run(project):
    """(ledger, classified rows, faults)."""
    L = json.load(open(os.path.join(project, "data", "derived", "scope.json"), encoding="utf-8"))
    bad = faults(project, L)
    if bad:
        return L, None, bad
    rows = []
    for it in L["items"]:
        cls, why, closes = classify(it, L)
        e = it.get("exposed_then")
        rows.append({"id": it["id"], "label": it["label"], "kind": "code" if is_code(it) else it["kind"],
                     "sets": it.get("sets") or [], "class": cls,
                     "why": why, "closes": closes, "exposed_then": day(e.get("at")) if was_read(e) else None})
    return L, rows, []


def tally(L, rows):
    out = {}
    for s, title in (L.get("sets") or {}).items():
        mine = [r for r in rows if s in r["sets"]]
        out[s] = {"title": title, **{c: sum(1 for r in mine if r["class"] == c) for c in ORDER}, "total": len(mine),
                  "exposed_then": sum(1 for r in mine if r.get("exposed_then"))}
    return out


def cell(x):
    return str("" if x is None else x).replace("|", "/").replace("\n", " ")


def check_cell(c, *fields):
    if not isinstance(c, dict):
        return "not read"
    if "status" in c:
        return f"{c['status']} ({c['source']}, read {day(c.get('read_at'))})" if c.get("source") else str(c["status"])
    vals = [str(c.get(f)) for f in fields if c.get(f) not in (None, "")]
    return f"{', '.join(vals)} ({c.get('source')}, read {day(c.get('read_at'))})"


def render(L, rows, T):
    items = {it["id"]: it for it in L["items"]}
    th = L.get("threat") or {}
    out = ["# In scope: what counts and what does not", "",
           f"As of {L['as_of'][:16].replace('T', ' ')} UTC. Window searched: {day(L['window'][0])} to {day(L['window'][1])}. "
           + ((f"Threat: {th.get('product')}" + (f", affected {th['affected']}" if th.get("affected") else "") + ".")
              if th.get("product") else "No threat: this ledger holds only what the run found while reading."), "",
           "Only CONFIRMED items are counted as affected, exposed or contacted anywhere in this run's documents. An asset is "
           "CONFIRMED when it is in an inventory we read, its version was read (not inferred from its name) and is affected, "
           f"and it was seen within {L.get('last_seen_days', DAYS)} days of the read with the service running or listening; "
           "an indicator when a connection to it completed inside the window and its state comes from our own DNS or proxy "
           "logs or the feed's own tag; an identity, credential or grant when it is in a directory read, a record ties it "
           "to the threat (the vendor's own list, or an id match), and it is enabled or its credential valid at the read. "
           "Nothing of an indicator's was contacted to learn its state.", ""]
    if any(r["kind"] == "code" for r in rows):
        out += ["A dependency in a repository is CONFIRMED when the repository was read and its lockfile at the default branch "
                f"head, read within {L.get('last_seen_days', DAYS)} days, holds an affected release. That is affected in code, "
                "counted apart from running assets: it does not show the code runs anywhere, and is never called exposed.", ""]
    if any(r["kind"] == "clear-text" for r in rows):
        out += ["A credential is readable in clear text (CONFIRMED) when a pattern rule matched it at a place this run read "
                f"and a read within {L.get('last_seen_days', DAYS)} days still shows it there; a name hint alone, or message "
                "bodies logged, needs owner confirmation. It is its own finding, never counted as the threat's exposure. "
                "No value was saved, and nothing found was used, tested or validated.", ""]
    out += ["## Counts", ""]
    ex = any(t.get("exposed_then") for t in T.values())
    out += ["| Set | " + " | ".join(ORDER) + " | Total |" + (" Exposed then (not counted) |" if ex else ""),
            "|---|" + "---|" * (len(ORDER) + 1 + ex)]
    for s, t in T.items():
        out.append(f"| {cell(t['title'])} | " + " | ".join(str(t[c]) for c in ORDER) + f" | {t['total']} |"
                   + (f" {t['exposed_then']} |" if ex else ""))
    out.append("")
    for c in ORDER:
        mine = sorted((r for r in rows if r["class"] == c), key=lambda r: r["label"].lower())
        out += [f"## {c} ({len(mine)})", ""]
        if not mine:
            out += ["None.", ""]
            continue
        assets = [r for r in mine if r["kind"] == "asset"]
        codes = [r for r in mine if r["kind"] == "code"]
        inds = [r for r in mine if r["kind"] == "indicator"]
        ids = [r for r in mine if r["kind"] == "identity"]
        cts = [r for r in mine if r["kind"] == "clear-text"]
        if assets:
            out += ["| Asset | Id | Inventory | Version | Last seen | Power | Service | Why |", "|---|---|---|---|---|---|---|---|"]
            for r in assets:
                it = items[r["id"]]
                out.append("| " + " | ".join(cell(x) for x in (
                    r["label"], r["id"], check_cell(it.get("inventory"), "record"),
                    check_cell(it.get("version"), "value", "how"), check_cell(it.get("seen"), "last_seen"),
                    check_cell(it.get("power"), "state"), check_cell(it.get("service"), "kind", "state", "at", "detail"),
                    "; ".join(r["why"]))) + " |")
            out.append("")
        if codes:
            out += ["| Code | Repository | Lockfile | Why |", "|---|---|---|---|"]
            for r in codes:
                it = items[r["id"]]
                out.append("| " + " | ".join(cell(x) for x in (
                    r["label"], check_cell(it.get("inventory"), "record"), check_cell(it.get("version"), "value", "ref"),
                    "; ".join(r["why"]))) + " |")
            out.append("")
        if ids:
            out += ["| Identity | Id | Type | Directory | Tie to the threat | State | Exposed then | Why |",
                    "|---|---|---|---|---|---|---|---|"]
            for r in ids:
                it = items[r["id"]]
                out.append("| " + " | ".join(cell(x) for x in (
                    r["label"], r["id"], it.get("type") or "", check_cell(it.get("inventory"), "record"),
                    check_cell(it.get("tie"), "value", "how"), check_cell(it.get("state"), "state", "detail"),
                    check_cell(it["exposed_then"], "at", "detail") if it.get("exposed_then") else "",
                    "; ".join(r["why"]))) + " |")
            out.append("")
        if cts:  # no object id here: object ids go in the appendix only
            out += ["| Clear-text | Place | Element | Rule | Length | Entropy | Found | Still there | Why |",
                    "|---|---|---|---|---|---|---|---|---|"]
            for r in cts:
                it = items[r["id"]]
                out.append("| " + " | ".join(cell(x) for x in (
                    r["label"], it.get("place"), it.get("path"), it.get("rule"),
                    "n/a" if it.get("length") is None else it.get("length"), it.get("entropy_band") or "n/a",
                    check_cell(it.get("location")), check_cell(it.get("present"), "state"), "; ".join(r["why"]))) + " |")
            out.append("")
        if inds:
            out += ["| Indicator | Connection | Destination | Why |", "|---|---|---|---|"]
            for r in inds:
                it = items[r["id"]]
                out.append("| " + " | ".join(cell(x) for x in (
                    r["label"], check_cell(it.get("connection"), "state", "at", "detail"),
                    check_cell(it.get("destination"), "state", "from"), "; ".join(r["why"]))) + " |")
            out.append("")
    na = [r for r in rows if r["class"] == NA]
    if na:
        out += ["## What closes each NOT ASSESSED", ""]
        need = {}
        for r in na:
            for c in r["closes"]:
                need.setdefault(c, []).append(r["label"])
        out += [f"- {c}: {len(v)} ({', '.join(sorted(v)[:12])}{', ...' if len(v) > 12 else ''})" for c, v in sorted(need.items())]
        out.append("")
    out += ["## What this does not claim", "",
            "- CONFIRMED is the state at the read time. An item can change after it.",
            "- LISTED, NOT CONFIRMED is not safe: it is in an inventory, and was not shown live and running.",
            "- NOT ASSESSED is not absent: a check could not be read, and the row says what closes it.",
            "- NOT IN SCOPE is what the evidence showed at the read time (powered off, decommissioned, a version that is not "
            "affected, a destination parked, sinkholed or expired, a credential expired or revoked), not a promise that it "
            "stays so.",
            "- Exposed then is what happened inside the window (a credential in the leaked data, say). It is stated, never "
            "counted as live: a credential exposed then and revoked since is NOT IN SCOPE now.", ""]
    if any(r["kind"] == "clear-text" for r in rows):
        out[-1:] = ["- Readable in clear text is where a credential sits as plain text at the read, not that anyone took it "
                    "or used it. Whether it still works was not tested.", ""]
    return "\n".join(out)


def main():
    project = sys.argv[1]
    md, cj = os.path.join(project, "scope.md"), os.path.join(project, "data", "derived", "scope-classified.json")
    for f in (md, cj):  # whatever happens below, an earlier run's result is not left looking like this one's
        if os.path.exists(f):
            os.remove(f)
    L, rows, bad = run(project)
    if bad:
        print("in_scope: the ledger does not hold (references/in-scope.md):\n  " + "\n  ".join(bad))
        sys.exit(1)
    T = tally(L, rows)
    json.dump({"as_of": L["as_of"], "window": L["window"], "last_seen_days": L.get("last_seen_days", DAYS), "sets": T,
               "items": rows}, open(cj, "w", encoding="utf-8"), indent=1, ensure_ascii=False)
    open(md, "w", encoding="utf-8").write(render(L, rows, T))
    n = {c: sum(1 for r in rows if r["class"] == c) for c in ORDER}
    print("in_scope: " + ", ".join(f"{c} {v}" for c, v in n.items()) + f" of {len(rows)} items; wrote scope.md")


if __name__ == "__main__":
    main()
