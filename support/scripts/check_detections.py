#!/usr/bin/env python3
"""Detection drafts: hold them to the rules (references/detections.md, "What check_detections.py refuses").

  python3 -I check_detections.py <project>

Exit 0 when every rule holds, 1 with each failure listed. Run after detection_build.py and ir_build.py; the build runs
it. A draft is a proposal for the security operations team: NOT TESTED, never deployed by the skill, keyed on
behaviour.
"""
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import detection_build as B  # noqa: E402
import check_ir as CI  # noqa: E402  (grey words)

TECH = re.compile(r"T\d{4}(?:\.\d{3})?")
# A draft is never called live, deployed or switched on: it was run nowhere, and the skill changes no rule
CLAIM = re.compile(r"\b(live|deployed|deploy(?:ing|ment)|enabled|switched on|turned on|in production|activated|tested|validated)\b", re.I)
IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
HASH = re.compile(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{64}|[0-9A-Fa-f]{40}|[0-9A-Fa-f]{32})(?![0-9A-Fa-f])")
WORDY = ("behaviour", "title", "notes")


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: check_detections.py <project>")
    root = sys.argv[1]
    doc, problems = B.assemble(root)
    fail = list(problems)
    if doc is None:
        print("DETECTION CHECK FAILED")
        for f in fail:
            print("  -", f)
        sys.exit(1)
    stages = {B.key(s.get("chain"), s.get("stage")): s for s in doc["stages"]}

    # 1. Every stage no live rule covers has a draft
    for s in doc["stages"]:
        for k in ("chain", "stage", "technique", "state"):
            if s.get(k) in (None, ""):
                fail.append(f"stage {s.get('chain')!r} {s.get('stage')!r}: no {k}")
        if str(s.get("state") or "").lower() in B.NEEDS_DRAFT and not s["drafts"]:
            fail.append(f"{s.get('chain')}, stage {s.get('stage')}: its standing detection is {s.get('state')}, and it has no "
                        "draft (data/derived/detections/<id>.json)")

    seen = {}
    indicators = {str(x).lower() for x in doc["head"].get("indicators") or [] if str(x).strip()}
    for d in doc["drafts"]:
        w = f"draft {d.get('id')!r} ({d['file']})"
        if not d.get("id") or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]*", str(d["id"])):
            fail.append(f"{w}: needs an id of letters, digits and hyphens")
        elif d["id"] in seen:
            fail.append(f"{w}: the same id as {seen[d['id']]}")
        seen[d.get("id")] = d["file"]
        # 2. The label, word for word
        if "NOT TESTED" not in str(d.get("label") or ""):
            fail.append(f"{w}: no NOT TESTED label: every draft carries \"{B.LABEL}\"")
        elif d.get("label") != B.LABEL:
            fail.append(f"{w}: the label is \"{B.LABEL}\", word for word (got {d.get('label')!r})")
        # 3. Never called live, deployed or tested
        for k in WORDY:
            if CI.grey(d.get(k)):
                fail.append(f"{w}: grey word {CI.grey(d.get(k))!r} in {k}")
            m = CLAIM.search(str(d.get(k) or ""))
            if m:
                fail.append(f"{w}: {k} calls it {m.group(0)!r}: a draft is {B.LABEL}, and the skill changes no rule")
        # 4. Tied to a stage, with what the reader needs
        if B.key(d.get("chain"), d.get("stage")) not in stages:
            fail.append(f"{w}: chain {d.get('chain')!r} stage {d.get('stage')!r} is not a stage in detections-head.json")
        for k in ("behaviour", "table", "query", "technique"):
            if not str(d.get(k) or "").strip():
                fail.append(f"{w}: no {k}")
        if d.get("technique") and not TECH.fullmatch(str(d["technique"])):
            fail.append(f"{w}: technique {d.get('technique')!r} is not an ATT&CK id (T1234 or T1234.567)")
        q = str(d.get("query") or "")
        if d.get("table") and q and not re.search(r"(?<![\w])" + re.escape(str(d["table"])) + r"(?![\w])", q):
            fail.append(f"{w}: the query does not read its table {d.get('table')!r}")
        # 5. Keyed on behaviour, never on an indicator: indicator hunts are hunt.py's, and an indicator changes first
        hit = IPV4.search(q) or HASH.search(q)
        if hit:
            fail.append(f"{w}: the query is keyed on an indicator ({hit.group(0)[:16]}…): key it on the behaviour")
        for i in indicators:
            if i and i in q.lower():
                fail.append(f"{w}: the query names the run's indicator {i[:24]!r}: key it on the behaviour")
        # 6. A table nobody collects needs the log source to turn on first
        if d["collected"] != "yes" and not str(d.get("log_source") or "").strip():
            fail.append(f"{w}: {d.get('table')} is {'not collected' if d['collected'] == 'no' else 'not known to be collected'} "
                        "in any workspace read: name the log source to turn on first (log_source)")

    # 7. The section is the builder's
    tech_p = os.path.join(root, "technical.md")
    tech = open(tech_p, encoding="utf-8").read() if os.path.isfile(tech_p) else ""
    block = B.render_block(doc)
    if not tech:
        fail.append("technical.md is missing")
    elif block not in tech:
        fail.append(f"technical.md's section \"{B.SECTION}\" is not what detection_build.py writes: run the build, never edit it")
    else:
        rest = tech.replace(block, "")
        for line in rest.splitlines():
            if B.LABEL in line or "detection draft" in line.lower():
                m = CLAIM.search(line.replace(B.LABEL, ""))
                if m and "not " + m.group(0).lower() not in line.lower():
                    fail.append(f"technical.md calls a detection draft {m.group(0)!r} outside its section: {line.strip()[:120]}")

    # 8. Q15 is fed: its act names the drafts
    if doc["drafts"]:
        ir_p = os.path.join(root, "data", "derived", "ir.json")
        if os.path.isfile(ir_p):
            ir = json.load(open(ir_p, encoding="utf-8"))
            q15 = next((q for q in ir.get("questions") or [] if q.get("key") == "detect-repeat"), None)
            acts = [a.get("act") or "" for a in (q15 or {}).get("answers") or []]
            if q15 and acts and not any(B.SECTION.lower() in a.lower() for a in acts):
                fail.append(f"Q15's act does not name the drafts (\"{B.SECTION}\"): leave act out and ir_build.py writes it, "
                            "or name the section in it")

    if fail:
        print("DETECTION CHECK FAILED")
        for f in fail:
            print("  -", f)
        sys.exit(1)
    print(f"detection check passed: {len(doc['drafts'])} drafts, every one {B.LABEL}; "
          f"{sum(1 for s in doc['stages'] if str(s.get('state') or '').lower() in B.NEEDS_DRAFT)} stages needing one, each with one")


if __name__ == "__main__":
    main()
