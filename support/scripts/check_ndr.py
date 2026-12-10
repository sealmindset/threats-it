#!/usr/bin/env python3
"""Network detection (ExtraHop): hold ndr.md and ndr-brief.md to their evidence.

  python3 -I check_ndr.py <project>

Rule 1: ndr.md and ndr-brief.md are exactly what ndr_build.py writes from the files as they stand now; a hand edit, or
        evidence that changed after the build, fails.
Rule 2: one set of figures: every number and date in ndr-brief.md is in ndr.md.
Rule 3: ndr-brief.md names its companion, ndr.md.
Rule 4: no user name and no device name from the saved reads is printed in either document (a device name can carry a
        person's name); ExtraHop shows them under the ids.
Rule 5: no local reference (check_local.py's rules) in either document.
Exit 0 when every rule holds, 1 with each failure listed. The build runs it after ndr_build.py.
"""
import glob, json, os, re, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import ndr_build as B  # noqa: E402
import check_local as L  # noqa: E402

NUM = re.compile(r"(?<![\w.])\d[\d,]*(?:\.\d+)?(?![\w])")


def figures(text):
    body = re.sub(r"\A---\n.*?\n---\n", "", text, flags=re.S)
    return {m.group(0).replace(",", "").rstrip(".") for m in NUM.finditer(body)}


def names(raw):
    """User and device names in the saved reads."""
    out = set()
    for p in glob.glob(os.path.join(raw, "extrahop_*.json")) + glob.glob(os.path.join(raw, "revealx360_*.json")):
        with open(p, encoding="utf-8") as f:
            r = json.load(f)
        stack = [r.get("result")]
        while stack:
            x = stack.pop()
            if isinstance(x, dict):
                for k, v in x.items():
                    if k in ("username", "hostname", "display_name", "default_name", "custom_name", "dns_name", "dhcp_name",
                             "netbios_name", "cdp_name") and isinstance(v, str) and len(v) > 3:
                        out.add(v)
                    else:
                        stack.append(v)
            elif isinstance(x, list):
                stack.extend(x)
    return out


def problems(root):
    fail = []
    f, why = B.assemble(root)
    if why:
        return [f"ndr_build.py cannot assemble the documents: {w}" for w in why]
    docs = {}
    for name, want in (("ndr.md", B.render(f)), ("ndr-brief.md", B.render_brief(f))):
        p = os.path.join(root, name)
        if not os.path.isfile(p):
            fail.append(f"{name} is missing: run ndr_build.py")
            continue
        docs[name] = open(p, encoding="utf-8").read()
        if docs[name] != want:
            fail.append(f"{name} is not what ndr_build.py writes from the evidence as it stands (a hand edit, or evidence changed after the build)")
    if len(docs) < 2:
        return fail
    tech = figures(docs["ndr.md"]) | {x.replace(",", "") for x in re.findall(r"\d[\d,]*", docs["ndr.md"])}
    for x in sorted(figures(docs["ndr-brief.md"]) - tech):
        fail.append(f"ndr-brief.md figure '{x}' is not in ndr.md")
    if "ndr.md" not in re.sub(r"\A---\n.*?\n---\n", "", docs["ndr-brief.md"], flags=re.S):
        fail.append("ndr-brief.md does not name its companion, ndr.md")
    raw = B.raw_dir(root, B.read_json(os.path.join(root, "data", "derived", "ndr-head.json")))
    for nm in sorted(names(raw)) if raw else []:
        for d, text in docs.items():
            if re.search(r"(?<![\w.-])" + re.escape(nm) + r"(?![\w-])", text, re.I):
                fail.append(f"{d} prints a user or device name from the saved reads ({nm[:3]}…): leave it to ExtraHop, under the id")
    for d, hs in L.check(root, list(docs)).items():
        fail += [f"{d} line {n}: {what}" for n, what in hs]
    return fail


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: check_ndr.py <project>")
    fail = problems(sys.argv[1])
    if fail:
        print("NDR CHECK FAILED")
        for x in fail:
            print("  -", x)
        sys.exit(1)
    print("ndr check passed: ndr.md and ndr-brief.md are the script's, one set of figures, no names, no local references")


if __name__ == "__main__":
    main()
