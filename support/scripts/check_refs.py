"""Fail if a report does not define its own identifiers or misstates a framework.

  python3 -I check_refs.py <project dir>

Reads data/derived/references.json, which refs_build.py writes (references/frameworks.md). It fails when:
Rule 1: references-head.json or references.json is missing, or references.json is not what the derived data gives.
Rule 2: an id scheme the run made up has no stated meaning; its prefix is one a published scheme uses; a threat
        model's ids do not all use the model's prefix, or that prefix is not 2 to 4 capital letters.
Rule 3: a published id scheme that has versions is cited with none.
Rule 4: there is no framework row; a row's relation is not one of the four; a row lacks its text, or its limits
        when it is same shape or comparable; its source is missing or not under data/raw/ or data/curated/ (a
        source that could not be archived says so as "not_assessed"); a cited line does not exist; a quote is
        not on the cited lines word for word (only white space is normalised: a straight apostrophe against a
        curly one is a failure).
Rule 5: technical.md, threat-model.md or tpra.md lacks the generated Identifiers and Frameworks text, or any
        document that names one of the run's own ids lacks the line that defines it.
Rule 6: the briefing lacks the generated line that says the method is the skill's own and points to the
        companion's Frameworks section.
Rule 7: wording. Outside the generated text, a line that names a framework that is not "used" says it was used,
        followed, applied, drawn on, complied with, aligned to, or that the work is based on it. The briefing says "three
        angles" when the model listed threats in more than three rounds.
Each failure prints as "FAIL <reason>"; any failure exits 1.
"""
import glob
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import refs_build  # noqa: E402

BLOCK_DOCS = ("technical.md", "threat-model.md", "tpra.md")
CLAIMS = r"\b(based on|compl(?:y|ies|ied|iant) with|follow(?:s|ed|ing)?|draw(?:s|n|ing)? on|drew on|appl(?:y|ies|ied)|align(?:s|ed)? (?:to|with)|(?<!not )(?<!never )used)\b"


def inside(root, rel):
    if not isinstance(rel, str) or not rel or os.path.isabs(rel):
        return None
    real = os.path.realpath(os.path.join(root, rel))
    ok = any(real.startswith(os.path.realpath(os.path.join(root, u)) + os.sep) for u in ("data/raw", "data/curated"))
    return real if ok and os.path.isfile(real) and os.path.getsize(real) > 0 else None


def squash(s):
    return " ".join(str(s).split())


def problems(root):
    root = os.path.realpath(root)
    if refs_build.read(root, "data/derived/references-head.json") is None:
        return ["data/derived/references-head.json is missing. Add it (references/frameworks.md): \"method\" (the reference file the "
                "run followed), \"frameworks\" (one row per published framework the report relates to, each with its relation and "
                "archived source), \"published_versions\" and, for any id prefix of the run's own, \"prefixes\". Then run the build again."]
    want, have = refs_build.compute(root), refs_build.read(root, "data/derived/references.json")
    if have is None:
        return ["data/derived/references.json is missing: run refs_build.py (build.sh does)"]
    out = []
    if have != want:
        out.append("data/derived/references.json is not what the derived data and references-head.json give: run refs_build.py")
    refs, texts = want, refs_build.render(want)
    # Rule 2
    for i in refs["identifiers"]:
        if not i.get("stands_for"):
            out.append(f"the {i['kind']} ids {i['first']} to {i['last']} use the prefix '{i['prefix']}' with no meaning given: add it under \"prefixes\" in references-head.json")
        if i["prefix"].upper() in refs_build.PUBLISHED_PREFIXES:
            out.append(f"the {i['kind']} ids use the prefix '{i['prefix']}', which a published scheme already uses: choose another")
    model, head = refs_build.read(root, "data/derived/model.json"), refs_build.read(root, "data/derived/model-head.json") or {}
    if model and model.get("threats"):
        prefix = head.get("id_prefix") or "TM"
        if not re.fullmatch(r"[A-Z]{2,4}", prefix) or (head.get("id_prefix") and not head.get("id_prefix_meaning")):
            out.append(f"the threat id prefix {prefix!r} must be 2 to 4 capital letters, with its meaning in model-head.json (id_prefix_meaning)")
        if not all(re.fullmatch(re.escape(prefix) + r"[-_]?\d+", str(t.get("id"))) for t in model["threats"]):
            out.append(f"every threat id must be the model's prefix '{prefix}' and a number (id_prefix in model-head.json; the default is TM)")
    # Rule 3
    needs = {name for name, _, versioned in refs_build.SCHEMES if versioned}
    for p in refs["published_ids"]:
        if p["scheme"] in needs and not p.get("version"):
            out.append(f"{p['scheme']} ids are cited with no version: add it under \"published_versions\" in references-head.json")
    # Rule 4
    if not refs.get("method"):
        out.append("references-head.json does not name the method (the skill's own reference file the run followed)")
    if not refs["frameworks"]:
        out.append("no framework row: list each published framework the report relates to, with its relation (references/frameworks.md)")
    for f in refs["frameworks"]:
        name = f.get("name") or "(no name)"
        if f.get("relation") not in refs_build.RELATIONS:
            out.append(f"framework {name}: relation must be one of {', '.join(refs_build.RELATIONS)}")
        if not f.get("name") or not f.get("in_this_report"):
            out.append(f"framework {name}: needs its name and what it is in this report")
        if f.get("relation") in ("same_shape", "comparable") and not f.get("limits"):
            out.append(f"framework {name}: a same shape or comparable row states its limits")
        if not f.get("source"):
            if not f.get("not_assessed"):
                out.append(f"framework {name}: no source; a source that could not be archived says why under \"not_assessed\"")
            continue
        path = inside(root, f["source"])
        if not path:
            out.append(f"framework {name}: the source {f['source']!r} is missing, empty, or not under data/raw/ or data/curated/")
            continue
        with open(path, encoding="utf-8", errors="replace") as fh:
            text = fh.read().split("\n")  # as grep -n and an editor count: splitlines() also breaks on a PDF's page breaks
        cited = f.get("lines") or []
        if not cited or not all(isinstance(n, int) and 1 <= n <= len(text) for n in cited):
            out.append(f"framework {name}: a cited line does not exist in {f['source']} ({len(text)} lines)")
        elif f.get("quote") and squash(f["quote"]) not in squash(" ".join(text[n - 1] for n in cited)):
            out.append(f"framework {name}: the quote is not on the cited lines of {f['source']} word for word")
    # Rules 5 to 7
    docs = {}
    for path in sorted(glob.glob(os.path.join(root, "*.md"))):
        if os.path.basename(path) != "README.md":
            with open(path, encoding="utf-8") as fh:
                docs[os.path.basename(path)] = fh.read()
    for name, text in docs.items():
        if name in BLOCK_DOCS and texts["block"] not in text:
            out.append(f"{name} lacks the Identifiers and Frameworks text, or it differs from the derived data: run the build, never edit it by hand")
        for i, line in zip(refs["identifiers"], texts["id_lines"]):
            if re.search(rf"\b{re.escape(i['prefix'])}[-_]?\d+\b", text) and line not in text:
                out.append(f"{name} names {i['kind']} ids ({i['first']}…) and does not define them: it needs this line, on its own: {line}")
    brief = docs.get("briefing.md")
    if brief is not None:
        if texts["bullet"] not in brief:
            out.append(f"briefing.md lacks this line under 'What we are not claiming': {texts['bullet']}")
        if model and len(model.get("rounds") or []) > 3 and re.search(r"\bthree angles\b", brief, re.I):
            out.append(f"briefing.md says 'three angles', but the model listed threats in {len(model['rounds'])} rounds")
    unused = [f["name"] for f in refs["frameworks"] if f.get("name") and f.get("relation") in ("same_shape", "comparable", "not_used")]
    for name, text in docs.items():
        body = re.sub(re.escape(refs_build.START) + r".*?" + re.escape(refs_build.END), "", text, flags=re.S)
        for n, line in enumerate(body.splitlines(), 1):
            if line.strip() == texts["bullet"].strip():
                continue
            for fw in unused:
                claim = re.search(CLAIMS, line, re.I)
                if fw.lower() in line.lower() and claim:
                    out.append(f"{name}: a line names {fw}, which is not a 'used' framework, and says '{claim.group(0)}': say 'works like' or 'lines up with', and its limits")
    return out


if __name__ == "__main__":
    found = problems(sys.argv[1])
    for p in found:
        print("FAIL", p)
    if found:
        sys.exit(1)
    print("check_refs: OK")
