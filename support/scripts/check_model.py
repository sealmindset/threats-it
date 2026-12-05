"""Fail if a threat model claims more than its evidence.

  python3 -I check_model.py <project dir>

Reads data/derived/model.json (references/threat-model.md).
Rule 1: the model names its subject and kind; every instance of the subject found in the environment points at a
        non-empty presence evidence file under data/raw/ or data/curated/ in this project.
Rule 2: the model stopped because a round added nothing: the last round's "new" is 0 and the rounds add up to the
        number of threats. No two threats share an id or a title.
Rule 3: every card is complete, and its Risk values are from the card's own lists.
Rule 4: every ATT&CK id is in the attack_ids.py output the model names; any other technique id (ATLAS) carries its
        own archived page. An example is a quoted, archived source or it is absent ("no verified example");
        "real-world" ease of exploitation needs one.
Rule 5: every category either lists a threat or says why none applies, and every threat is in a category.
Rule 6: one verdict per instance. "susceptible": every dependency checked present, each check in evidence.
        "not susceptible": a dependency checked absent, in evidence. Anything else is "not assessed" and says why
        and who closes it. A model with no instance carries no verdict at all (a generic model).
Rule 7: threat-model.md, threats-and-verdicts.md, briefing.md and technical.md never give a threat a verdict the model does not hold, and
        never mention one without a verdict (or "generic model") on some line.
Rule 9: threats-and-verdicts.md, for a model written from model-head.json, is exactly what the model gives.
Rule 10: each belief put to the model (data/derived/beliefs/) has its belief, why and a verdict of supported, not
        supported, partly or cannot say; every card it names is in the model; any verdict but "cannot say" names a
        card; and what-the-model-revealed.md is exactly what the model gives.
Rule 8: a model with an instance, written from model-head.json, has a mitigation map (model_leverage.py): every
        mitigation of every card is in it, each "resolves" names a dependency of that card and quotes it, every
        instance and project id exists, every project has an owner role. data/derived/leverage.json, the two
        leverage sections of threat-model.md and leverage-and-coverage.md, and leverage-appendix.md, are exactly what the map and the model give.
"""
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import model_leverage  # noqa: E402
import refs_build  # noqa: E402

CATEGORIES = ("Authentication", "Authorization", "Input Validation", "Data Exposure", "Encryption",
              "Session Management", "Network Security", "Configuration", "API Security", "Dependency Security",
              "Logging/Monitoring", "Error Handling")
TEXT = ("title", "description", "tactics", "procedure", "impact", "threat_actor", "entry_point",
        "detection_response", "mitigations", "log_monitor")
RISK = {"attack_vector": ("Network", "Adjacent", "Local", "Physical"), "attack_complexity": ("Low", "High"),
        "privileges_required": ("None", "Low", "High"), "user_interaction": ("None", "Required"),
        "ease_of_exploitation": ("Low", "Moderate", "High"), "ease_basis": ("real-world", "PoC", "theoretical")}
VERDICTS = ("susceptible", "not susceptible", "not assessed")
SOURCES = ("tenant", "aws", "code")
DOCS = ("threat-model.md", "threats-and-verdicts.md", "briefing.md", "technical.md")


def evidence(root, rel, under=("data/raw", "data/curated")):
    """The file exists, is not empty, and really is inside one of this project's evidence folders."""
    if not isinstance(rel, str) or not rel or os.path.isabs(rel):
        return False
    real = os.path.realpath(os.path.join(root, rel))
    inside = any(real.startswith(os.path.realpath(os.path.join(root, u)) + os.sep) for u in under)
    return inside and os.path.isfile(real) and os.path.getsize(real) > 0


def verdict_problems(root, tid, t, v):
    """Rule 6 for one verdict of one threat."""
    deps = {d.get("id") for d in t.get("dependencies") or []}
    checks, out = v.get("checks") or [], []
    for c in checks:
        if c.get("dependency") not in deps:
            out.append(f"{tid}: a check names a dependency the card does not list: {c.get('dependency')!r}")
        if c.get("result") not in ("present", "absent"):
            out.append(f"{tid}: a check's result must be 'present' or 'absent'")
        if c.get("source") not in SOURCES:
            out.append(f"{tid}: a check's source must be one of {', '.join(SOURCES)}")
        if not evidence(root, c.get("evidence"), ("data/raw",)):
            out.append(f"{tid}: a check's evidence is not a non-empty file under data/raw")
    found = {c.get("dependency"): c.get("result") for c in checks}
    verdict = v.get("verdict")
    if verdict == "susceptible":
        if not deps or any(found.get(d) != "present" for d in deps):
            out.append(f"{tid}: 'susceptible' needs every dependency checked present; otherwise it is 'not assessed'")
    elif verdict == "not susceptible":
        if "absent" not in found.values():
            out.append(f"{tid}: 'not susceptible' needs a dependency checked absent; otherwise it is 'not assessed'")
    elif verdict == "not assessed":
        if not v.get("reason") or not v.get("closes"):
            out.append(f"{tid}: 'not assessed' must say why (reason) and who or what closes it (closes)")
    else:
        out.append(f"{tid}: verdict must be one of {', '.join(VERDICTS)}")
    return out


def check(root):
    root, fail = os.path.realpath(root), []
    with open(os.path.join(root, "data/derived/model.json"), encoding="utf-8") as f:
        doc = json.load(f)
    threats, instances = doc.get("threats") or [], doc.get("instances") or []
    if not doc.get("subject") or doc.get("kind") not in ("own system", "technology"):
        fail.append("the model needs a subject and a kind ('own system' or 'technology')")
    inst_ids = [i.get("id") for i in instances]
    for i in instances:
        if not i.get("id") or not i.get("name") or not evidence(root, i.get("presence_evidence")):
            fail.append(f"instance {i.get('id')!r}: needs an id, a name and presence evidence under data/raw or data/curated")
    rounds = doc.get("rounds") or []
    if not rounds or rounds[-1].get("new") != 0:
        fail.append("the model is finished only when its last round added no new threat (new: 0)")
    if sum(r.get("new") or 0 for r in rounds) != len(threats):
        fail.append(f"the rounds add up to {sum(r.get('new') or 0 for r in rounds)} threats, the model holds {len(threats)}")
    verified = {}
    if doc.get("attack_ids"):
        if evidence(root, doc["attack_ids"]):
            with open(os.path.join(root, doc["attack_ids"]), encoding="utf-8") as f:
                verified = json.load(f).get("techniques") or {}
        else:
            fail.append("attack_ids is not a non-empty file under data/raw or data/curated")
    seen_ids, seen_titles, held = set(), set(), {}
    for t in threats:
        tid = t.get("id") or "(no id)"
        title = re.sub(r"\W+", " ", str(t.get("title") or "")).strip().lower()
        if tid in seen_ids or title in seen_titles:
            fail.append(f"{tid}: id or title repeats another threat's; merge the two cards")
        seen_ids.add(tid)
        seen_titles.add(title)
        missing = [k for k in TEXT if not t.get(k)] + [k for k in ("techniques", "dependencies") if not t.get(k)]
        if missing:
            fail.append(f"{tid}: card is missing {', '.join(missing)}")
        risk = t.get("risk") or {}
        for k, allowed in RISK.items():
            if risk.get(k) not in allowed:
                fail.append(f"{tid}: risk.{k} must be one of {', '.join(allowed)}")
        if t.get("likelihood") not in ("High", "Medium", "Low"):
            fail.append(f"{tid}: likelihood must be High, Medium or Low")
        for tech in t.get("techniques") or []:
            if re.fullmatch(r"T\d{4}(\.\d{3})?", str(tech.get("id"))):
                if tech["id"] not in verified:
                    fail.append(f"{tid}: {tech['id']} is not in the verified ATT&CK ids (attack_ids.py)")
            elif not evidence(root, tech.get("evidence")):
                fail.append(f"{tid}: technique {tech.get('id')!r} is not an ATT&CK id and has no archived page")
        ex = t.get("example")
        if ex is not None and (not ex.get("text") or not evidence(root, ex.get("source"))):
            fail.append(f"{tid}: an example needs its text and an archived source; without one it is absent")
        if risk.get("ease_basis") == "real-world" and ex is None:
            fail.append(f"{tid}: 'real-world' ease of exploitation needs a verified example")
        for d in t.get("dependencies") or []:
            if not d.get("id") or not d.get("text"):
                fail.append(f"{tid}: every dependency needs an id and its text")
        verdicts = t.get("verdicts") or []
        if sorted(str(v.get("instance")) for v in verdicts) != sorted(str(i) for i in inst_ids):
            fail.append(f"{tid}: needs exactly one verdict per instance ({len(inst_ids)}), and none in a generic model")
        for v in verdicts:
            fail += verdict_problems(root, tid, t, v)
        held[tid] = {v.get("verdict") for v in verdicts}
    placed = set()
    cats = {c.get("category"): c for c in doc.get("categories") or []}
    for name in CATEGORIES:
        c = cats.get(name)
        if c is None or not (c.get("threats") or c.get("none_because")):
            fail.append(f"category {name!r}: list its threats or say why none applies (none_because)")
            continue
        for tid in c.get("threats") or []:
            if tid not in seen_ids:
                fail.append(f"category {name!r} lists a threat that is not in the model: {tid!r}")
            placed.add(tid)
    for tid in sorted(seen_ids - placed):
        fail.append(f"{tid}: is in no category")
    for name in DOCS:
        path = os.path.join(root, name)
        if not os.path.isfile(path):
            continue
        with open(path, encoding="utf-8") as f:
            # a generated line that defines an id range names ids without a verdict on purpose (refs_build.MARK)
            text = [ln for ln in f.read().lower().splitlines() if refs_build.MARK not in ln]
        for tid, verdicts in held.items():
            lines = [ln for ln in text if re.search(rf"\b{re.escape(tid.lower())}\b", ln)]
            said = set()
            for ln in lines:
                said |= {"not susceptible"} if "not susceptible" in ln else set()
                said |= {"susceptible"} if re.search(r"(?<!not )susceptible", ln) else set()
                said |= {"not assessed"} if "not assessed" in ln else set()
            if not verdicts:  # a generic model: "not assessed against any system" is its wording, not a verdict
                said.discard("not assessed")
            if said - verdicts:
                fail.append(f"{tid}: {name} says '{sorted(said - verdicts)[0]}', which the model does not hold for it")
            if lines and not said and not (not verdicts and any("generic model" in ln for ln in lines)):
                fail.append(f"{tid}: {name} mentions it without its verdict")
    # Rule 9: the verdict table's own document is the script's, row for row (Rule 7 alone reads a threat's verdicts
    # across all its instances, so one changed row could pass it).
    if os.path.isfile(os.path.join(root, "data/derived/model-head.json")):
        import model_build  # here, not at the top: model_build is a script that is also run on its own
        refs = refs_build.compute(root)
        want = model_build.render(root, doc, None, refs_build.render(refs) if refs else None)[model_build.VERDICTS]
        path = os.path.join(root, model_build.VERDICTS)
        if not os.path.isfile(path) or open(path, encoding="utf-8").read() != want:
            fail.append(f"{model_build.VERDICTS} is missing or is not what the model gives: run model_build.py, never edit it by hand")
        # Rule 10: beliefs put to the model
        held = model_build.beliefs(root)
        for n, b in enumerate(held, 1):
            if not b.get("belief") or not b.get("why") or b.get("verdict") not in model_build.ANSWERS:
                fail.append(f"belief {n}: needs the belief, why, and a verdict from {', '.join(model_build.ANSWERS)}")
            gone = [t for t in b.get("threats") or [] if t not in seen_ids]
            if gone:
                fail.append(f"belief {n}: rests on {', '.join(gone)}, which is not in the model")
            if b.get("verdict") in ("supported", "not supported", "partly") and not [t for t in b.get("threats") or [] if t in seen_ids]:
                fail.append(f"belief {n}: '{b.get('verdict')}' rests on no card: name the cards, or the answer is 'cannot say'")
        path = os.path.join(root, model_build.REVEALED)
        if held and (not os.path.isfile(path) or open(path, encoding="utf-8").read() != model_build.render_revealed(doc, held, refs_build.render(refs) if refs else None)):
            fail.append(f"{model_build.REVEALED} is missing or is not what the model gives: run model_build.py, never edit it by hand")
        if not held and os.path.isfile(path):
            fail.append(f"{model_build.REVEALED} is there with no belief in data/derived/beliefs/: run model_build.py")
    fail += leverage_problems(root, doc, bool(fail))
    return fail


def leverage_problems(root, doc, broken):
    """Rule 8. broken: the model already has a fault, so its figures are not worked out."""
    mapped = model_leverage.load(root)
    if mapped is None:
        if doc.get("instances") and os.path.isfile(os.path.join(root, "data/derived/model-head.json")):
            return ["no mitigation map (data/derived/mitigation-map/): a model with an instance says which projects resolve the most pairs"]
        return []
    out = [f"mitigation map: {x}" for x in model_leverage.problems(doc, *mapped)]
    if out or broken:
        return out
    lev = model_leverage.compute(doc, *mapped)
    refs = refs_build.compute(root)
    texts = model_leverage.render(doc, mapped[0], lev, refs_build.render(refs)["id_lines"] if refs else ())

    def read(rel):
        path = os.path.join(root, rel)
        return open(path, encoding="utf-8").read() if os.path.isfile(path) else ""
    if read("data/derived/leverage.json") != json.dumps(lev, indent=1, ensure_ascii=False):
        out.append("data/derived/leverage.json is not what the map and the model give: run model_build.py")
    for key, name, where in (("start", "Where to start", "threat-model.md"), ("full", "Mitigation leverage", "leverage-and-coverage.md")):
        if texts[key] not in read(where):
            out.append(f"{where}: the '{name}' section is missing or a figure in it does not match the derived data: run model_build.py, never edit it by hand")
    if read("leverage-appendix.md") != texts["appendix"]:
        out.append("leverage-appendix.md is not what the map and the model give: run model_build.py, never edit it by hand")
    return out


if __name__ == "__main__":
    problems = check(sys.argv[1])
    for line in problems:
        print("FAIL", line)
    if problems:
        sys.exit(1)
    print("check_model: OK")
