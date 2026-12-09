"""Fail if a third-party risk assessment claims more than its evidence.

  python3 -I check_tpra.py <project dir>

Reads data/derived/tpra.json, which tpra_build.py writes (references/tpra.md).
Rule 1: the assessment names the vendor, its domains and a snapshot date. The environment is "found" (each place
        the vendor is used points at evidence), "not found" (the search is in evidence) or "not checked" (it says
        why). Every lead the owner gave is listed, archived or said to have failed.
Rule 2: an incident is "confirmed" only with a primary source in evidence (the vendor, a regulator, a breach
        notice). Otherwise it is "reported", with at least one archived source. Every incident is a finding under
        Incident history: none is left out.
Rule 3: all seven areas are there, once each, and the AI area unless the AI part was skipped (--no-ai), and nothing
        else. Every finding points at evidence. A finding about the organisation's own exposure needs the vendor found
        in the environment and evidence from the tenant, AWS or code.
Rule 4: "high" rests on a confirmed incident or on an exposure of the organisation's own; a reported incident
        alone never makes an area high. "medium" and "low" rest on at least one finding. "high" and "medium" carry
        a condition that would lower them. "not assessed" says why, who closes it, and asks the vendor a question.
Rule 5: the re-check date is after the snapshot and names what would bring it forward.
Rule 6: tpra.md, vendor-questions.md and conditions.md are exactly what tpra_build.py writes from these files.
Rule 7: the head says whether the solution uses AI (references/tpra-ai.md): "involved" (the evidence that shows it),
        "declared" (the owner said so with --ai), "not found" (the public material read is in evidence), "not
        checked" (why) or "skipped" (--no-ai). When it is involved or declared, every AI criterion has one answer and
        there is no other: "settled" with a finding in evidence, or "not settled" with why (its question goes to the
        vendor). An answer from the owner's own statement is allowed only where the criterion says so, from a file
        under data/raw/owner. With no settled answer the AI area is "not assessed"; with a settled concern it is not
        "low". With AI not found or not checked the AI area is "not assessed" and there are no answers; with --no-ai
        there is neither.
"""
import datetime as dt
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import tpra_build  # noqa: E402

OWN = ("data/raw/tenant", "data/raw/aws", "data/raw/code")
KINDS = ("incident", "exposure", "document", "lookup")
AI_KINDS = ("exposure", "document", "lookup", "owner")


def evidence(root, rel, under=("data/raw", "data/curated")):
    """The file exists, is not empty, and really is inside one of this project's evidence folders."""
    if not isinstance(rel, str) or not rel or os.path.isabs(rel):
        return False
    real = os.path.realpath(os.path.join(root, rel))
    inside = any(real.startswith(os.path.realpath(os.path.join(root, u)) + os.sep) for u in under)
    return inside and os.path.isfile(real) and os.path.getsize(real) > 0


def day(s):
    try:
        return dt.date.fromisoformat(s)
    except (TypeError, ValueError):
        return None


def ai_rules(root, t, found, out):
    """Rule 7. Returns (AI found in the solution, the settled answers, whether any settled answer is a concern)."""
    ai, cat = t.get("ai") or {}, tpra_build.catalog()
    st, answers = ai.get("status"), t.get("ai_answers") or []
    crit = {c["key"]: c for c in cat["criteria"]}
    if st not in tpra_build.AI_STATUS:
        out.append("tpra-head.json must say whether the solution uses AI: ai.status is one of " + ", ".join(tpra_build.AI_STATUS)
                   + " (references/tpra-ai.md)")
        return False, [], False
    if st == "involved" and not (ai.get("evidence") and all(evidence(root, e) for e in ai["evidence"])):
        out.append("ai 'involved': the evidence that shows AI in the solution must be in evidence")
    if st == "declared" and ai.get("by") != "--ai":
        out.append("ai 'declared': only the owner declares it, with --ai (ai.by is \"--ai\")")
    if st == "not found" and not (ai.get("evidence") and all(evidence(root, e) for e in ai["evidence"])):
        out.append("ai 'not found': the public material that was read must be in evidence (a failed search is 'not checked')")
    if st == "not checked" and not ai.get("reason"):
        out.append("ai 'not checked' must say why")
    if st == "skipped" and ai.get("flag") != "--no-ai":
        out.append("ai 'skipped' is only for --no-ai (ai.flag is \"--no-ai\")")
    if st not in ("involved", "declared"):
        if answers:
            out.append(f"ai '{st}': there are no AI answers to give; remove data/derived/tpra/ai/")
        return False, [], False
    keys = [x.get("criterion") for x in answers]
    missing = [k for k in crit if k not in keys]
    if missing:
        out.append("every AI criterion needs one answer; missing: " + ", ".join(missing))
    extra = [k for k in keys if k not in crit]
    if extra:
        out.append("an AI answer names no criterion of the skill's list: " + ", ".join(map(str, extra)))
    settled, concern = [], False
    for x in answers:
        k = x.get("criterion")
        if x.get("answer") == "settled":
            kind = x.get("kind")
            if kind not in AI_KINDS or not x.get("text"):
                out.append(f"AI {k}: a settled answer needs text and a kind from {', '.join(AI_KINDS)}")
                continue
            if kind == "exposure" and not (found and evidence(root, x.get("evidence"), OWN)):
                out.append(f"AI {k}: an exposure of the organisation's own needs the vendor found in the environment and evidence from the tenant, AWS or code")
                continue
            if kind == "owner" and not ((crit.get(k) or {}).get("owner_may_answer") and evidence(root, x.get("evidence"), ("data/raw/owner",))):
                out.append(f"AI {k}: the owner's own statement settles only what the organisation decides itself, from a file under data/raw/owner")
                continue
            if kind in ("document", "lookup") and not evidence(root, x.get("evidence")):
                out.append(f"AI {k}: a settled answer's evidence is not a non-empty file under data/raw or data/curated")
                continue
            if "concern" in x and not isinstance(x["concern"], bool):
                out.append(f"AI {k}: concern is true or false")
            settled.append(x)
            concern = concern or x.get("concern") is True
        elif x.get("answer") == "not settled":
            if not x.get("reason"):
                out.append(f"AI {k}: 'not settled' must say why public evidence did not settle it")
        else:
            out.append(f"AI {k}: answer must be 'settled' or 'not settled'")
    return True, settled, concern


def problems(root, t):
    out, env = [], t.get("environment") or {}
    # Rule 1
    if not t.get("vendor") or not t.get("domains") or not day(t.get("snapshot")):
        out.append("the head must name the vendor, its domains and a snapshot date (YYYY-MM-DD)")
    found = env.get("status") == "found"
    if found:
        if not t.get("instances") or not all(evidence(root, i.get("evidence"), OWN) and i.get("name") for i in t["instances"]):
            out.append("environment 'found': every place the vendor is used needs a name and evidence from the tenant, AWS or code")
    elif env.get("status") == "not found":
        if not env.get("evidence") or not all(evidence(root, e, OWN) for e in env["evidence"]):
            out.append("environment 'not found': the search that found nothing must be in evidence (a failed search is 'not checked')")
    elif env.get("status") != "not checked" or not env.get("reason"):
        out.append("environment status must be 'found', 'not found' or 'not checked' with a reason")
    if not found and t.get("instances"):
        out.append("instances are listed but the environment status is not 'found'")
    for lead in t.get("leads") or []:
        if not lead.get("url") or not (evidence(root, lead.get("archived")) or lead.get("failed")):
            out.append(f"lead {lead.get('url')!r} is neither archived in evidence nor said to have failed")
    # Rule 2
    incidents = {}
    for i in t.get("incidents") or []:
        iid = i.get("id")
        incidents[iid] = i
        if not all(i.get(k) for k in ("title", "date", "summary")):
            out.append(f"{iid}: an incident needs a title, a date and a summary")
        if i.get("status") == "confirmed":
            if not evidence(root, i.get("primary")):
                out.append(f"{iid}: 'confirmed' needs a primary source in evidence (the vendor, a regulator or a breach notice)")
        elif i.get("status") == "reported":
            if i.get("primary"):
                out.append(f"{iid}: a 'reported' incident has no primary source; with one it is 'confirmed'")
            if not i.get("sources"):
                out.append(f"{iid}: 'reported' needs at least one archived source")
        else:
            out.append(f"{iid}: status must be 'confirmed' or 'reported'")
        if not all(evidence(root, s) for s in i.get("sources") or []):
            out.append(f"{iid}: a source is not a non-empty file under data/raw or data/curated")
    # Rule 3
    areas = [a.get("area") for a in t.get("areas") or []]
    want = tpra_build.required_areas(t)
    if sorted(areas) != sorted(want):
        out.append("the areas must be exactly these, once each: " + ", ".join(want))
    used = set()
    ai_found, settled, concern = ai_rules(root, t, found, out)
    for a in t.get("areas") or []:
        name, findings, rating = a.get("area"), a.get("findings") or [], a.get("rating")
        strong = False
        if name == tpra_build.AI_AREA:  # the settled AI answers are this area's findings too
            findings = findings + [{"kind": "ai answer", "text": x.get("text")} for x in settled]
            strong = any(x.get("kind") == "exposure" and x.get("concern") is True for x in settled)
            if not settled and rating != "not assessed":
                out.append(f"{name}: with no AI criterion settled by evidence (or no AI found), the AI area is 'not assessed'")
            if concern and rating == "low":
                out.append(f"{name}: a settled AI answer is a concern, so the AI area cannot be 'low'")
        for f in findings:
            kind = f.get("kind")
            if kind == "ai answer":
                continue  # checked by ai_rules()
            if kind not in KINDS or not f.get("text"):
                out.append(f"{name}: a finding needs text and a kind from {', '.join(KINDS)}")
            elif kind == "incident":
                if f.get("incident") not in incidents:
                    out.append(f"{name}: a finding names an incident that is not in the assessment: {f.get('incident')!r}")
                elif name == "incident-history":
                    used.add(f["incident"])
                strong = strong or (incidents.get(f.get("incident")) or {}).get("status") == "confirmed"
            elif kind == "exposure":
                if not found or not evidence(root, f.get("evidence"), OWN):
                    out.append(f"{name}: an exposure of the organisation's own needs the vendor found in the environment and evidence from the tenant, AWS or code")
                else:
                    strong = True
            elif not evidence(root, f.get("evidence")):
                out.append(f"{name}: a finding's evidence is not a non-empty file under data/raw or data/curated")
        # Rule 4
        asks = a.get("questions")
        if name == tpra_build.AI_AREA:  # the screening question, or each criterion not settled, goes to the vendor too
            asks = asks or tpra_build.ai_status(t) in ("not found", "not checked") or any(
                x.get("answer") == "not settled" for x in t.get("ai_answers") or [])
        if rating == "not assessed":
            if not (a.get("reason") and a.get("closes") and asks):
                out.append(f"{name}: 'not assessed' must say why, who closes it, and ask the vendor at least one question")
        elif rating in ("high", "medium", "low"):
            if not a.get("basis") or not findings:
                out.append(f"{name}: '{rating}' needs a basis and at least one finding")
            if rating == "high" and not strong:
                out.append(f"{name}: 'high' needs a confirmed incident or an exposure of the organisation's own; a reported incident alone is not enough")
            if rating != "low" and not a.get("conditions"):
                out.append(f"{name}: '{rating}' needs at least one condition that would lower it")
        else:
            out.append(f"{name}: rating must be high, medium, low or not assessed")
        for c in a.get("conditions") or []:
            if c.get("kind") not in ("contract", "setting") or not c.get("text"):
                out.append(f"{name}: a condition needs text and a kind, 'contract' or 'setting'")
    for iid in incidents:
        if iid not in used:
            out.append(f"{iid}: every incident must be a finding under incident-history; this one is left out")
    # Rule 5
    re_ = t.get("recheck") or {}
    if not day(re_.get("date")) or not day(t.get("snapshot")) or day(re_["date"]) <= day(t["snapshot"]) or not re_.get("triggers"):
        out.append("the re-check needs a date after the snapshot and at least one trigger that would bring it forward")
    # Rule 6
    refs = tpra_build.refs_build.compute(root)
    for name, text in tpra_build.render(t, tpra_build.refs_build.render(refs) if refs else None, root).items():
        path = os.path.join(root, name)
        if not os.path.isfile(path) or open(path, encoding="utf-8").read() != text:
            out.append(f"{name} is not what tpra_build.py writes from these files: run tpra_build.py, never edit it by hand")
    return out


if __name__ == "__main__":
    root = sys.argv[1]
    with open(os.path.join(root, "data", "derived", "tpra.json"), encoding="utf-8") as f:
        found = problems(root, json.load(f))
    for p in found:
        print("FAIL:", p)
    print("check_tpra: OK" if not found else f"check_tpra: {len(found)} problems")
    sys.exit(1 if found else 0)
