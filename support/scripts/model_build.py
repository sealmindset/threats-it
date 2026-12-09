"""Put a threat model together from its small files, and write the document from it.

  python3 -I model_build.py <project dir>

A threat model is written one small file at a time, so no single answer has to carry every card and a run that
stops loses at most the card it was writing (references/threat-model.md, section 5):
  data/derived/model-head.json     subject, kind, parts, snapshot, instances, attack_ids, rounds, categories
  data/derived/threats/<id>.json   one threat card each; the file name is the card's id
This script writes two files from them, and nothing in either is typed by hand:
  data/derived/model.json          the head plus every card, in id order: what check_model.py checks
  threat-model.md                  the header and every card in the fixed layout
  threats-and-verdicts.md          the one table of every threat with its verdict
  leverage-and-coverage.md         mitigation leverage (with a map), coverage, and what it does not show
  what-the-model-revealed.md       only when data/derived/beliefs/<n>.json exist: each belief about the subject
                                   ({belief, held_by, verdict, why, means, threats}), the model's answer, its cards
A card file that is not valid JSON, is not one card, or whose id is not its file name stops the script (exit 1)
with the file named; model.json and threat-model.md from an earlier run are removed first, so neither is left
looking like this run's result. It judges nothing: check_model.py still decides whether the model holds.

When the run has a mitigation map (data/derived/mitigation-map/, references/threat-model.md section 7), it also
writes data/derived/leverage.json, the "Where to start" section of threat-model.md, "Mitigation leverage" in leverage-and-coverage.md, and
leverage-appendix.md, all from model_leverage.py. A map that is wrong stops the script (exit 1), each fault named.
"""
import glob
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import where as W  # noqa: E402  (where a reader looks; no published document names a file of this run)
import model_leverage  # noqa: E402
import refs_build  # noqa: E402

NOT_SHOWN = ("The list of threats is reasoned, not measured: a threat nobody thought of is not on it. Likelihood is an "
             "assessment for the unprotected case. Verdicts cover only the instances found, and only what this run could "
             "read on the snapshot date. Nothing was tested: \"susceptible\" means the conditions are in place, not that an "
             "attack was proven, and \"not susceptible\" means one dependency was shown absent, not a guarantee. A generic "
             "model says nothing about any system.")
WORDS = {"susceptible": "Susceptible", "not susceptible": "Not susceptible", "not assessed": "Not assessed"}
GENERIC = "generic model, not assessed against any system"


def order(tid):
    """TM2 before TM10."""
    return [int(p) if p.isdigit() else p for p in re.split(r"(\d+)", tid)]


def load(root):
    """The model as one dict; exits 1, naming the file, on a card that cannot be used."""
    d = os.path.join(root, "data", "derived")
    with open(os.path.join(d, "model-head.json"), encoding="utf-8") as f:
        model = json.load(f)
    model["threats"] = []
    for path in sorted(glob.glob(os.path.join(d, "threats", "*.json")), key=lambda p: order(os.path.basename(p)[:-5])):
        name = os.path.relpath(path, root)
        try:
            with open(path, encoding="utf-8") as f:
                card = json.load(f)
        except ValueError as e:
            sys.exit(f"model_build: {name} is not valid JSON ({e}): write that card again")
        if not isinstance(card, dict) or card.get("id") != os.path.basename(path)[:-5]:
            sys.exit(f"model_build: {name} must hold one card whose id is its file name")
        model["threats"].append(card)
    return model


def cell(s):
    return " ".join(str(s).replace("|", "\\|").split())


def rows(threat, names):
    """One (instance, verdict word, decided by, evidence) per verdict of this card."""
    for v in threat.get("verdicts") or []:
        checks = v.get("checks") or []
        if v.get("verdict") == "not assessed":
            decided, proof = v.get("reason", ""), "closes it: " + str(v.get("closes", ""))
        else:
            decided = "; ".join(f"{c.get('dependency')} {c.get('result')} ({c.get('source')})" for c in checks)
            proof = "; ".join(dict.fromkeys(W.place(_ROOT[0], c.get("evidence")) for c in checks))  # each place once
        yield names.get(v.get("instance"), v.get("instance")), WORDS.get(v.get("verdict"), v.get("verdict")), decided, proof


VERDICTS, COVERAGE, REVEALED = "threats-and-verdicts.md", "leverage-and-coverage.md", "what-the-model-revealed.md"
ANSWERS = {"supported": "Supported", "not supported": "Not supported", "partly": "Partly", "cannot say": "The model cannot say"}


def beliefs(root):
    """The beliefs put to the model, in file-name order (data/derived/beliefs/<n>.json); exits 1 on one cut off."""
    out = []
    for path in sorted(glob.glob(os.path.join(root, "data", "derived", "beliefs", "*.json")), key=lambda p: order(os.path.basename(p)[:-5])):
        try:
            with open(path, encoding="utf-8") as f:
                one = json.load(f)
        except ValueError as e:
            sys.exit(f"model_build: {os.path.relpath(path, root)} is not valid JSON ({e}): write that belief again")
        if not isinstance(one, dict):
            sys.exit(f"model_build: {os.path.relpath(path, root)} must hold one belief")
        out.append(one)
    return out


def render_revealed(m, held, refs=None):
    """what-the-model-revealed.md: each belief about the subject, the model's answer, and the cards it rests on."""
    names = {i.get("id"): i.get("name") for i in m.get("instances") or []}
    cards = {t.get("id"): t for t in m.get("threats") or []}
    out = [WRITTEN, f"# What the model revealed: {m.get('subject')}", "",
           f"Snapshot: {m.get('snapshot', 'not recorded')}. Read-only: nothing was tested. Every card is in `threat-model.md`.", "",
           "For readers who are not technical. Each belief below is something people say about the subject, chosen "
           "or given by the person who asked for this model. The answer comes only from the threat cards: it is the "
           "model's answer, not a measurement, and the model's limits are in `" + COVERAGE + "`.", "",
           *[x for ln in (refs["id_lines"] if refs else ()) for x in (ln, "")]]
    for n, b in enumerate(held, 1):
        out += [f"## {n}. \"{b.get('belief')}\"", "",
                f"**The model's answer:** {ANSWERS.get(b.get('verdict'), b.get('verdict'))}.", "", str(b.get("why")), ""]
        if b.get("means"):
            out += [f"**What that means for you:** {b['means']}", ""]
        if b.get("threats"):
            out += ["**It rests on:**", ""]
            for tid in b["threats"]:
                t = cards.get(tid) or {}
                said = "; ".join(f"{word} on {inst}" for inst, word, _, _ in rows(t, names)) or GENERIC
                out += [f"- {tid} {t.get('title')}: {said}."]
            out += [""]
    return "\n".join(out)
WRITTEN = "<!-- generated from the run's threat model: do not edit by hand -->"
_ROOT = [""]


def render(root, m, leverage=None, refs=None):
    """The model's three documents, as {file name: text}: threat-model.md (header, where to start, every card),
    threats-and-verdicts.md (the one table) and leverage-and-coverage.md (mitigation leverage, coverage, what it
    does not show). leverage: model_leverage.render()'s texts, when the run has a mitigation map."""
    _ROOT[0] = root
    id_lines = [x for ln in (refs["id_lines"] if refs else ()) for x in (ln, "")]  # what each id used below means
    names = {i.get("id"): i.get("name") for i in m.get("instances") or []}
    verified = {}
    if m.get("attack_ids") and os.path.isfile(os.path.join(root, m["attack_ids"])):
        with open(os.path.join(root, m["attack_ids"]), encoding="utf-8") as f:
            verified = json.load(f).get("techniques") or {}
    snap, threats = m.get("snapshot", "not recorded"), m.get("threats") or []
    out = [WRITTEN, f"# Threat model: {m.get('subject')}", "",
           f"Kind: {m.get('kind')}. Snapshot: {snap}. Read-only: nothing was tested.", ""]
    if m.get("parts"):
        out += ["**Parts:** " + "; ".join(map(str, m["parts"])), ""]
    if names:
        out += ["| Instance | Found by |", "|---|---|"]
        out += [f"| {cell(i.get('name'))} | {cell(W.place(root, i.get('presence_evidence')))} |" for i in m["instances"]]
    else:
        out += [f"No instance of the subject was found in the environment: this is a {GENERIC}."]
    if refs:  # what the ids mean and which frameworks this relates to (refs_build.py), before anything uses an id
        out += ["", refs["block"]]
    if leverage:
        out += ["", leverage["start"]]
    out += ["", f"This document holds every threat card. The one table of every threat with its verdict is in `{VERDICTS}`. "
            + ("Mitigation leverage, coverage" if leverage else "Coverage") + f" and what this model does not show are in `{COVERAGE}`."]
    table = [WRITTEN, f"# Threats and verdicts: {m.get('subject')}", "",
             f"Snapshot: {snap}. Read-only: nothing was tested. Every card is in `threat-model.md`.", "", *id_lines,
             "| Threat | Title | Instance | Verdict |", "|---|---|---|---|"]
    for t in threats:
        found = list(rows(t, names))
        table += [f"| {t.get('id')} | {cell(t.get('title'))} | {cell(inst)} | {word} |" for inst, word, _, _ in found] or \
                 [f"| {t.get('id')} | {cell(t.get('title'))} | none | {GENERIC} |"]
    for t in threats:
        risk, ex = t.get("risk") or {}, t.get("example")
        techs = ", ".join(f"{x.get('id')} {verified.get(x.get('id'), '')}".strip() for x in t.get("techniques") or [])
        said = "; ".join(f"{word} on {inst}" for inst, word, _, _ in rows(t, names)) or GENERIC
        out += ["", f"## Threat: {t.get('id')} {t.get('title')}", "",
                f"**Verdict:** {t.get('id')}: {said}.", "",  # the table is in another document: the card says it too
                f"**Description:** {t.get('description')}", "",
                "**Tactics, Techniques, and Procedures (TTPs):**",
                f"- **Tactic(s):** {', '.join(t.get('tactics') or [])}",
                f"- **Technique(s):** {techs}",
                f"- **Procedure(s):** {t.get('procedure')}", "",
                "**Risk:**",
                f"- **Attack Vector:** {risk.get('attack_vector')}",
                f"- **Attack Complexity:** {risk.get('attack_complexity')}",
                f"- **Privileges Required:** {risk.get('privileges_required')}",
                f"- **User Interaction:** {risk.get('user_interaction')}",
                f"- **Ease of exploitation:** {risk.get('ease_of_exploitation')} ({risk.get('ease_basis')})", "",
                "**Real-World Example:** " + (f"{ex.get('text')} (source: {W.place(_ROOT[0], ex.get('source'))})" if ex else "no verified example"), "",
                f"**Impact if Exploited:** {t.get('impact')}", "",
                f"**Threat Actor:** {t.get('threat_actor')}", "",
                f"**Attack Vector:** {t.get('entry_point')}", "",
                f"**Detection and Response:** {t.get('detection_response')}", "",
                f"**Likelihood:** {t.get('likelihood')} (an assessment, for the unprotected case)", "",
                "**Dependencies:**", *[f"- {d.get('id')}: {d.get('text')}" for d in t.get("dependencies") or []], "",
                "**Mitigation(s):**", *[f"- {x}" for x in t.get("mitigations") or []], "",
                "**Log & Monitor:**", *[f"- {x}" for x in t.get("log_monitor") or []], "",
                "**Susceptibility:**", ""]
        found = list(rows(t, names))
        if found:
            out += ["| Instance | Verdict | Decided by | Evidence | Checked |", "|---|---|---|---|---|"]
            out += [f"| {cell(inst)} | {word} | {cell(decided)} | {cell(proof)} | {snap} |" for inst, word, decided, proof in found]
        else:
            out += [f"A {GENERIC}."]
    cov = [WRITTEN, f"# {'Mitigation leverage and coverage' if leverage else 'Coverage'}: {m.get('subject')}", "",
           f"Snapshot: {snap}. Read-only: nothing was tested. Every card is in `threat-model.md`.", "", *id_lines]
    if leverage:
        cov += [leverage["full"], ""]
    cov += ["## Coverage", "",
            "Rounds: " + "; ".join(f"round {r.get('round')}" + (f" ({r.get('lens')})" if r.get("lens") else "") + f" added {r.get('new')}"
                                   for r in m.get("rounds") or []) + ".", "", "| Category | Cards, or why none applies |", "|---|---|"]
    cov += [f"| {cell(c.get('category'))} | {cell(', '.join(c.get('threats') or []) or c.get('none_because'))} |" for c in m.get("categories") or []]
    cov += ["", "## What this does not show", "", NOT_SHOWN, ""]
    return {"threat-model.md": "\n".join(out + [""]), VERDICTS: "\n".join(table + [""]), COVERAGE: "\n".join(cov)}


if __name__ == "__main__":
    root = sys.argv[1]
    made = [os.path.join(root, "data", "derived", "model.json"), os.path.join(root, "threat-model.md"),
            os.path.join(root, "data", "derived", "leverage.json"), os.path.join(root, "leverage-appendix.md"),
            os.path.join(root, VERDICTS), os.path.join(root, COVERAGE), os.path.join(root, REVEALED)]
    for path in made:  # an earlier run's files: whatever happens below, they are not this run's result
        if os.path.exists(path):
            os.remove(path)
    model = load(root)
    with open(made[0], "w", encoding="utf-8") as f:
        json.dump(model, f, indent=1, ensure_ascii=False)
    refs = refs_build.build(root)  # reads the model.json just written; None when the run has no references-head.json
    texts, mapped = None, model_leverage.load(root)
    if mapped:
        faults = model_leverage.problems(model, *mapped)
        if faults:
            sys.exit("\n".join(f"model_build: mitigation map: {x}" for x in faults))
        lev = model_leverage.compute(model, *mapped)
        texts = model_leverage.render(model, mapped[0], lev, refs["id_lines"] if refs else ())
        with open(made[2], "w", encoding="utf-8") as f:
            json.dump(lev, f, indent=1, ensure_ascii=False)
        with open(made[3], "w", encoding="utf-8") as f:
            f.write(texts["appendix"])
    for name, text in render(root, model, texts, refs).items():
        with open(os.path.join(root, name), "w", encoding="utf-8") as f:
            f.write(text)
    held = beliefs(root)
    if held:
        with open(os.path.join(root, REVEALED), "w", encoding="utf-8") as f:
            f.write(render_revealed(model, held, refs))
    print(f"model_build: {len(model['threats'])} cards in data/derived/model.json, threat-model.md, {VERDICTS} and {COVERAGE}")
