"""Give a test's sample project what every report now carries (references/frameworks.md), without changing what
that test is about:  python3 -I add_references.py <project dir>
It adds the stand-in references-head.json, its archived source and where a reader finds it (places.json), the two
marker lines to technical.md, and to
briefing.md the generated framework line and the definition of any id the briefing names. Safe to run twice.
"""
import os
import shutil
import sys

here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(here, "..", "..", "support", "scripts"))
import refs_build  # noqa: E402

root = sys.argv[1]
for rel, src in (("data/derived/references-head.json", "references-head.json"), ("data/raw/frameworks-2026-12-04/sources.txt", "sources.txt")):
    if not os.path.exists(os.path.join(root, rel)):
        os.makedirs(os.path.dirname(os.path.join(root, rel)), exist_ok=True)
        shutil.copy(os.path.join(here, "references", src), os.path.join(root, rel))
# where a reader finds the stand-in framework source (no document names the run's copy: references/report-standard.md)
import json  # noqa: E402
pl = os.path.join(root, "data", "derived", "places.json")
places = json.load(open(pl, encoding="utf-8")) if os.path.isfile(pl) else {}
if "sources.txt" not in places:
    places["sources.txt"] = "https://attack.mitre.org/ (read 2026-12-04)"
    os.makedirs(os.path.dirname(pl), exist_ok=True)
    json.dump(places, open(pl, "w", encoding="utf-8"))
tech = os.path.join(root, "technical.md")
if os.path.isfile(tech) and refs_build.START not in open(tech, encoding="utf-8").read():
    open(tech, "a", encoding="utf-8").write(f"\n{refs_build.START}\n{refs_build.END}\n")
# a threat model typed by hand (a 1.1.x project: no model-head.json) gets the text its builder would have written
hand = os.path.join(root, "threat-model.md")
if os.path.isfile(hand) and not os.path.exists(os.path.join(root, "data/derived/model-head.json")):
    block = refs_build.render(refs_build.compute(root))["block"]
    if block not in open(hand, encoding="utf-8").read():
        open(hand, "a", encoding="utf-8").write("\n" + block + "\n")
brief = os.path.join(root, "briefing.md")
if os.path.isfile(brief):
    texts, text = refs_build.render(refs_build.compute(root)), open(brief, encoding="utf-8").read()
    add = [ln for ln in [texts["bullet"], *texts["id_lines"]] if ln not in text]
    if add:
        open(brief, "a", encoding="utf-8").write("\n" + "\n\n".join(add) + "\n")
