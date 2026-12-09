"""Describe every stand-in source of a test project for where.py, so its documents can say where a reader looks
without naming a file of the run (references/report-standard.md, "No local references"):
  python3 -I describe_sources.py <project dir>
Each file under data/raw/ that is not a saved read gets a stand-in place in data/derived/places.json, unless the
test already described it. Safe to run twice.
"""
import glob
import json
import os
import sys

root = sys.argv[1]
pl = os.path.join(root, "data", "derived", "places.json")
places = json.load(open(pl, encoding="utf-8")) if os.path.isfile(pl) else {}
for n, p in enumerate(sorted(glob.glob(os.path.join(root, "data", "raw", "**", "*"), recursive=True)), 1):
    if not os.path.isfile(p) or os.path.basename(p) in places:
        continue
    try:
        rec = json.load(open(p, encoding="utf-8"))
        if isinstance(rec, dict) and "http_status" in rec and rec.get("kind"):
            continue
    except (OSError, ValueError):
        pass
    places[os.path.basename(p)] = f"https://stand-in.example/source-{n} (read 2026-12-04)"
os.makedirs(os.path.dirname(pl), exist_ok=True)
json.dump(places, open(pl, "w", encoding="utf-8"), indent=1)
