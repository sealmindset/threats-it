#!/bin/sh
# Rebuild the report pair from archived data. Markdown is the source of truth; dist/*.pdf are build products.
#   raw data -> derived JSON (project scripts) -> appendix.md -> table of what ran -> pair check -> PDFs
# Tenant evidence is collected separately (online, read-only) with the threats-it scripts.
set -eu
cd "$(dirname "$0")/.."
SKILL="${THREATS_IT:-$HOME/.claude/threats-it-support}"
# The version that builds it, first (VERSION in the support folder once installed, at the repo root in a clone)
echo "/threats-it $(cat "$SKILL/VERSION" 2>/dev/null || cat "$SKILL/../VERSION" 2>/dev/null || echo 'version unknown'): building $(basename "$PWD")"
# Whatever step fails below, no PDF or OpenVEX file from an earlier run may be left looking like this run's result.
rm -f dist/briefing.pdf dist/technical.pdf dist/appendix.pdf dist/test-plan.pdf dist/threat-model.pdf dist/threats-and-verdicts.pdf dist/leverage-and-coverage.pdf dist/what-the-model-revealed.pdf dist/leverage-appendix.pdf dist/tpra.pdf dist/vendor-questions.pdf dist/conditions.pdf dist/ir.pdf dist/ir-brief.pdf dist/dm.pdf dist/CSIRT.pdf dist/ndr.pdf dist/ndr-brief.pdf dist/scope.pdf dist/openvex.json
NDR_ONLY=
if [ -f data/derived/ndr-head.json ] && [ ! -f briefing.md ] && [ ! -f technical.md ] && [ ! -f data/derived/model-head.json ] && [ ! -f data/derived/tpra-head.json ]; then
  NDR_ONLY=1   # an --ndr run: ndr.md and ndr-brief.md only. They make up no ids and relate to no framework: no references to write or check
fi

# Project-specific derivation steps (create these per threat; each reads data/raw and writes data/derived)
for step in scripts/extract.py scripts/assess.py scripts/appendix.py; do
  [ -f "$step" ] && python3 -I "$step"
done
# Clear-text credentials (references/clear-text.md): what the run's reads held, classified as they were saved, into
# the ledger's clear-text set. Its own finding, never the threat's exposure; no value was ever saved.
python3 -I "$SKILL/scripts/cleartext.py" ledger .
if [ -f data/derived/scope.json ]; then  # the in-scope gate (references/in-scope.md): every asset and indicator classified from its evidence; only CONFIRMED ones count
  python3 -I "$SKILL/scripts/in_scope.py" .
fi
if [ -f data/derived/paths.json ]; then
  python3 -I "$SKILL/scripts/check_paths.py" .
fi
if [ -f data/derived/model-head.json ]; then  # the threat model and its document, from the small files it is kept in
  python3 -I "$SKILL/scripts/model_build.py" .
fi
if [ -f data/derived/model.json ]; then
  python3 -I "$SKILL/scripts/check_model.py" .
fi
if [ -f data/derived/tpra-head.json ]; then  # a vendor assessment and its three documents, from its small files
  python3 -I "$SKILL/scripts/tpra_build.py" .
  python3 -I "$SKILL/scripts/check_tpra.py" .
fi
if [ -f data/derived/alert-groups-head.json ]; then  # Q16's related alerts, grouped by what they share, with time to triage (references/ir.md): from the records already read
  python3 -I "$SKILL/scripts/alert_groups.py" .
fi
if [ -f data/derived/detections-head.json ]; then  # a draft for each attack stage no live rule covers (references/detections.md): NOT TESTED, never deployed by the skill
  python3 -I "$SKILL/scripts/detection_build.py" .
fi
if [ -f data/derived/ir-head.json ]; then  # incident-response answers: ir.md for the SOC analyst, ir-brief.md in plain English (references/ir.md), from one file per question
  python3 -I "$SKILL/scripts/ir_build.py" .
fi
if [ -f data/derived/dm-head.json ]; then  # the messages for the CSIRT channel (references/dm.md): drafted from the answers, never posted; CSIRT.md once one is recorded as posted
  python3 -I "$SKILL/scripts/dm_build.py" .
fi
if [ -f data/derived/ndr-head.json ]; then  # network detection (ExtraHop): ndr.md and ndr-brief.md from the newest data/raw/ndr-*/ (extrahop.py)
  python3 -I "$SKILL/scripts/ndr_build.py" .
fi
# What the run's own ids mean and which published frameworks it relates to: written from the derived data into
# data/derived/references.json and technical.md (the model and the vendor assessment got theirs above).
[ -n "$NDR_ONLY" ] || python3 -I "$SKILL/scripts/refs_build.py" .
# Its section in technical.md ("Clear-text credentials found while hunting"), its line in briefing.md and its places in
# appendix.md, from the classified ledger, never typed
python3 -I "$SKILL/scripts/cleartext.py" report .
if { [ -f data/derived/model.json ] || [ -f data/derived/tpra-head.json ] || [ -f data/derived/ndr-head.json ]; } && [ ! -f briefing.md ] && [ ! -f technical.md ]; then
  # A `model`, `--tpra` or `--ndr` run writes its own documents and no report pair (references/report-standard.md): there is no pair to check.
  echo "no briefing.md or technical.md: a threat model, a vendor assessment or a network detection search on its own, no report pair to check"
else
  # The one table of what ran, written into technical.md from the run's own files; check_pair.py then holds it to them.
  python3 -I "$SKILL/scripts/what_ran.py" .
  if [ -f data/derived/headline.json ]; then
    python3 -I "$SKILL/scripts/check_pair.py" briefing.md technical.md data/derived/headline.json
  else
    python3 -I "$SKILL/scripts/check_pair.py" briefing.md technical.md
  fi
fi

[ -n "$NDR_ONLY" ] || python3 -I "$SKILL/scripts/check_refs.py" .
if [ -f data/derived/ir-head.json ]; then  # after the pair: ir.md's figures must be in technical.md as the build left it
  python3 -I "$SKILL/scripts/check_ir.py" .
fi
if [ -f data/derived/detections-head.json ]; then  # every draft NOT TESTED, never called live or deployed, keyed on behaviour; Q15's act names them
  python3 -I "$SKILL/scripts/check_detections.py" .
fi
if [ -f data/derived/dm-head.json ]; then  # each message against its record, in the analyst's form; dm.md and CSIRT.md exactly as written
  python3 -I "$SKILL/scripts/check_dm.py" .
fi
if [ -f data/derived/ndr-head.json ]; then  # ndr.md and ndr-brief.md exactly as written, one set of figures, no names
  python3 -I "$SKILL/scripts/check_ndr.py" .
fi
# No asset or indicator counts in a VEX statement, a headline, an answer, a message or a sentence unless it is CONFIRMED
python3 -I "$SKILL/scripts/check_scope.py" .
python3 -I "$SKILL/scripts/agent_origins.py" --names-outside .   # a person's name from the agent trace: appendix.md only

# No published document names a file, folder or drive of this run: where to look, never where we keep it
python3 -I "$SKILL/scripts/check_local.py" .
# No saved read, derived file or published document holds a credential value: where it is, its rule and length only
python3 -I "$SKILL/scripts/cleartext.py" check .
mkdir -p dist
# OpenVEX only once every check has passed: a statement the gate refuses never reaches dist/openvex.json
# The author is the organisation: VEX_AUTHOR, else THREATS_IT_ORG, else the profile's "Organisation name" line. With
# none of them openvex.py stops and says so: a placeholder author is never published (before 1.23.1 it was
# "Your Organisation Information Security")
if [ -f data/derived/vex.json ]; then
  org="${THREATS_IT_ORG:-}"
  prof="${THREATS_IT_PROFILE:-$HOME/.claude/threats-it/environment.md}"
  if [ -z "$org" ] && [ -f "$prof" ]; then
    org="$(sed -n 's/^Organisation name ([^)]*):[[:space:]]*\([^#]*[^#[:space:]]\).*/\1/p' "$prof" | head -n 1)"
  fi
  python3 -I "$SKILL/scripts/openvex.py" data/derived/vex.json dist/openvex.json \
    --author "${VEX_AUTHOR:-${org:+$org Information Security}}" --id-base "${VEX_ID_BASE:-urn:threats-it:vex:$(basename "$PWD")}"
fi
# Portrait where a table fits, landscape where it does not ($SKILL/scripts/pdf_build.py). It runs under the Python
# named on the weasyprint command's first line, which has the weasyprint module; without one it builds portrait only
# and says so.
WP_PY=$(sed -n '1s/^#! *//p' "$(command -v weasyprint 2>/dev/null || echo /dev/null)")
[ -n "$WP_PY" ] && "$WP_PY" -E -P -c 'import weasyprint' 2>/dev/null || WP_PY=python3
for doc in briefing technical appendix scope test-plan threat-model threats-and-verdicts leverage-and-coverage what-the-model-revealed leverage-appendix ndr ndr-brief tpra vendor-questions conditions ir ir-brief dm CSIRT; do
  [ -f "$doc.md" ] || continue
  log=$(mktemp)
  if ! "$WP_PY" -E -P "$SKILL/scripts/pdf_build.py" "$doc.md" "dist/$doc.pdf" --css scripts/pdf.css 2>"$log" ||
    [ ! -s "dist/$doc.pdf" ]; then  # the build failed, or it left an empty PDF or none
    grep -v '^WARNING' "$log" >&2 || true
    rm -f "$log" "dist/$doc.pdf"
    echo "FAILED: dist/$doc.pdf was not built" >&2
    exit 1
  fi
  grep -v '^WARNING' "$log" || true
  rm -f "$log"
done
