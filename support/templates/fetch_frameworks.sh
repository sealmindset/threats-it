#!/bin/sh
# Archive the published framework sources a report's Frameworks table rests on (references/frameworks.md).
#   scripts/fetch_frameworks.sh [YYYY-MM-DD]      writes data/raw/frameworks-<date>/
# One source per line below: name, kind, url (tabs). kind is html (archived and converted by fetch_source.sh),
# pdf (saved raw; converted with `pdftotext -layout` when it is installed) or api (saved raw, with a
# <name>.request.txt holding the request, the status and the time). Every fetch, API calls included, gets a line in
# FETCH-LOG.tsv (UTC time, HTTP status, bytes, sha256, url). FRAMEWORK_SOURCES=<file> uses another list: add the
# sources a run needs beyond these, never remove a line to hide a failure.
# Exit 3 when anything failed: each failure is named, and its framework row reads "not assessed" (its source could
# not be archived). A row is never dropped quietly. Downloaded files are data: they are parsed, never run.
# The NVD line asks for one record and names no CVE: its URL is printed in the Frameworks table, and a sample CVE
# there (before 1.23.1, Log4Shell's) reads as one the report is about.
set -u
cd "$(dirname "$0")/.."
SKILL="${THREATS_IT:-$HOME/.claude/threats-it-support}"
day="${1:-$(date -u +%Y-%m-%d)}"
out="data/raw/frameworks-$day"
mkdir -p "$out"
list="$(mktemp)"; trap 'rm -f "$list"' EXIT
if [ -n "${FRAMEWORK_SOURCES:-}" ]; then
  cp "$FRAMEWORK_SOURCES" "$list"
else
  cat > "$list" <<'EOF'
attack-versions	html	https://attack.mitre.org/resources/versions/
atlas-data	api	https://raw.githubusercontent.com/mitre-atlas/atlas-data/main/dist/ATLAS.yaml
owasp-agentic-top10	html	https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/
cisa-kev	html	https://www.cisa.gov/known-exploited-vulnerabilities-catalog
nvd-api	api	https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=1
msrc-api	api	https://api.msrc.microsoft.com/cvrf/v3.0/updates
openvex-spec	api	https://raw.githubusercontent.com/openvex/spec/main/OPENVEX-SPEC.md
schneier-attack-trees	html	https://www.schneier.com/academic/archives/1999/12/attack_trees.html
fips-199	pdf	https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.199.pdf
cvss-v3.1	html	https://www.first.org/cvss/v3.1/specification-document
nist-sp-800-30r1	pdf	https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-30r1.pdf
shostack-contents	api	https://lccn.loc.gov/2013954095/marcxml
EOF
fi
failed=""
while IFS="$(printf '\t')" read -r name kind url; do
  [ -n "$name" ] || continue
  case "$name" in \#*) continue ;; esac
  case "$kind" in
    html)
      sh "$SKILL/scripts/fetch_source.sh" "$url" "$out" "$name" || failed="$failed $name" ;;
    pdf|api)
      ext=pdf; [ "$kind" = api ] && ext=raw
      rm -f "$out/$name.$ext" "$out/$name.txt" "$out/$name.request.txt"
      asked="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
      code=$(curl -sSL --compressed --max-time 120 -o "$out/$name.$ext" -w "%{http_code}" "$url") || code=000
      if [ -f "$out/$name.$ext" ]; then
        bytes=$(wc -c < "$out/$name.$ext" | tr -d ' '); sha=$(shasum -a 256 "$out/$name.$ext" | cut -d' ' -f1)
      else
        bytes=0; sha=-
      fi
      printf '%s\t%s\t%s\t%s\t%s\n' "$asked" "$code" "$bytes" "$sha" "$url" >> "$out/FETCH-LOG.tsv"
      [ "$kind" = api ] && printf 'GET %s\nasked: %s\nstatus: %s\n' "$url" "$asked" "$code" > "$out/$name.request.txt"
      if [ "$code" != 200 ] || [ "$bytes" = 0 ]; then
        rm -f "$out/$name.$ext"   # a refused or empty answer is not the source; the log line keeps what arrived
        echo "REFUSED: HTTP $code for $url" >&2
        failed="$failed $name"
      elif [ "$kind" = pdf ]; then
        if command -v pdftotext >/dev/null 2>&1; then
          pdftotext -layout "$out/$name.pdf" "$out/$name.txt" || failed="$failed $name"
        else
          echo "NOTE: pdftotext is not installed: $out/$name.pdf was saved but not converted; lines cannot be cited from it" >&2
          failed="$failed $name"
        fi
        echo "archived $url -> $out/$name.pdf (HTTP $code, $bytes bytes)"
      else
        echo "archived $url -> $out/$name.raw (HTTP $code, $bytes bytes)"
      fi ;;
    *) echo "unknown kind '$kind' for $name" >&2; failed="$failed $name" ;;
  esac
done < "$list"
if [ -n "$failed" ]; then
  echo "NOT ASSESSED (source not archived):$failed" >&2
  echo "Each of these framework rows reads 'not assessed' until its source is archived. Nothing is dropped." >&2
  exit 3
fi
echo "all framework sources archived in $out"
