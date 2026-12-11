#!/usr/bin/env bash
# The help, the README and the overview tell the same story, at the version in VERSION:
#   - each gives "**/threats-it <VERSION>.**" once, the help inside its help step, so `/threats-it help` shows it;
#   - the newest CHANGELOG entry is that version;
#   - the table of commands, the examples and the bullets are the same text in all three;
#   - the bullets say what 1.15.1 to 1.19.0 added: identities under the in-scope gate, what the build refuses, and
#     the PDF layout.
set -uo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"; cd "$root"
C=commands/threats-it.md
V="$(tr -d '[:space:]' < VERSION)"
fail=0
chk() { if grep -qF -- "$2" "$1"; then echo "ok   $3"; else echo "FAIL $3"; fail=1; fi; }
check() { local name="$1"; shift; if "$@"; then echo "ok   $name"; else echo "FAIL $name"; fail=1; fi; }

for doc in README.md docs/overview.md "$C"; do
  chk "$doc" "**/threats-it $V.**" "$doc gives the version in VERSION ($V)"
  check "$doc gives one version line" [ "$(grep -c '^\*\*/threats-it [0-9]' "$doc")" -eq 1 ]
  chk "$doc" '**Accounts and credentials count the same way.**' "$doc says identities pass the same gate"
  chk "$doc" '**The build fails when anything counts what is not CONFIRMED**' "$doc says what the build refuses"
  chk "$doc" 'written only once every check has passed' "$doc says dist/openvex.json is written last"
  chk "$doc" '**Every document is also a PDF, laid out to fit.**' "$doc describes the PDF layout"
done
check "the help step shows the version" \
  awk -v v="**/threats-it $V.**" '/<step name="help">/{h=1} h && index($0, v) == 1 {f=1} /<\/step>/{h=0} END{exit !f}' "$C"
top="$(grep -m1 '^## [0-9]' CHANGELOG.md | awk '{print $2}')"
check "the newest CHANGELOG entry is $V (got $top)" [ "$top" = "$V" ]

python3 -I - "$C" README.md docs/overview.md <<'EOF'
import sys
END = "order to fund them, so the reader does not face the whole list first."
def block(p):
    s = open(p, encoding="utf-8").read()
    if p.startswith("commands/"):
        h = s.index('<step name="help">')
        s = s[h:s.index("</step>", h)]
    i = s.index("| You type |")
    return s[i:s.index(END, i)]
b = {p: block(p) for p in sys.argv[1:]}
bad = [p for p in b if b[p] != b[sys.argv[1]]]
print(("FAIL " if bad else "ok   ") + "the help, the README and the overview carry the same table, examples and bullets"
      + (f" ({', '.join(bad)} differ from the help)" if bad else ""))
sys.exit(1 if bad else 0)
EOF
[ $? -eq 0 ] || fail=1

# Every run opens with its version, and what a build writes records it (1.20.0)
chk "$C" '**Every run opens with its version.**' "the command says every run opens with its version"
chk "$C" 'in one line: the version running' "a feed run's line of what was chosen names the version first"
t="$(mktemp -d)"; trap 'rm -rf "$t"' EXIT
mkdir -p "$t/proj/scripts"; cp support/templates/build.sh "$t/proj/scripts/build.sh"
first="$(cd "$t/proj" && THREATS_IT="$root/support" sh scripts/build.sh 2>/dev/null | head -n 1)"
check "the build's first line names the version (got: $first)" [ "$first" = "/threats-it $V: building proj" ]
printf '%s\n' '[{"id": "V01", "vulnerabilities": ["CVE-2026-0001"], "product": "p1", "status": "fixed", "evidence": "a build at or above the fix"}]' > "$t/vex.json"
python3 -I support/scripts/openvex.py "$t/vex.json" "$t/openvex.json" --author A --id-base urn:x >/dev/null 2>&1
tooling="$(python3 -I -c 'import json, sys; print(json.load(open(sys.argv[1])).get("tooling"))' "$t/openvex.json" 2>/dev/null)"
check "dist/openvex.json names the version in tooling (got: $tooling)" [ "$tooling" = "threats-it $V" ]
WP_PY=$(sed -n '1s/^#! *//p' "$(command -v weasyprint 2>/dev/null || echo /dev/null)")
if command -v pandoc >/dev/null && [ -n "$WP_PY" ] && "$WP_PY" -E -P -c 'import weasyprint' 2>/dev/null; then
  printf '# A page\n\nOne line.\n' > "$t/doc.md"
  (cd "$t" && "$WP_PY" -E -P "$root/support/scripts/pdf_build.py" doc.md doc.pdf >/dev/null 2>&1)
  creator() {   # the Creator in the PDF's info, which WeasyPrint keeps in a compressed object stream
    python3 -I - "$1" <<'PY'
import re, sys, zlib
b, out = open(sys.argv[1], "rb").read(), []
for m in re.finditer(rb"stream\r?\n(.*?)\r?\nendstream", b, re.S):
    try:
        out += re.findall(rb"/Creator\s*\(([^)]*)\)", zlib.decompress(m.group(1)))
    except zlib.error:
        pass
out += re.findall(rb"/Creator\s*\(([^)]*)\)", b)
print(out[0].decode() if out else "")
PY
  }
  got="$(creator "$t/doc.pdf" 2>/dev/null)"
  check "a PDF's Creator names the version (got: $got)" [ "$got" = "threats-it $V" ]
else
  echo "skip the PDF Creator check: pandoc or a Python with the weasyprint module is not installed here"
fi
exit $fail
