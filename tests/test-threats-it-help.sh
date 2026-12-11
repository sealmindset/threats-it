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
exit $fail
