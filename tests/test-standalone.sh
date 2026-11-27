#!/usr/bin/env bash
# /threats-it runs with no make-it installed: nothing it ships points into make-it, and the only mention of make-it
# in what it installs is where its asking rules were copied from.
set -uo pipefail
cd "$(dirname "$0")/.."
fail=0
ok() { echo "ok   $1"; }; bad() { echo "FAIL $1"; fail=1; }
hits="$(grep -rn -e '\.claude/make-it' -e 'approval-block\.md' -e 'specialist record' -e 'hostile-code\.md' -e 'skill-triggers\.md' \
  -e 'build-standards\.md' commands support | grep -v '^support/references/asking.md:[34]:')"
[ -z "$hits" ] && ok "the command and support files name no make-it file" || bad "make-it paths left: $hits"
[ "$(grep -c 'make-it' support/references/asking.md)" -ge 1 ] && ok "asking.md says where it was copied from" || bad "asking.md lost its source line"
grep -q '`~/.claude/threats-it-support/`' commands/threats-it.md && ok "the skill names its own support folder" || bad "support folder not named"
grep -q 'HOME/.claude/threats-it-support' support/templates/build.sh && ok "build.sh finds the support folder" || bad "build.sh support path"
grep -q 'references/asking.md' commands/threats-it.md && ok "the skill links its asking rules" || bad "asking rules not linked"
exit $fail
