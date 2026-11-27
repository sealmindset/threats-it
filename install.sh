#!/usr/bin/env bash
# install.sh -- install or update /threats-it in Claude Code (macOS, Linux)
#
#   From a clone:     bash install.sh
#   Without a clone:  curl -fsSL https://raw.githubusercontent.com/sealmindset/threats-it/main/install.sh | bash
#   Replace files you changed after installing:  bash install.sh --overwrite
#
# Installs ~/.claude/commands/threats-it.md and ~/.claude/threats-it-support/ (scripts, references, templates).
# Your organisation profile in ~/.claude/threats-it/ is never read, written, moved or removed here.
set -euo pipefail

REPO="sealmindset/threats-it"
CLAUDE="$HOME/.claude"
CMD="$CLAUDE/commands/threats-it.md"
SUP="$CLAUDE/threats-it-support"
REC="$SUP/INSTALLED"   # sha256 and path (relative to ~/.claude) of every file this installer wrote

overwrite=0
[ "${1:-}" = "--overwrite" ] && overwrite=1

die() { echo "threats-it: $*" >&2; exit 1; }
sha() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi; }

tmp=""; new=""
trap '[ -n "$tmp" ] && rm -rf "$tmp"; [ -n "$new" ] && rm -rf "$new"; rm -f "$CMD.new.$$"' EXIT

# --- where the files come from: this clone, or a fresh download ---------------------------------------
src=""
self="${BASH_SOURCE[0]:-}"
if [ -n "$self" ] && [ -f "$self" ]; then
  d="$(cd "$(dirname "$self")" && pwd)"
  [ -f "$d/commands/threats-it.md" ] && [ -d "$d/support/scripts" ] && src="$d"
fi
if [ -z "$src" ]; then
  tmp="$(mktemp -d)"
  git clone -q --depth 1 "https://github.com/$REPO.git" "$tmp/r" 2>/dev/null \
    || die "could not download https://github.com/$REPO. Check the internet connection. Nothing was changed."
  src="$tmp/r"
fi
ver="$(tr -d '[:space:]' < "$src/VERSION")"

# --- refuse to overwrite an installed file someone changed --------------------------------------------
# A file is ours to replace when it is what we installed last time (INSTALLED), make-it's unchanged copy
# of the command (make-it shipped /threats-it before it moved), or already the new file.
recorded() {
  { [ -f "$REC" ] && cat "$REC"; [ -f "$CLAUDE/make-it/CONTENT_MANIFEST" ] && cat "$CLAUDE/make-it/CONTENT_MANIFEST"; } \
    | awk -v p="$1" '$2 == p { print $1 }'
}
changed=()
check() {   # $1 installed file, $2 its path relative to ~/.claude, $3 the file it would become (may not exist)
  if [ -L "$1" ]; then changed+=("$1 (a link)"); return; fi
  [ -f "$1" ] || return 0
  local h; h="$(sha "$1")"
  [ -f "$3" ] && [ "$h" = "$(sha "$3")" ] && return 0
  [ "$(recorded "$2" | grep -cx "$h")" -gt 0 ] && return 0
  changed+=("$1")
}
check "$CMD" "commands/threats-it.md" "$src/commands/threats-it.md"
# make-it's own copy of the command (make-it shipped /threats-it before it moved): replaced, and said so, because
# a make-it update from before the move puts it back
makeit_copy=0
if [ -f "$CMD" ] && [ ! -L "$CMD" ] && ! cmp -s "$CMD" "$src/commands/threats-it.md" && [ -f "$CLAUDE/make-it/CONTENT_MANIFEST" ] \
  && [ "$(awk -v h="$(sha "$CMD")" '$2 == "commands/threats-it.md" && $1 == h' "$CLAUDE/make-it/CONTENT_MANIFEST" | grep -c .)" -gt 0 ]; then
  makeit_copy=1
fi
if [ -L "$SUP" ]; then
  changed+=("$SUP (a link)")
elif [ -d "$SUP" ]; then
  while IFS= read -r f; do
    rel="${f#"$SUP"/}"
    [ "$rel" = "INSTALLED" ] && continue
    case "/$rel" in */__pycache__/*|*.pyc|*/.DS_Store) continue ;; esac   # written by Python or the Finder, not by anyone
    if [ "$rel" = "VERSION" ]; then from="$src/VERSION"; else from="$src/support/$rel"; fi
    check "$f" "threats-it-support/$rel" "$from"
  done < <(find "$SUP" \( -type f -o -type l \) | LC_ALL=C sort)
fi
if [ "${#changed[@]}" -gt 0 ] && [ "$overwrite" -eq 0 ]; then
  echo "threats-it: not installed, because these files were changed or added after it was installed:" >&2
  printf '  %s\n' "${changed[@]}" >&2
  echo "Nothing was changed. Copy them somewhere if you want to keep them, then run: bash install.sh --overwrite" >&2
  exit 1
fi

# --- install: build the new copy beside the old one, then swap it in ---------------------------------
mkdir -p "$CLAUDE/commands"
new="$SUP.new.$$"
rm -rf "$new"
cp -R "$src/support" "$new"
cp "$src/VERSION" "$new/VERSION"
find "$new" -name __pycache__ -type d -prune -exec rm -rf {} +
find "$new" \( -name '*.pyc' -o -name .DS_Store \) -type f -exec rm -f {} +
cp "$src/commands/threats-it.md" "$CMD.new.$$"
{
  printf '%s  commands/threats-it.md\n' "$(sha "$CMD.new.$$")"
  while IFS= read -r f; do printf '%s  threats-it-support/%s\n' "$(sha "$f")" "${f#"$new"/}"; done \
    < <(find "$new" -type f | LC_ALL=C sort)
} > "$new/INSTALLED.tmp"
mv "$new/INSTALLED.tmp" "$new/INSTALLED"
rm -rf "$SUP"
mv "$new" "$SUP"; new=""
mv "$CMD.new.$$" "$CMD"

echo "Installed /threats-it $ver: ~/.claude/commands/threats-it.md and ~/.claude/threats-it-support/ (your profile in ~/.claude/threats-it/ was not touched); restart Claude Code to use it.$([ "$makeit_copy" = 1 ] && printf ' It replaced make-it'"'"'s old copy of the command; if a make-it update from before /threats-it moved puts that copy back, run this again.')"
