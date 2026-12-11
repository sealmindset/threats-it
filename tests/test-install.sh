#!/usr/bin/env bash
# install.sh and install.ps1 (under pwsh, when it is there) install into a throwaway HOME: the files land, the
# organisation profile in ~/.claude/threats-it/ stays byte-identical, a changed installed file is refused unless
# --overwrite, and make-it's old unchanged copy of the command is replaced without a fuss.
set -uo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
fail=0
ok() { echo "ok   $1"; }; bad() { echo "FAIL $1"; fail=1; }
sha() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi; }
t="$(mktemp -d)"; trap 'rm -rf "$t"' EXIT

shells=(sh); command -v pwsh >/dev/null 2>&1 && shells+=(ps)
# A clone with uncommitted changes installs work in progress under a released number: the line says so, and a clean
# clone's line does not (1.21.2: 1.21.1 was installed twice this way before it was committed).
if command -v git >/dev/null 2>&1; then
  W="$t/wip"; mkdir -p "$W/src" "$W/home/.claude"
  ( cd "$root" && tar -cf - --exclude .git . ) | ( cd "$W/src" && tar -xf - )
  git -C "$W/src" init -q && git -C "$W/src" add -A && git -C "$W/src" -c user.name=t -c user.email=t@example.invalid commit -q -m t
  out="$(HOME="$W/home" bash "$W/src/install.sh" 2>&1)"
  [ $? -eq 0 ] && ! grep -q <<<"$out" "work in progress" && ok "a clean clone's install line says nothing of work in progress" || bad "clean clone: $out"
  echo "# changed" >> "$W/src/support/references/asking.md"
  out="$(HOME="$W/home" bash "$W/src/install.sh" 2>&1)"
  [ $? -eq 0 ] && grep -q <<<"$out" "uncommitted changes" && grep -q <<<"$out" "work in progress under the number $(cat "$root/VERSION")" \
    && [ "$(printf '%s\n' "$out" | grep -c .)" -eq 1 ] \
    && ok "a clone with uncommitted changes says it installed work in progress, not the release, on the same line" || bad "dirty clone: $out"
  if command -v pwsh >/dev/null 2>&1; then
    out="$(HOME="$W/home" USERPROFILE="$W/home" pwsh -NoProfile -File "$W/src/install.ps1" 2>&1)"
    [ $? -eq 0 ] && grep -q <<<"$out" "work in progress under the number $(cat "$root/VERSION")" \
      && ok "ps: the same, from install.ps1" || bad "ps dirty clone: $out"
  fi
fi

for kind in "${shells[@]}"; do
  H="$t/$kind/home"; C="$H/.claude"; mkdir -p "$C/threats-it"
  printf 'Organisation name: Example Org\nTenant 00000000-0000-0000-0000-000000000000\n' > "$C/threats-it/environment.md"
  before="$(sha "$C/threats-it/environment.md")"
  inst() {
    if [ "$kind" = sh ]; then HOME="$H" bash "$root/install.sh" "$@" 2>&1
    else HOME="$H" USERPROFILE="$H" pwsh -NoProfile -File "$root/install.ps1" "$@" 2>&1; fi
  }
  profile_same() { [ "$(sha "$C/threats-it/environment.md")" = "$before" ] && [ "$(ls -A "$C/threats-it")" = "environment.md" ]; }

  # --check (what `/threats-it update` runs first): it changes nothing; 0 = current, 2 = an update is there
  out="$(inst --check)"; rc=$?
  [ $rc -eq 2 ] && grep -q <<<"$out" "installed none, latest $(cat "$root/VERSION")" && [ ! -e "$C/commands" ] && [ ! -e "$C/threats-it-support" ] \
    && ok "$kind: --check before any install says an update is there (exit 2) and installs nothing" || bad "$kind: --check, nothing installed (exit $rc: $out)"

  # an argument the installer does not know (a typo, or a flag from a newer version) is refused, never ignored
  out="$(inst --chek)"; rc=$?
  [ $rc -eq 1 ] && grep -q <<<"$out" "unknown argument '--chek'" && [ ! -e "$C/commands" ] && [ ! -e "$C/threats-it-support" ] \
    && ok "$kind: an unknown argument is refused, named, and nothing is installed" || bad "$kind: unknown argument (exit $rc: $out)"

  out="$(inst)"; rc=$?
  [ $rc -eq 0 ] && [ -f "$C/commands/threats-it.md" ] && [ -f "$C/threats-it-support/scripts/hunt.py" ] \
    && [ -f "$C/threats-it-support/references/asking.md" ] && [ -f "$C/threats-it-support/INSTALLED" ] \
    && ok "$kind: a fresh install lands the command and the support folder" || bad "$kind: fresh install (exit $rc: $out)"
  [ "$(printf '%s\n' "$out" | grep -c .)" -eq 1 ] && grep -q <<<"$out" "^Installed /threats-it none -> $(cat "$root/VERSION")" \
    && ok "$kind: it prints one plain line, with the version before and after (none before a first install)" || bad "$kind: output was: $out"
  cmp -s "$root/commands/threats-it.md" "$C/commands/threats-it.md" && ok "$kind: the command is the repo's" || bad "$kind: command differs"
  [ "$(grep -c 'make-it' "$C/commands/threats-it.md")" -eq 0 ] && ok "$kind: the installed command names no make-it path" || bad "$kind: make-it path in the command"
  [ -x "$C/threats-it-support/templates/build.sh" ] || [ "$kind" = ps ] && ok "$kind: scripts stay executable" || bad "$kind: build.sh lost its mode"
  profile_same && ok "$kind: the profile is byte-identical after an install" || bad "$kind: the profile changed"

  out="$(inst)"; [ $? -eq 0 ] && ok "$kind: a second install over an unchanged copy just works" || bad "$kind: reinstall ($out)"
  grep -q <<<"$out" "^Installed /threats-it $(cat "$root/VERSION") -> $(cat "$root/VERSION")" \
    && ok "$kind: a reinstall names the version it replaced" || bad "$kind: reinstall line: $out"
  out="$(inst --check)"; rc=$?
  [ $rc -eq 0 ] && grep -q <<<"$out" "is up to date" && ok "$kind: --check on a current install says so (exit 0)" || bad "$kind: --check, current (exit $rc: $out)"
  # an older install: the check gives both versions and what is new since the installed one, and no older entry
  rec="$(sha "$C/threats-it-support/INSTALLED")"; echo "1.1.0" > "$C/threats-it-support/VERSION"
  out="$(inst --check)"; rc=$?
  [ $rc -eq 2 ] && grep -q <<<"$out" "installed 1.1.0, latest $(cat "$root/VERSION")" && grep -q <<<"$out" "threats-it-support/VERSION" \
    && ok "$kind: --check on an older install gives both versions and the files that differ (exit 2)" || bad "$kind: --check, older (exit $rc: $out)"
  grep -q <<<"$out" "^## 1.2.0" && ! grep -q <<<"$out" "^## 1.1.0" \
    && ok "$kind: and it shows the changelog entries newer than the installed version, no older one" || bad "$kind: --check, what is new: $out"
  [ "$(cat "$C/threats-it-support/VERSION")" = "1.1.0" ] && [ "$(sha "$C/threats-it-support/INSTALLED")" = "$rec" ] \
    && ok "$kind: --check changed nothing" || bad "$kind: --check changed an installed file"
  cp "$root/VERSION" "$C/threats-it-support/VERSION"
  # a real run of a script: Python writes its cache beside the scripts; the Finder may drop a .DS_Store
  ( cd "$t" && HOME="$H" python3 -I "$C/threats-it-support/scripts/attack_ids.py" --help >/dev/null 2>&1 )  # from the scratch folder: the script may write a file named after its argument
  [ -n "$(find "$C/threats-it-support" -name '*.pyc')" ] && ok "$kind: (control) running a script wrote Python's cache" || bad "$kind: no .pyc was written, so the next check proves nothing"
  touch "$C/threats-it-support/references/.DS_Store"
  out="$(inst)"; [ $? -eq 0 ] && ok "$kind: an update after a real run is not refused over Python's cache or a .DS_Store" || bad "$kind: update after a run ($out)"
  mkdir -p "$t/elsewhere"; ln -s "$t/elsewhere" "$C/threats-it-support/linked"
  out="$(inst)"; [ $? -ne 0 ] && grep -q <<<"$out" "linked (a link)" && [ -L "$C/threats-it-support/linked" ] \
    && ok "$kind: a folder link inside the support folder is refused, named and left alone" || bad "$kind: folder link ($out)"
  rm "$C/threats-it-support/linked"

  echo "# my note" >> "$C/threats-it-support/references/vex.md"; changed="$(sha "$C/threats-it-support/references/vex.md")"
  out="$(inst)"; rc=$?
  [ $rc -ne 0 ] && grep -q <<<"$out" "references.vex.md" && [ "$(sha "$C/threats-it-support/references/vex.md")" = "$changed" ] \
    && ok "$kind: a changed installed file is refused, named and left alone" || bad "$kind: changed file (exit $rc: $out)"
  echo x > "$C/threats-it-support/scripts/mine.py"
  out="$(inst)"; [ $? -ne 0 ] && grep -q <<<"$out" "mine.py" && [ -f "$C/threats-it-support/scripts/mine.py" ] \
    && ok "$kind: a file someone added to the support folder is refused, named and left alone" || bad "$kind: added file ($out)"
  out="$(inst --overwrite)"; rc=$?
  [ $rc -eq 0 ] && cmp -s "$root/support/references/vex.md" "$C/threats-it-support/references/vex.md" && [ ! -e "$C/threats-it-support/scripts/mine.py" ] \
    && ok "$kind: --overwrite replaces them" || bad "$kind: --overwrite (exit $rc: $out)"
  profile_same && ok "$kind: the profile is byte-identical after a refusal and an overwrite" || bad "$kind: the profile changed"

  # make-it's old copy: unchanged (its manifest has the hash) is replaced; changed is refused
  rm -rf "$C/threats-it-support"; mkdir -p "$C/make-it"
  printf 'old make-it copy\n' > "$C/commands/threats-it.md"
  printf '%s  commands/threats-it.md\n' "$(sha "$C/commands/threats-it.md")" > "$C/make-it/CONTENT_MANIFEST"
  out="$(inst)"; [ $? -eq 0 ] && cmp -s "$root/commands/threats-it.md" "$C/commands/threats-it.md" \
    && ok "$kind: make-it's unchanged old copy of the command is replaced" || bad "$kind: make-it's old copy ($out)"
  grep -q <<<"$out" "It replaced make-it's old copy of the command" && [ "$(printf '%s\n' "$out" | grep -c .)" -eq 1 ] \
    && ok "$kind: and its one line says so, with what to do if make-it puts it back" || bad "$kind: no make-it note: $out"
  out="$(inst)"; ! grep -q <<<"$out" "make-it" && ok "$kind: the next install says nothing about make-it" || bad "$kind: make-it note repeated: $out"
  rm -rf "$C/threats-it-support"; printf 'old make-it copy, edited\n' > "$C/commands/threats-it.md"
  out="$(inst)"; [ $? -ne 0 ] && grep -q edited "$C/commands/threats-it.md" \
    && ok "$kind: a changed copy of the command with no record is refused" || bad "$kind: changed old copy ($out)"
  profile_same && ok "$kind: the profile is byte-identical at the end" || bad "$kind: the profile changed"
done
# the check could not be made (no download): exit 1, never "up to date". install.sh on its own, with a git that fails.
mkdir -p "$t/alone" "$t/nogit" "$t/alone-home"; cp "$root/install.sh" "$t/alone/install.sh"
printf '#!/bin/sh\nexit 1\n' > "$t/nogit/git"; chmod +x "$t/nogit/git"
out="$(HOME="$t/alone-home" PATH="$t/nogit:$PATH" bash "$t/alone/install.sh" --check 2>&1)"; rc=$?
[ $rc -eq 1 ] && grep -q <<<"$out" "could not download" && ! grep -q <<<"$out" "up to date" \
  && ok "sh: --check that cannot download exits 1 and does not say up to date" || bad "sh: --check, no download (exit $rc: $out)"
cmd="$root/commands/threats-it.md"
grep -q 'name="update"' "$cmd" && grep -q 'install.sh | bash -s -- --check' "$cmd" && grep -q 'install.ps1' "$cmd" \
  && ok "the command catches 'update' and runs the installer's check" || bad "the command has no update step"
grep -q 'Never pass `--overwrite`' "$cmd" && ok "the update step never overwrites a changed file by itself" || bad "the update step does not rule out --overwrite"
[ "${#shells[@]}" -eq 1 ] && echo "note pwsh is not installed: install.ps1 was not run"
exit $fail
