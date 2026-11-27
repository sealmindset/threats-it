# Changelog

## 1.0.0 -- 2026-11-27

/threats-it moves out of make-it into its own repository and works with no make-it installed.

- Installs to `~/.claude/commands/threats-it.md`, with its support files in `~/.claude/threats-it-support/`
  (it was `~/.claude/make-it/threats-it/`). The organisation profile stays at `~/.claude/threats-it/environment.md`
  and the installer never touches it.
- Its own installers, `install.sh` (macOS, Linux) and `install.ps1` (Windows). A file you changed after installing is
  named and left alone unless you pass `--overwrite`; make-it's old unchanged copy of the command is replaced.
- Its own copy of the asking and reporting rules it used from make-it: `support/references/asking.md`.
- Its own tests and CI, against the stand-in tenant on 127.0.0.1.
- The skill's earlier history (make-it v1.47.0 to v1.71.29) is kept in this repository's git log.
