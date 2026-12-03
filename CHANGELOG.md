# Changelog

## 1.1.0 -- 2026-12-03

/threats-it builds threat models.

- `/threats-it model <subject>` lists every threat a subject could face, one card each, and every threat-feed run
  now models each named product the organisation runs. The subject is one of your own systems or a technology by
  name; a technology is looked for in your environment first, and a name match alone is not presence.
- Each card ends with a Susceptibility table: Susceptible, Not susceptible or Not assessed per instance, decided
  only by a read-only check of the card's dependencies in the Microsoft tenant, the AWS account (Describe, Get and
  List calls) or a local checkout of the code. No check, no verdict.
- The list is built in rounds until a round adds nothing, duplicates are merged, and twelve categories each get a
  card or a line saying why none applies.
- ATT&CK ids are verified with `attack_ids.py`; a real-world example needs an archived source or the card reads
  "no verified example".
- New `check_model.py`, run by `build.sh`, refuses a model that claims more than its evidence. The fact-check
  reads the model too.
- Publishing a model to Confluence is offered after the fact-check and asked every time.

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
