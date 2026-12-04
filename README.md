# /threats-it

A Claude Code skill that answers "does this new threat affect us?" with proof.

Give `/threats-it` a security advisory link, a pasted article, a list of CVEs or a list of attacker indicators. It
archives the sources, checks every claim against the official records (CISA KEV, MSRC, the CVE record, vendor
advisories), maps each attack to MITRE ATT&CK, searches your Microsoft tenant for the indicators and behaviours, measures
your Sentinel detection coverage, writes VEX statements (plus OpenVEX), and builds two reports: a briefing for leaders
and a technical companion for engineers, as Markdown and PDF. An independent fact-check runs before it calls anything
done. `/threats-it chains` looks at what your low and informational findings add up to, with no threat feed.
`/threats-it model <subject>` lists every threat one of your systems, or a named technology, could face, and marks
each one Susceptible, Not susceptible or Not assessed from read-only evidence in your tenant, AWS account and code.
A feed run also writes a threat model of the product the feed is mainly about and a risk assessment of its vendor.
`--model <subject>` and `--tpra <vendor>` choose them yourself; `--no-model` and `--no-tpra` skip them. `/threats-it --tpra <vendor>` assesses the risk of depending on one vendor: its incidents, how it handles data and
access, and who it depends on in turn, rated by area, with the questions to send the vendor and the conditions
for using it. Nothing of the vendor's is scanned or tested.

More detail: [docs/overview.md](docs/overview.md).

## Install

macOS or Linux, from a clone or without one:

```bash
bash install.sh
curl -fsSL https://raw.githubusercontent.com/sealmindset/threats-it/main/install.sh | bash
```

Windows (PowerShell):

```powershell
.\install.ps1
irm https://raw.githubusercontent.com/sealmindset/threats-it/main/install.ps1 | iex
```

It installs `~/.claude/commands/threats-it.md` and the support files in `~/.claude/threats-it-support/`. To update,
type `/threats-it update` in Claude Code (it checks, shows what is new, then runs this installer), or run the
installer again. If you changed an installed file, it stops and names the file instead of overwriting it
(`--overwrite` replaces it). Restart Claude Code afterwards. make-it is not needed.

If you also have make-it: a make-it older than its release that drops /threats-it puts its own old copy of the command back when it updates. Update make-it, then run this installer again; it says when it has replaced make-it's copy.

You also need Python 3, the Azure CLI signed in with `az login` (read access to the tenant), and `pandoc` and
`weasyprint` for the PDFs. With no tenant access it still runs the research and writes a generic assessment.

## What it reads

- The sources you give it, and the official records it checks them against.
- Your Microsoft tenant through Microsoft Graph, Log Analytics and Azure Resource Graph, with your `az login`.
- Findings your own security tools already hold (Secure Score, Defender, and optionally your AuditGitHub instance).
- Your organisation profile, `~/.claude/threats-it/environment.md`.

## Read-only in the tenant

It only reads: GET requests and queries. It changes nothing, probes no public endpoints and contacts no vendor
without asking you first. If it finds a real indicator it stops, tells you, keeps the evidence and fixes nothing.

## Your data stays on your machine

Each assessment is a local git project under `~/threat-briefs/` that is never pushed. A projects folder that syncs to the cloud is refused, because tenant
evidence must not go there.

The organisation profile maps your tenant and its gaps. It lives only at `~/.claude/threats-it/environment.md`: it
is never committed, and the installer never reads, moves or overwrites it.

## Tests

`bash tests/test-<name>.sh` for each file in `tests/`. They run the scripts against a stand-in tenant on
127.0.0.1 (`tests/stand-in/`); nothing contacts a real tenant.

## History

/threats-it was part of [make-it](https://github.com/sealmindset/make-it) until 2026-11-27, and its history from there is
kept in this repository. See [CHANGELOG.md](CHANGELOG.md).
