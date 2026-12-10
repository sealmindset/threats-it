# Organisation profile — template

`/threats-it` reads the organisation profile from `~/.claude/threats-it/environment.md` (override with
`THREATS_IT_PROFILE`). **That file lives only on the analyst's machine. Never commit it**: it holds tenant identifiers,
workspace IDs and known gaps, which are exactly what an attacker wants. Copy this template there on first run and fill
it in from `tenant_access.py` output; update it at the end of every run (phase 9).

Everything in the profile is a lead to verify, not a fact to quote. Reports cite the current run's evidence only.

```markdown
# <Org> environment notes (as of <YYYY-MM-DD> — verify every run; these are leads, not facts)

Organisation name (reports, VEX author): <Org>            # also export THREATS_IT_ORG="<Org>"
VEX id base: https://<org-domain>/vex/                     # also export VEX_ID_BASE
Confidentiality label: Internal — <Org> confidential
Projects folder: ~/threat-briefs                           # THREATS_IT_HOME; never a folder that syncs to the cloud

Identity used: <upn> via Azure CLI. Entra roles (token wids): <…>. Probe results: Graph /auditLogs/* <status>;
Intune <status>; Security API <status>; Entra diagnostic settings <status>.

Tenant `<tenant-id>`. Licences relevant to detection: <Entra P1/P2, Defender, Workload Identities Premium…>.

Log Analytics:
| Workspace | customerId | Retention | Sentinel | Identity / security / web tables |
|---|---|---|---|---|
| <name> | <guid> | <n> d | Yes/No | <tables> |
Missing telemetry: <firewall / DNS / endpoint / web-server tables not in any readable workspace>.

Known in the environment (from <date> evidence): <appliances, remote-support tools, MDR apps, high-privilege
third-party apps, internet-facing apps, server counts, runtime counts>.

Own security tooling (never reported as an attacker; `tenant-assessment.md`): AuditGitHub -- app or
service-principal id <id>, source addresses <ranges>, repository <org/repo>; <other scanners, pen-test accounts and
windows, MDR tooling, each with the identifiers that prove an event is theirs>.

Network detection and response (NDR): ExtraHop <platform, version> at https://<appliance name> (the name its
certificate carries). Settings in ~/.claude/threats-it/extrahop.json, local only: url, ca_file (the CAs that sign
its certificate), key_file (a file with EXTRAHOP_API_KEY=...), and pin_sha256 only while its certificate has
expired and its owner has confirmed the fingerprint. Records kept on the appliance or in RevealX 360: <which>.
RevealX 360 (ExtraHop's cloud console): <tenant>.api.cloud.extrahop.com, credential lines REVEALX360_API_ENDPOINT,
REVEALX360_ID, REVEALX360_SECRET in the key file; privileges: <…>; Premium Investigation: <yes / no / not known>;
TLS inspection in front of it: <none / which proxy, strict profile relaxed until the host is excluded>.
The key's ExtraHop user and role: <…>. The key is never written into the profile, a project or a report.

AuditGitHub findings: export AUDITGITHUB_API_URL=<https address of the API> and AUDITGITHUB_API_KEY from a
secret store, a key with findings:read only. The key is never written into the profile, a project or a report.

Code inventory: <dependency export path and date, or SBOM source> — check its date; a rescan beats a stale export.

Data classification levels: <the organisation's scheme, for example public / internal / confidential / restricted,
and what counts as each>                                    # the AI part of a vendor assessment places data at these

Owners named in reports by role, not by person: <server team, endpoint team, network team, SOC, app owners…>.

Email style (optional, for covering-email drafts): <length, bullets or not, sign-off>.

Own threat-modeling method pages (links, optional): <the organization's own method or standard for threat
models; read read-only and listed in each report's Frameworks table, usually as "not used">.

Reference implementation of a full run: <path to a previous threats-it project, for shape and depth>.
```
