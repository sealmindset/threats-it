# The organisation's AI systems as a target

An AI assistant or agent the organisation runs is an identity with standing access that takes instructions
from what it reads. An attacker who can put text where it reads (an email, a shared document, a web page, a
ticket, a pull request) may not need a credential at all: the agent already has one. So AI systems are
inventoried like any other privileged identity, and chained like any other finding.

Runs in every `/threats-it chains` run, and in a threat-feed run when the threat names an AI system, an agent,
a model endpoint, a plugin, a skill or an MCP server.

## 1. Inventory (read-only)

`exposure.py <outdir> <project>/presence-ai.json`, starting from `templates/presence-ai.json` (copy it into the
project and add the organisation's own AI product names). It finds enterprise apps whose name matches, Azure
AI resources by type, and their sign-ins. A name match is a name hint, the weakest rung of the presence
ladder (`tenant-assessment.md`): confirm each from its permissions, resources or sign-ins before reporting it.

One row per AI system:
| Question | Where the answer comes from |
|---|---|
| What is it, and who owns it? | app registration owner, resource tags, the profile; for an agent identity, its origin (section 1a) |
| What does it run as? | its service principal, a managed identity, or each user's own access |
| What can it read and change? | `exposure.py`: Graph permissions, directory roles, group-held roles; Azure role assignments |
| What does it read that outsiders can write? | its connectors and data sources: mail, shared files, web, tickets, repositories |
| What can it do with nobody approving? | its tools and actions: send, post, write, run, merge, pay |
| Where are its actions logged, and does a rule watch them? | workspace tables, `sentinel_coverage.py` |

What this run cannot see, it says: agents built in a low-code studio (the platform's admin holds the list),
assistants and coding agents on people's machines with their plugins, skills and MCP servers (the endpoint
team), AI features inside third-party services (each service's admin). "Not visible" is not "none".

## 1a. Where each agent identity came from

A count of agent identities is not one thing. Most may have come with a product nobody chose to switch on,
and a handful may be someone's own work. Before the count is used anywhere, run
`agent_origins.py <outdir>`. It sorts every Microsoft Entra agent identity into one origin, on a record that
says so and never on its name:

| Origin | The record that decides it |
|---|---|
| `person` | The Copilot Studio inventory names who created an agent that is not part of a managed solution; or the directory audit log names the person who added it |
| `product` | The inventory says it is part of a managed solution; or the audit log says Microsoft or a subscription provisioned it |
| `platform` | Its blueprint (Copilot Studio's, a Foundry project's) or the application that created it is known, and no record read says for whom |
| `unknown` | Nothing read says |

- **A name is a pattern, not proof.** Many identities under one product-like name ("repeats" in the output)
  is worth saying, in those words: "N identities share M names". It never makes an origin `product`.
- **`platform` and `unknown` say what would settle them**: the inventory or the audit log, and whether it was
  refused or simply has no row. Give that as the access to ask for, with who can grant it.
- **A person's name goes in `appendix.md` only**, beside the identity, for whoever has to act on it. Every
  other document gives counts by origin. `agent_origins.py --names-outside <project>` fails the build otherwise.
- **Switching off is never the first step for `product`.** An identity that came with a product may be part of
  something in use: the mitigation is to find its owner, not to disable it.
- A failed read follows the skill's rule: named, listed under `failed_queries`, exit 3, and nothing it would
  have settled is guessed.

What each read is, from Microsoft Learn as read on 2026-12-05 (check again if a read starts failing):

| Read | What it gives | Access it needs |
|---|---|---|
| Graph `servicePrincipals/microsoft.graph.agentIdentity` | each identity, its `agentIdentityBlueprintId` and `createdByAppId` (an application, never a person) | `AgentIdentity.Read.All` |
| Graph `servicePrincipals/microsoft.graph.agentIdentityBlueprintPrincipal` | the blueprint's name and the tenant that owns it (`appOwnerOrganizationId`) | `AgentIdentityBlueprintPrincipal.Read.All` |
| Resource Graph `PowerPlatformResources`, type `microsoft.copilotstudio/agents` (preview) | per agent: `entraAgentId`, `createdBy`, `ownerId`, `isManaged` | a signed-in user with an Entra role that sees the inventory; an application is refused |
| Graph `auditLogs/directoryAudits`, "Add service principal" | who or what added the identity (`initiatedBy`), and `ServicePrincipalProvisioningType` | `AuditLog.Read.All`; kept 30 days with P1 or P2, 7 days without |

Limits, said in the report when they apply: the audit log only reaches back as far as it is kept, so an older
identity has no event; Copilot Studio agents made before May 2026 have an app registration and may have no
agent identity; nothing documented marks an agent as published by Microsoft, so `product` means "part of a
managed solution" and not "Microsoft's"; an identity's sponsors are not read here, because the documented
permission for that read is a write permission and this skill asks for none.

## 2. Findings to look for

Each goes into the finding-chains inventory (`finding-chains.md`) with its evidence. Most are rated low, or
not rated at all, by the tools that report them.
- An agent identity that can do more than its task needs, above all the takeover permissions `exposure.py` lists.
- An agent that reads content outsiders can write **and** holds private data **and** can send or change
  something. Any two are ordinary; all three is a path with one link.
- A shared or long-lived key for a model endpoint; an AI resource reachable from any network.
- An agent whose actions are not logged, or are logged where no rule looks.
- Plugins, skills, connectors or MCP servers from a publisher nobody vetted, or that update themselves.
- An agent that can approve its own action, or a system that acts on AI output with no check (code merged,
  a ticket closed, a payment released).
- An AI system nobody owns.

## 3. Chains through an AI system

Same format as every chain (`attack-chains.md`): diagram, stage table, "who can do this now", the window. Three
patterns to reuse (`attack-chains.md`, section 3). Map stages to MITRE ATLAS as well as ATT&CK where a technique
is specific to AI: verify each ATLAS id and name on atlas.mitre.org and archive the page; never cite one from memory.

For "Would we be alerted?", the signal is rarely the instruction itself. It is what the agent then does: a read
it has never made, mail to a new outside address, a permission it grants, a burst of calls.

## 4. What this step never does

- It never sends a prompt to the organisation's AI systems, never plants content for one to read, and never
  uses one of them to look around. Each of those is a test: it goes in the test plan, for people, with written
  authorisation (`finding-chains.md`, section 4).
- It never reports a prompt or a payload that would work. It names the weakness and the fix.
- It never calls an AI system vulnerable because of what such systems can do in general. A finding is about this
  system's access, inputs, actions and logging, each in evidence.

## 5. Where it goes

- `technical.md` Part A, S11: the inventory table, the findings, the chains, and what could not be seen.
- `briefing.md`: one table, `AI system | Runs as | Can reach | Reads what outsiders can write? | Acts with nobody
  approving? | Logged and watched?`, and the count of AI systems with all three of: private data, outside
  content, a way to act.
