# Roadmap

Where the product stands against the capability groups of the mandate, and what comes next. Requirements by ID: [requirements](../requirements.md).
Versions follow [ADR-025](../adr/025-beta-until-examined.md): the number says how mature it is, not how many capabilities it has.

## Capabilities

| Group in the mandate | State |
|---|---|
| **1.x, foundation:** sign-in, sessions, OpenID Connect, tenants, roles, relationships, policies, explanation, API, command line, console, audit | Built and tested |
| **2.x, enterprise:** SAML, LDAP, SCIM, delegation, approvals, reviews, temporary access, webhooks, libraries | Built and tested; never tried with Entra, Okta, Active Directory |
| **3.x, distributed:** agents, revisions, bounded staleness, workload identity, several servers | Built and tested; one writable region |
| **4.x, mature platform:** proven by others, stable contracts over years, a wide set of integrations | **Not reached, and cannot be reached by writing code:** it needs users, time and an outside examination |

## Next

| # | What | Done when | Waits for |
|---|---|---|---|
| 1 | ~~A name~~ | **Done in beta.2:** [searched, chosen](renaming-decision.md), everything renamed, repository public. Not cleared by a lawyer | |
| – | ~~Limitations that can be solved from inside~~ | **Done in beta.3:** [report](limitation-resolution-report.md) | |
| – | ~~Whatever a search for what is missing finds~~ | **Done in 1.0.0-beta.5:** [log](../product-completion/DISCOVERY-LOG.md), [assessment](../product-completion/COMPLETION-ASSESSMENT.md) | – |
| – | ~~Languages, libraries for C# and PHP, another search~~ | **Done in 1.0.0-beta.5:** [plan](../product-evolution/EVOLUTION-PLAN.md), [assessment](../product-evolution/COMPLETION-ASSESSMENT.md) | – |
| – | ~~Pages of applications, and a console by names~~ | **Done in 1.0.0-beta.4:** [report](application-owned-auth-report.md) | – |
| – | ~~Authorization and security looked at anew~~ | **Done, not published:** [plan](../security-evolution/SECURITY-EVOLUTION-PLAN.md), [assessment](../security-evolution/COMPLETION-ASSESSMENT.md) | The owner: a version |
| 2 | An outside examination of security | Report received; serious findings fixed and tested again | **The owner:** money or a volunteer |
| 3 | A first real application | Runs for a month; what hurt is written down | **The owner** chooses it |
| 4 | 1.0.0 | 2 and 3 done | |
| 5 | Trials with Entra ID, Okta, Google, GitHub, Active Directory, phones and hardware keys | Each has a dated entry in [conformance](../security/conformance.md) | Accounts and devices |
| 6 | Self-certification at the OpenID Foundation | An entry in its list | The owner: a fee |

Each with tasks and an end that can be checked: the [plan](feature-roadmap.md). After 1.0, each only when somebody needs it:

- Signing keys and the master key in a KMS or HSM.
- FAPI 2.0 profile, run against the conformance suite; the parts are there.
- [Further languages](../product-evolution/SDK-AND-INTEGRATION-ROADMAP.md).
- Importers for OpenFGA models and Casbin policies that name what they cannot convert.
- Several stages of approval.
- [What was deferred](../product-evolution/DEFERRED-AND-REJECTED.md#deferred), with what would change the answer; and [in security](../security-evolution/DEFERRED-SECURITY-FINDINGS.md).

Not planned: a second database, a second engine inside the server, plugins, several writable regions, a disk cache for the agent, spans ([why](../adr/035-what-was-examined-and-left-out.md)). Reasons in the
[decisions](../adr/INDEX.md).

## History

Phase 0, research, ended on 2026-12-29 with "consider, narrowed" ([report](phase-0-report.md)). The owner then ordered the complete platform
([ADR-017](../adr/017-complete-platform.md)), and the phases of the first plan were carried out together.
