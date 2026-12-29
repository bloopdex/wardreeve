# ADR-017: Build the complete platform, in one coherent model

- Status: **Accepted.** Supersedes [ADR-001](001-narrow-product-scope.md) and [ADR-015](015-deferred-protocols.md) by decision of the owner.
- Date: 2026-12-29

**Context.** Phase 0 recommended a narrow product and postponed SAML, LDAP, SCIM, delegation, approvals and remote decisions. On 2026-12-29 the owner decided otherwise: the complete platform is to be built, with autonomy in technical decisions.

**Requirements.** The owner's mandate; the mandatory requirements of [requirements](../requirements.md) keep their priority over breadth.

**Alternatives.**

| Option | For | Against |
|---|---|---|
| Stay narrow | Least to protect | Not what the owner wants |
| Everything named in the mandate, including four policy engines and many databases | Long list of features | Code paths that nobody can test; several truths about one decision |
| Complete in what people need, one engine and one database underneath | Every capability shares one model, one transaction, one audit log | Some items are named "not supported" |

**Evaluation criteria.** Can each capability be tested against something real; does it share the existing model; what does it add to the attack surface.

**Evidence.** The [survey](../research/phase-0-research.md) found the gap in connected decisions, not in the number of protocols. The [compatibility matrix](../compatibility.md) states for every item what has been tried and against what.

**Decision.** The third option. Protocols and governance are built; a second policy engine and a second database are not ([ADR-024](024-one-engine-open-edges.md), [ADR-004](004-postgresql-single-store.md)). What cannot be tested here is marked as untested instead of supported.

**Consequences.** More surface than Phase 0 wanted: about 24000 lines of Go without tests. The maintenance risk R1 stays critical and is stated in the [risk register](../project/risk-register.md).

**Risks.** One maintainer for a large security product. The release stays a beta until somebody else has examined it ([ADR-025](025-beta-until-examined.md)).

**Reconsider when** a capability turns out to be unused after a year: remove it in the next major version.
