# ADR-001: Build a narrow product, not a comprehensive platform

- Status: **Superseded** by [ADR-017](017-complete-platform.md).
- Date: 2026-12-29

**Problem.** The vision lists about every identity feature. What should the first product be?

**Context.** Products that combine sign-in and fine-grained authorization exist: Authorizer, FusionAuth with Permify, Ory, Keycloak ([R1 §10](../research/notes/R1-identity-platforms.md)). Rauthy, mostly one person's work, took about 3.5 years to reach 0.38 without SAML, tenants or an authorization engine. In 2026 Zitadel published 67 security advisories, Authorizer 39, Keycloak 18. BloopLab's rules reject clones and ask for a narrow gap (source of truth §13.3).

**Options.**

| Option | For | Against |
|---|---|---|
| A. The full vision | Matches the brief literally | Not achievable securely by one person; competes where others lead |
| B. Narrow product: one transactional graph, explained and previewed decisions, real tenants | A gap I could not find filled in open source | Demand unverified |
| C. Authorization only, beside any identity provider | Much smaller | Loses the one-transaction property, which is the reason to exist; crowded |
| D. Contribute to Authorizer or Keycloak | Least work | Not a BloopLab project; design set by others |
| E. Do not build | Free | Leaves the learning and the six duplicated implementations as they are |

**Proposed direction.** B, keeping the vision as a direction rather than a commitment. SAML, LDAP, SCIM, delegation, approvals and remote evaluators come later, each with its own evidence.

**Why.** Each postponed protocol is attack surface not carried. The core claim can be tested by one application.

**Trade-offs.** Enterprises that need SAML on day one will not choose Aegis 1.0.

**Consequences.** The brief's 1.0 hypothesis is kept, except: custom SDKs shrink to a Go client plus examples, and distributed evaluation moves to 2.0.

**Revisit when** a real adopter needs a deferred item, or Phase 4 cannot meet AZ-01 to AZ-03.
