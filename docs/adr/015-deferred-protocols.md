# ADR-015: Leave SAML, LDAP and SCIM out of 1.0, and SAML out of the main process for good

- Status: **Superseded** by [ADR-017](017-complete-platform.md). Depends on ADR-001.
- Date: 2026-12-29

**Problem.** Enterprise customers ask for SAML, LDAP and SCIM. When and how?

**Context.** Critical SAML signature bypasses recur in Ruby, Node, PHP and Go libraries and in identity products themselves; the standard's committee closed in 2023 ([R3 §6](../research/notes/R3-standards-security.md)). Entra, Okta and Google all offer OIDC. With LDAP sign-in, Aegis would handle directory passwords. SCIM is valuable, but needs correct deactivation first.

**Options.** All in 1.0; staged; never.

**Proposed direction.** 1.0 accepts upstream OIDC only. SCIM is the first enterprise addition (1.x). SAML and LDAP only for a committed user, SAML as a **separate bridge process** that speaks OIDC to Aegis. Never an own XML signature implementation.

**Why.** A flaw in a bridge exposes one tenant's connection. A flaw in the main process exposes the signing keys.

**Trade-offs.** Excludes customers with SAML-only providers.

**Consequences.** Upstream identities, outside IDs and connections are modelled now so these can be added without changing keys.

**Revisit when** a committed adopter cannot use OIDC.
