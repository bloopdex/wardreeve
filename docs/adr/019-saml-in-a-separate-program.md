# ADR-019: SAML runs in a program of its own that speaks OpenID Connect to Aegis

- Status: **Accepted.**
- Date: 2026-12-29

**Context.** Companies still bring SAML providers and old applications. SAML needs XML signatures, a frequent source of complete bypasses: `ruby-saml`, `samlify`, `node-saml`, `goxmldsig` and the SAML parts of several identity products had them in 2024 to 2026.

**Requirements.** FD-01; a flaw in XML handling must not open the database, the keys or other tenants.

**Alternatives.**

| Option | For | Against |
|---|---|---|
| Inside the server | One program to run | An XML flaw reaches everything |
| Separate bridge, OpenID Connect to Aegis | Contained: it can only say who signs in through its own connection | One more program for those who need SAML |
| Not at all; recommend Keycloak or Dex as a bridge | No code | Those who need SAML run a second identity product |

**Evaluation criteria.** Damage of a flaw in the parser; whether people without SAML pay anything for it.

**Evidence.** [Notes on SAML](../research/notes/R3-standards-security.md). `TestUpstreamRefuses` covers signature wrapping, comments in names, wrong audience, replays, expired and unsigned assertions; `TestKeycloak` signs in both ways with a real provider, also with encrypted assertions.

**Decision.** `aegis-saml` is an OpenID provider to Aegis for each SAML provider, and a client of Aegis for each SAML application. No access to the database. SHA-1 is refused unless allowed per provider; assertions encrypted without authentication (CBC) are refused when there are several providers; transient names are refused unless an attribute identifies the person.

**Consequences.** People without SAML run and expose nothing. The bridge keeps used assertion IDs in memory, so one instance runs per set of providers.

**Risks.** The bridge can claim any person of its own connection, like any provider. `crewjam/saml` has few maintainers.

**Reconsider when** the library is abandoned, or somebody needs single logout or several bridge instances.
