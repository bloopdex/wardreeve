# ADR-024: One decision engine; other systems connect over protocols

- Status: **Accepted.**
- Date: 2026-12-29

**Context.** The mandate asks for a compatibility strategy for Cedar, OPA, Casbin and OpenFGA, and for providers that can be exchanged: storage, cache, key management, audit destinations, relationship stores.

**Requirements.** Extensible with stated contracts; "do not call an item supported merely because an interface exists".

**Alternatives.**

| Option | For | Against |
|---|---|---|
| An interface with an adapter per engine | Long list of names | Engines differ in what an error, a missing fact and a list mean; the guarantees of the model hold for none of them |
| Plugins loaded into the server | Extensible | Foreign code with access to all keys |
| One engine; contracts at the network | Each contract can be tested against a stand-in | Others must speak a protocol |

**Evaluation criteria.** Do the guarantees in the [model](../authorization/README.md) survive; can the contract be versioned and tested.

**Evidence.** [EXP-01](../../experiments/README.md#exp-01-policy-engines): Cedar and OPA differ on failing rules and on missing data, in a way that changes who gets in.

**Decision.** Aegis decides with Cedar and its own relationships, only. Around it are contracts with a version: identity providers by OpenID Connect, LDAP and SAML; workloads by any issuer with a JWKS; events by signed webhooks; SMS by a small HTTP contract; mail by SMTP; decisions for others by AuthZEN; people by SCIM; keys by environment or file, which every secret store can fill. They are described in [extending](../extending.md). An application that keeps OPA or OpenFGA can still use Aegis for sign-in.

**Consequences.** No adapter for OPA, Casbin or OpenFGA: the matrix says "not supported".

**Risks.** Somebody with a large set of Rego rules cannot move without rewriting them.

**Reconsider when** a real user brings such a set: write a converter that reports what it cannot convert.
