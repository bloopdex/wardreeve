# ADR-011: Separate tenants from organizations; give each tenant its own issuer and keys

- Status: **Accepted.** Depends on ADR-004.
- Date: 2026-12-29

**Problem.** How are customers separated, and how are groups inside a customer modelled?

**Context.** Critical cross-tenant flaws in Entra, Zitadel and Casdoor came from lookups without the tenant, tenants read from headers, or shared signing keys ([R5 §4.5](../research/notes/R5-storage-distributed.md)). authentik removed its schema-per-tenant feature in 2026.11.

**Options.** Shared tables with a tenant key; one schema per tenant; one database per tenant. One level or two.

**Proposed direction.** Two levels. A **tenant** is a security boundary with its own users, issuer, keys, policies and audit chain. An **organization** is a member group inside a tenant. Shared tables, tenant in every key and foreign key, forced row-level security as a second barrier.

**Why.** Shared tables keep one upgrade and one connection pool. Own keys mean a token from tenant A fails signature checking in B even if another check is forgotten.

**Trade-offs.** Restoring one tenant needs export and import. A person in two tenants is two users.

**Consequences.** The runtime role does not own tables. The tenant is set per transaction. The tenant's domain is permanent after the first passkey.

**Revisit when** a customer needs physical separation: run a second installation first.

**As built (2026-12-29).** Host names of tenants are built too, with proof by DNS.
