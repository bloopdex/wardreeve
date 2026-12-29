# ADR-003: Use Go's standard HTTP server without a framework

- Status: **Accepted.** Depends on ADR-002.
- Date: 2026-12-29

**Problem.** Aegis needs routing, middleware, TLS, HTTP/2, timeouts and testing. Does that require a framework?

**Context.** Since Go 1.22 the standard router matches methods and path parameters.

**Options.**

| Option | For | Against |
|---|---|---|
| `net/http` | No dependency; strongest compatibility promise; test tools included | A few helpers to write |
| chi | Thin, compatible | 7 advisories, mostly in client-IP helpers Aegis must not use anyway |
| echo, gin | Convenient | echo v4: 17 advisories, 15 in 2026; own context types |
| fiber | Fast | Not `net/http`; critical flaw in 2025 |

If ADR-002 is rejected: axum for Rust, Spring Boot for Java ([R4, Task B](../research/notes/R4-languages-frameworks.md)).

**Proposed direction.** `net/http`.

**Why.** Every requirement is met. Both OIDC libraries plug into it.

**Assessment.** Security: fewer parties in the request path. Performance: framework speed is irrelevant beside hashing and database time. Operations: one upgrade path. Compatibility: any middleware for `net/http` works. Cost: small helpers for errors, limits and CSRF.

**Trade-offs.** Conventions must be written down, since no framework imposes them.

**Consequences.** One place builds the middleware chain. A test lists all routes and fails if one has no permission and no two-tenant test (TN-02).

**Revisit when** the helpers start to look like a framework; then adopt chi.

**As built (2026-12-29).** `net/http` with its own router, two listeners and no framework.
