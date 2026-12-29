# ADR-013: Sign with ES256 by default, per-tenant keys, wrapped by a key outside the database

- Status: **Accepted.** Depends on ADR-002, ADR-011.
- Date: 2026-12-29

**Problem.** Which algorithms, where do keys live, and how do they rotate?

**Context.** OpenID Connect requires RS256 support from providers. In the Storm-0558 case a key from 2016 still worked in 2023.

**Options.** Algorithms: RS256, ES256, Ed25519, ML-DSA. Storage: plain in the database, wrapped by an outside key, key service, hardware module.

**Proposed direction.** ES256 by default and RS256 on request, each key bound to one algorithm, tenant and purpose. Private keys encrypted with AES-256-GCM under a wrapping key from a file or environment variable. States: next, active, retired, destroyed. Automatic rotation every 90 days with overlap, and a practised emergency path. An interface for key services, not implemented in 1.0. Argon2id for passwords.

**Why.** ES256 signing cost 0.03 ms against 0.65 ms for RS256 (EXP-04). Ed25519 is fast, but I expect fewer OIDC clients to accept it; that was not measured. Everything is in Go's standard library except Argon2, which comes from the Go project.

**Trade-offs.** A wrapping key on the same host protects backups and database leaks, not a compromised host.

**Consequences.** Losing the wrapping key loses all signing keys and TOTP secrets, so its backup is part of installation. Post-quantum signatures are postponed; field sizes must allow them.

**Revisit when** a customer needs a key service or FIPS operation, or common OIDC clients accept ML-DSA.

**As built (2026-12-29).** Argon2id uses 32 MiB, 3 passes, 1 lane, not 64 MiB: above the floor of OWASP, and twice as many sign-ins fit into the same memory. ES256 by default, with RS256 and EdDSA; one algorithm per key. Several master keys can be given, so they can be replaced without a pause.
