# ADR-016: Write the OAuth and OpenID Connect endpoints, on a library for signatures

- Status: **Accepted.** Supersedes [ADR-012](012-oidc-protocol-library.md).
- Date: 2026-12-29

**Context.** ADR-012 left the choice between two Go libraries to a run of the conformance suite. Meanwhile the scope grew: device flow, token exchange, DPoP, mutual TLS, pushed requests, workload tokens, sign-out in both channels, a tenant per issuer.

**Requirements.** OA-01 to OA-16 and TN-04; every one-time value used at most once; a request that waits for sign-in cannot be changed in the browser; opaque and signed access tokens.

**Alternatives.**

| Option | For | Against |
|---|---|---|
| zitadel/oidc | Known, used by a company | No DPoP or pushed requests; issues a code before it refuses a missing challenge; storage interface of about 30 methods that leaves the atomic part to us |
| luikyv/go-oidc | Has DPoP, pushed requests, FAPI | One maintainer, 0.x; own model of clients and sessions |
| Own endpoints on `go-jose` | One transaction per request, one model of clients; nothing between us and the database | We answer for every rule of the protocol |

**Evaluation criteria.** Who guarantees single use; fit with one transaction per request; protocols covered; how the result can be checked by others.

**Evidence.** [EXP-08](../../experiments/README.md#exp-08-oidc-libraries-in-go): with the libraries' sample storage one code was redeemed up to 27 times in parallel. So the hard part stays ours with either library. The endpoints pass the OpenID Foundation's suite: 60 passed, 16 for review, 0 failed for six plans ([conformance](../security/conformance.md)). `TestParallelRedemption` attacks codes and refresh tokens.

**Decision.** `internal/oauth` implements the endpoints. Signatures, encryption and key formats stay with `go-jose`; nothing cryptographic is written here. The conformance suite runs every week and before every release.

**Consequences.** About 2700 lines that we maintain. No library type decides how clients or tokens are stored. Implicit, hybrid and password grants do not exist in the code.

**Risks.** A mistake in a rule that the suite does not check. Reduced by tests of refusals per rule, tests with switched-off guards, and interoperability with Keycloak in both directions; an outside examination is still missing.

**Reconsider when** a certified Go library appears that leaves storage and transactions to its user, or FAPI 2 becomes a requirement that we cannot meet with reasonable effort.
