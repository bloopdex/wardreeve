# ADR-012: Use an existing Go library for the OIDC protocol, chosen by a conformance test

- Status: **Superseded** by [ADR-016](016-own-protocol-endpoints.md). The final choice between two libraries is deliberately left open. Depends on ADR-002.
- Date: 2026-12-29

**Problem.** Write the OAuth/OIDC server, or build on a library?

**Context.** 1.0 needs code with PKCE, refresh, client credentials, discovery, introspection, revocation and sign-out. DPoP and PAR come later.

**Options.**

| | zitadel/oidc 3.57 | luikyv/go-oidc 0.27 | Own code |
|---|---|---|---|
| Behind it | A company; about 1,900 stars | One person; 118 stars; 0.x | One person |
| Certification | As relying party only | Basic and FAPI 1, on older versions | None |
| DPoP, PAR | Not listed | Yes | To write |
| PKCE missing | Code issued, refused later | Refused at once | To write |
| Redeems a code once | Only if Aegis's storage does it | Only if Aegis's storage does it | Aegis |
| Past flaws | Alterable opaque tokens, fixed in 3.47 | None found; little scrutiny | - |

**Proposed direction.** `zitadel/oidc` as first candidate, `go-oidc` as second. At the start of Phase 1 both run the OpenID conformance suite with a throwaway PostgreSQL store. The winner must pass Basic and Config and allow the early PKCE check, custom token formats and per-tenant issuers. If neither does, write the endpoints for this small set of flows on top of `go-jose`.

**Why the choice is open.** Documentation cannot settle it, and the suite needs Docker, which this machine lacks. Choosing now would be a guess.

**Assessment.** Security: protocol parsing from a used library, but **atomic use is Aegis's job either way**. With the sample storage, 32 parallel requests redeemed one code up to 27 times; with atomic storage, once ([EXP-08](../../experiments/README.md#exp-08-oidc-libraries-in-go)). Performance: not a factor. Operations: none. Compatibility: conformance suite nightly. Cost: Aegis must add DPoP itself if zitadel's library wins.

**Trade-offs.** Dependence on one company or one person.

**Consequences.** The library stays behind the `oidc` package and its types do not leak out, so it can be replaced.

**Revisit when** the test ends, or the chosen library is unmaintained for three months.
