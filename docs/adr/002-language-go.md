# ADR-002: Use Go as the only implementation language

- Status: **Accepted.**
- Date: 2026-12-29
- Constraint from the owner, 2026-12-29: choose Rust, Go **or** Java, and do not mix two.

**Problem.** Which one language carries the protocol server, the decision engine, the CLI and a later remote evaluator?

**Context.** Seven languages were scored on twelve criteria, giving Go 49, Rust 46, Java 44 of 60. The scores are my judgement, and a point or two is noise ([R4 §E](../research/notes/R4-languages-frameworks.md)). The single-language rule removes the hybrid I had considered (Go server, Rust evaluator as WASM), although it worked.

**Options.** What each forces one person to write or accept:

| | Go | Rust | Java |
|---|---|---|---|
| OIDC provider core | Library, plus storage | **Write most of it**, or adopt a crate months old | Spring's, funded team |
| Cedar engine | Native port, passes its conformance corpus | Reference implementation | **Native Rust library through JNI**, three high advisories in 2026. In effect a second language |
| Policy validator | Experimental | Stable | Through JNI |
| Passkeys | Good | Good, audited | Good |
| Cryptography | Standard library, FIPS-validated module | Third-party, includes C and assembly | JDK; Argon2 separate (confirmed, EXP-04) |
| Install | One static file | One static file | Runtime or native image |
| Dependencies run code at build | No | Yes; crates attacked this way in Aug 2026 | Plugins |
| Compile-time safety | Weakest: nil, data races | Strongest | Middle |

**Proposed direction.** Go, current stable release, for everything first-party.

**Why.**

1. Go is the only one of the three where both critical parts, the OIDC protocol and the policy engine, have native libraries with a track record of more than a few months.
2. The main doubt was whether `cedar-go` is good enough without Rust. It passed all 747,738 conformance subtests and all 5,000 of my cases. With a strict combiner it closed the failing-denial hole, at 4.6 µs per decision ([EXP-01b](../../experiments/README.md#exp-01b-the-same-guard-in-go-only)).
3. The dominant flaws of 2026 were logic and atomicity, in every language including Rust. Go means fewer lines of own protocol code, which addresses that more directly than memory safety does.

**Assessment.**

- Security: smallest dependency surface; race detector and fuzzing built in. Loses Rust's compile-time guarantees.
- Performance: no measured reason to choose otherwise; hashing dominates sign-in (EXP-04).
- Operations: one file, cross-compiled.
- Compatibility: strong backward compatibility promise.
- Cost: BloopLab's released servers are mostly Rust, so its server conventions must be redone in Go. That is a staffing cost, not a technical argument, and it was left out of the scores.

**Trade-offs.** No Cedar templates (grants are tuples instead), no partial evaluation (lists re-check candidates), no SymCC proof that a denial cannot fail (the strict combiner handles it at run time). A Go evaluator cannot be embedded well in other languages, so local decisions would use a small process beside the application.

**Consequences.** `cedar-go` updates run its corpus plus Aegis's own. Data races are treated as security defects; the race detector runs on every build.

**Revisit when** `cedar-go` is abandoned or diverges from the reference; or in-process evaluation inside many languages becomes a firm requirement (then Rust); or SAML and LDAP become the main demand (then Java). **Rust is the runner-up.** Before product code exists, switching to it costs only the OIDC work named above.

**As built (2026-12-29).** The server, the agent, the command line and the SAML bridge are Go. The client libraries for TypeScript, Python and Java are written in those languages, and contain no part of the server.
