# Risk register

- Date: 2026-12-29. Probability and impact are my judgement: L low, M medium, H high.
- Severity: Critical = H×H, High = H×M or M×H, Medium = M×M, L×H or H×L, Low = the rest.
- Single attacks are in the [threat model](../threat-model.md). This file holds the risks to the project.

| ID | Kind | Risk | P | I | Severity | Mitigation | How it is validated |
|---|---|---|---|---|---|---|---|
| R1 | Solo feasibility | One person cannot build and keep safe an identity server beside ten released projects | H | H | **Critical** | Narrow 1.0 (ADR-001); stop points after Phases 1, 3 and 4; libraries for protocols and policies | At each stop point compare finished requirements with plan; stop if other projects' security alerts go unanswered |
| R2 | Scope | The comprehensive vision creeps back in | H | M | **High** | Every new capability needs a requirement ID, a user and removal of something else | Requirements file is the only source of scope; reviewed at each phase end |
| R3 | Scope | Nobody uses it, including the owner | H | M | **High** | Name a first real application before Phase 2 | That application runs sign-in in Phase 3 and decisions in Phase 4 |
| R4 | Security | A flaw in sign-in, tokens or tenants compromises every connected application | M | H | **High** | Requirements marked Mandatory; concurrency, two-tenant and fault tests; no user data before outside review | Penetration test by someone else before 1.0 |
| R5 | Security | Facts loaded for a decision are incomplete, so a denial does not fire | M | H | **High** | One snapshot; limits give "indeterminate"; strict combiner (ADR-007) | Naive reference evaluator compared on generated cases every build |
| R6 | Security | No money or person for an outside review | M | H | **High** | Decide the budget at Phase 1; without a review, publish as beta and say so | Signed agreement or a recorded decision before Phase 8 |
| R7 | Security | Vulnerability reports arrive faster than one person can answer (Zitadel: 67 advisories in 2026) | M | H | **High** | Small surface; private reporting; stated support limits; fuzzing before others do it | Practice run of an advisory in Phase 8; response times recorded |
| R8 | Technical | `cedar-go` falls behind or is abandoned; its validator is experimental | M | M | Medium | Pinned version; corpus in every build; engine used from one package | Quarterly check of releases against the Rust reference |
| R9 | Technical | The OIDC library does not fit tenants, early PKCE refusal or token formats | M | M | Medium | Two candidates and a fallback (ADR-012) | Conformance run in Phase 1, before any product code |
| R10 | Technical | Code or refresh token redeemed twice under load | M | H | **High** | One conditional update; library storage samples not used | 32 parallel clients, 1,000 rounds, every build (OA-03) |
| R11 | Technical | Data races in Go corrupt a decision | L | H | Medium | Race detector, no shared mutable state in `authz` | Race-enabled test run every build |
| R12 | Architectural | One database is a single point of failure for sign-in and all decisions | M | H | **High** | Documented PostgreSQL failover; refusal on outage; stated plainly to users | Failover and restore drills (NF-12) |
| R13 | Architectural | Central checks add too much delay for some applications | M | M | Medium | Batch checks; remote evaluator in 2.0 | Load test in Phase 4 against NF-04, on the reference deployment |
| R14 | Architectural | Early choices prove expensive to undo: tenant in keys, revision token, issuer form, passkey domain | L | H | Medium | All four fixed in Phase 1 specifications | Written review of these four before Phase 2 |
| R15 | Performance | Large groups or deep nesting exceed limits | M | M | Medium | Hard limits; precomputed group nesting as next step (ADR-006) | Shapes of EXP-02 with a real customer model |
| R16 | Performance | Password hashing exhausts memory in a sign-in burst | M | M | Medium | Limit on concurrent hashes (AN-01) | Burst of 200 parallel sign-ins under a memory limit |
| R17 | Operational | The wrapping key is lost, or is stored with the backup | M | H | **High** | Installer forces a separate key backup; restore instructions start with the key | Restore drill on a clean machine (OP-02) |
| R18 | Operational | An upgrade breaks sign-in for all applications | M | H | **High** | Upgrades in one transaction; upgrade tests from every release | Interrupted-upgrade test; upgrade from released database copies |
| R19 | Operational | PostgreSQL requirement discourages small users | M | L | Low | Compose file; honest documentation | Feedback from the first adopter |
| R20 | Integration | Applications treat an error as permission | M | H | **High** | Clients refuse by default; `decision` always present | Test each example with Aegis stopped |
| R21 | Integration | Applications send wrong attributes, giving wrong decisions | M | M | Medium | Typed request schema; recorded as "stated by client" | Negative tests in examples |
| R22 | Integration | Upstream providers differ from the standard (Entra issuer template) | M | M | Medium | Fixed tenant issuer per connection; `/common` refused | Manual test with Entra and Google accounts before 1.0 |
| R23 | Maintenance | Standards move: OAuth 2.1, AuthZEN obligations, passkeys | H | L | Medium | Build on published RFCs; drafts behind version flags | Yearly standards check, recorded in R3 |
| R24 | Maintenance | A dependency is compromised or abandoned | M | H | **High** | Few dependencies; pinned; no code at build time in Go | Vulnerability scan every build; dependency list reviewed per release |
| R25 | Maintenance | EU Cyber Resilience Act duties apply if Aegis is sold | M | M | Medium | Decide business form before a paid edition; get legal advice | Recorded owner decision ([R3 §10](../research/notes/R3-standards-security.md)) |
| R26 | Scope | The name causes confusion or a legal claim | H | M | **High** | Rename before any public code | Registry, web and trademark search for the new name |
| R27 | Solo feasibility | Learning Go for BloopLab's servers slows the start | M | M | Medium | Phase 1 test program is the learning step | Owner's judgement at the end of Phase 1; Rust is the runner-up |

## The five that decide the project

1. **R1 and R3 together.** Too much work for no user is the likeliest way this fails. Both are cheap to test early.
2. **R4 with R6.** An identity server nobody else reviewed should not hold other people's accounts.
3. **R5.** The core claim depends on complete facts. It gets the strongest tests.
4. **R10.** Easy to get wrong, and this phase reproduced it with two libraries' sample storage.
5. **R17.** One lost file locks out every application.
