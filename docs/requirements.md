# Requirements specification

What was asked of the product in Phase 0, and [what became of it](#state). Requirement IDs are permanent: a dropped requirement moves to "Rejected", its ID is not reused.

**Class:** Mandatory (1.0 cannot ship without it), Important (1.0 target, may slip to 1.x with a written reason), Optional, Future, Rejected.
**Release:** 1.0, 1.x, 2.0, later.
**Basis:** B = owner's brief, M/S numbers = security requirement in [R3 §11](research/notes/R3-standards-security.md), E = experiment.
**Test:** U unit, I integration with a real PostgreSQL, P property-based, C OpenID conformance suite, T two-tenant negative test, X end-to-end, D drill.

## Identity and authentication

| ID | Requirement and rationale | Class, release | Depends | Accepted when | Security implication | Test |
|---|---|---|---|---|---|---|
| ID-01 | Users have a server-made permanent ID. Email and username are attributes, unique per tenant. *Recycled or caller-chosen IDs caused critical flaws elsewhere* (B) | Mandatory 1.0 | TN-01 | Changing the email changes no reference; no API accepts a caller-chosen ID | Prevents binding to another person's account | I, T |
| ID-02 | Lifecycle: invited, active, suspended, deleted. *Every issuer must see the state* (B, M20) | Mandatory 1.0 | ID-01 | After suspension, each of sign-in, code, refresh, introspection and check refuses on the next request | A disabled user with working tokens is a breach | I |
| ID-03 | Groups, nested, and organizations inside a tenant (B) | Mandatory 1.0 | ID-01 | Cycles do not hang or grant; membership change is visible to the next check | Nesting widens access silently | I, P |
| ID-04 | Service accounts are a separate type with no password and no interactive sign-in (B) | Mandatory 1.0 | ID-01 | A service account cannot sign in at the login page | Avoids fake human users | I |
| ID-05 | Erasure removes personal data and keeps the audit chain valid (B) | Mandatory 1.0 | AU-01 | After erasure no name, email or IP remains; chain still verifies | GDPR Art. 17 | I |
| ID-06 | Controlled merge of two accounts (B) | Future, later | AN-10 | - | Merge is an account-takeover path | - |
| AN-01 | Passwords hashed with Argon2id, at least 19 MiB, t=2, p=1; parameters stored; rehash at sign-in; concurrent hashes limited. *One unlimited burst exhausts memory* (M12, E4) | Mandatory 1.0 | - | 200 parallel sign-ins stay under the memory limit; old hashes upgrade | Offline cracking; memory exhaustion | U, I |
| AN-02 | Password rules: 15+ characters alone, 8+ with a second factor, 64+ accepted, blocklist, no composition rules, no forced rotation (M13) | Mandatory 1.0 | AN-01 | Each rule has a test; the refusal gives its reason | NIST SP 800-63B | U |
| AN-03 | Throttling per account and per authenticator with growing delay, hard limit 100, for every secret (M14) | Mandatory 1.0 | - | 1,000 parallel guesses count exactly; an outsider cannot lock a user out permanently | Brute force; denial by lockout | I, P |
| AN-04 | Passkeys: all WebAuthn §7.1 and §7.2 checks, verification flag inspected (M16) | Mandatory 1.0 | TN-04 | Each check has a failing test; one real authenticator tested by hand per platform | Strongest available factor | U, X |
| AN-05 | TOTP: each code once, secret encrypted (M15) | Mandatory 1.0 | KY-01 | The same code twice in parallel succeeds once | Replay | I |
| AN-06 | Recovery: hashed single-use codes, 24 h email limit, two methods for accounts with a second factor, always notify, end sessions (M18) | Mandatory 1.0 | AN-05 | No path from recovery to a session without the required methods | Recovery is the usual takeover path | X |
| AN-07 | Adding or removing a sign-in method needs a session at the account's highest level (M17) | Mandatory 1.0 | SE-01 | An identify-only session cannot enroll a passkey | Critical Zitadel flaw, Dec 2026 | I |
| AN-08 | Assurance level and time in tokens; step-up on request (S5) | Important 1.0 | SE-01 | `acr_values` and `max_age` force a new sign-in | Assurance never rises silently | C, X |
| AN-09 | Email links and codes as a convenience method only, never counted as a second factor | Optional 1.x | AN-06 | An MFA policy refuses them | NIST excludes email for this | I |
| AN-10 | Sign-in through an upstream OIDC provider; key is connection + issuer + subject (Entra: tenant + object ID). No automatic linking by email (M10) | Mandatory 1.0 | OA-08 | A forged or unverified email never reaches an existing account | nOAuth takeover | X |
| AN-11 | SMS codes | Rejected | - | - | Restricted by NIST; adds cost and an attack path | - |
| AN-12 | Risk-based authentication | Future, later | - | - | Needs signals Wardreeve does not own | - |

## Sessions, tokens and OAuth/OIDC

| ID | Requirement and rationale | Class, release | Depends | Accepted when | Security implication | Test |
|---|---|---|---|---|---|---|
| SE-01 | Server-side sessions: `__Host-` cookie, new ID at sign-in and step-up, idle and absolute limits, list and revoke (M19) | Mandatory 1.0 | ID-01 | A revoked session fails on the next request | Fixation, theft | I, X |
| SE-02 | Limit on concurrent sessions per user | Optional 1.x | SE-01 | - | - | I |
| OA-01 | Authorization code flow with PKCE S256 for **every** client; request without a challenge refused at the authorization endpoint (M1, M2, E8) | Mandatory 1.0 | - | Conformance passes; downgrade tests fail closed | Code interception | C, I |
| OA-02 | Exact redirect URI match; only the port of a loopback URI may differ (M3) | Mandatory 1.0 | OA-01 | Traversal, case, wildcard and userinfo variants refused | Redirect theft | U, P |
| OA-03 | A code is redeemed at most once, by one conditional update, bound to client, redirect, challenge and tenant, valid 60 s or less. Reuse revokes what it issued (M4, E3, E8) | Mandatory 1.0 | ST-01 | 32 parallel redemptions, 1,000 rounds: never more than one success | The most repeated OAuth server flaw of 2026 | I, P |
| OA-04 | Refresh token rotation with family revocation, atomic, idle and absolute expiry (M5) | Mandatory 1.0 | OA-03 | Parallel use of one token never yields two families | Token theft | I, P |
| OA-05 | Client credentials with `private_key_jwt` (issuer-only audience, replay check) or a secret shown once and stored hashed (M8, S3) | Mandatory 1.0 | ID-04 | Token-endpoint URL as audience refused | Audience injection | I |
| OA-06 | Access tokens: `at+jwt` for one audience, 5 min default, or opaque. The client setting decides (M6, M7, S2) | Mandatory 1.0 | KY-01 | Each token kind is refused where another is expected | Token substitution | U, I |
| OA-07 | Discovery, JWKS, UserInfo, introspection, revocation, `iss` in all responses (M9, M25, S1) | Mandatory 1.0 | OA-01 | Conformance passes; introspection hides others' tokens | Mix-up, disclosure | C |
| OA-08 | One guarded HTTP client for all outgoing calls: IP check after resolution, no redirects, size and time limits (M23) | Mandatory 1.0 | - | Private, link-local and rebinding addresses refused | SSRF | U, I |
| OA-09 | Sign-out started by the application, and back-channel sign-out (S4) | Important 1.0 | SE-01 | Conformance logout profiles pass | - | C |
| OA-10 | Consent for third-party clients; skipped only for clients the tenant marks as its own (B) | Mandatory 1.0 | OA-01 | The page shows client, tenant and access; cannot be framed | Consent phishing | X |
| OA-11 | DPoP, then PAR | Future, 1.x | OA-06 | - | Binds tokens to a key | C |
| OA-12 | Client ID Metadata Documents, for AI agent clients | Built after beta.4 | OA-08 | - | Fetches attacker-named URLs | - |
| OA-13 | Device authorization grant | Future, 2.0 | - | - | Actively phished; needs a risk assessment first | - |
| OA-14 | Workload federation: accept a token from a configured outside issuer | Future, 1.x | OA-08 | - | Match permanent IDs, not names | - |
| OA-15 | General token exchange, mutual TLS, FAPI, ID-JAG | Future, later | - | - | Each widens the token surface | - |
| OA-16 | Implicit, hybrid and password grants | Rejected | - | - | RFC 9700 §2.4, RFC 10017 §7.2 | - |
| OA-17 | Open dynamic client registration | Rejected | - | - | Anonymous writes; superseded by OA-12 | - |

## Authorization

| ID | Requirement and rationale | Class, release | Depends | Accepted when | Security implication | Test |
|---|---|---|---|---|---|---|
| AZ-01 | One check evaluates roles, relationships, attributes, context and denials together, as specified in the [model](authorization/README.md) (B) | Mandatory 1.0 | ID-03 | The brief's ten-condition example works in one call | Split decisions leave gaps | I, P |
| AZ-02 | Errors, timeouts, limits and missing facts always refuse (E1, E5) | Mandatory 1.0 | AZ-01 | Fault injection at every step never yields a permit | Fail-open is the worst failure here | P, I |
| AZ-03 | Identity, membership and relationship changes commit together, and the next check sees them. *This is the product's main claim* | Mandatory 1.0 | ST-01 | Revoke then check, 10,000 times in parallel load: no stale permit | Revocation gap | I, P |
| AZ-04 | Roles scoped to tenant, organization, application or resource; nesting; expiry (B) | Mandatory 1.0 | AZ-01 | An expired assignment stops at its time without a job running | - | I |
| AZ-05 | Relationship tuples with declared inheritance and hard limits on depth, size and time (B, E2) | Mandatory 1.0 | AZ-01 | Cycles end; exceeding a limit refuses with a reason | Resource exhaustion | I, P |
| AZ-06 | Typed schema; policies validated before publication (B) | Mandatory 1.0 | AZ-01 | Misspelled attribute and wrong type refused at publish | Silent rule failure | U |
| AZ-07 | Policy versions are immutable; draft, validate, publish, roll back; author and publisher can be required to differ (B) | Mandatory 1.0 | AZ-06 | Rollback takes effect on the next check | A bad policy is an outage or a breach | I |
| AZ-08 | Explanation per decision, behind its own permission (B) | Mandatory 1.0 | AZ-01 | Each reason code has a test; full reason hidden from ordinary callers | Reasons leak data | I |
| AZ-09 | Policy scenarios run as tests before publication (B) | Mandatory 1.0 | AZ-07 | A failing scenario blocks publication | - | I |
| AZ-10 | Preview: who gains and loses access under a draft (B) | Important 1.0 | AZ-09 | Known differences in a seeded set are all reported, with coverage counts | Must not overstate certainty | I |
| AZ-11 | "Who can access this?" and "what can this principal access?" (B) | Important 1.0 | AZ-05 | List and check agree on every item | List/check disagreement is a known flaw class | P |
| AZ-12 | Obligation contract with `reauthenticate` and `mask_fields`; refused if the caller does not support it (B) | Important 1.0 | AZ-01 | An unaware caller gets a refusal | Wardreeve cannot verify enforcement | I |
| AZ-13 | Delegation, checked against the delegator at decision time (B) | Future, 2.0 | AZ-03 | Delegator loses access: delegate loses it on the next check | Privilege escalation | P |
| AZ-14 | Just-in-time and emergency access, approvals (B) | Future, 2.0 | AZ-13 | - | - | - |
| AZ-15 | Static separation of duties, enforced in the assignment transaction (B, E3) | Future, 2.0 | AZ-04 | Parallel conflicting assignments never both commit | Write skew | I, P |
| AZ-16 | Unused, redundant and excessive access reports (B) | Future, 2.0 | AZ-11 | - | Suggestions only | - |
| AZ-17 | Relationship-aware policy priority numbers | Rejected | - | - | Order-dependent meaning; use `unless` | - |
| AZ-18 | A custom policy language | Rejected | - | - | ADR-005 | - |

## Tenancy, storage and keys

| ID | Requirement and rationale | Class, release | Depends | Accepted when | Security implication | Test |
|---|---|---|---|---|---|---|
| TN-01 | The tenant is part of every key, unique constraint and foreign key (M11) | Mandatory 1.0 | - | A schema test fails if any tenant table lacks it | Tenant escape | I |
| TN-02 | Every endpoint has an automated test with a second tenant | Mandatory 1.0 | TN-01 | An endpoint without one fails the build | Same | T |
| TN-03 | Forced row-level security as a second barrier; the server's database role does not own the tables (E3) | Mandatory 1.0 | TN-01 | No tenant set: zero rows | Same | I |
| TN-04 | Each tenant has its own issuer and signing keys; its domain is fixed before the first passkey | Mandatory 1.0 | KY-01 | Tenant A's token is refused by B at every endpoint | Token reuse across tenants | T |
| TN-05 | Tenant export and import | Important 1.0 | TN-01 | A tenant moves between installations and still works | Restore of one tenant depends on it | D |
| TN-06 | Test and production as separate tenants (B) | Mandatory 1.0 | TN-01 | Documented; no special code | - | - |
| ST-01 | PostgreSQL 18 or newer, only (E2, E3) | Mandatory 1.0 | - | The server refuses to start on an older version | Semantics differ between databases | I |
| ST-02 | Wardreeve never touches the application's database (B) | Mandatory 1.0 | - | Integration guide needs no database access | - | X |
| ST-03 | Upgrades run in a transaction; each release upgrades from the previous one | Mandatory 1.0 | ST-01 | An interrupted upgrade leaves the old version working | - | I, D |
| ST-04 | More than one supported database | Rejected | - | - | Multiplies the security test matrix | - |
| KY-01 | Signing keys: next, active, retired, destroyed. Wrapped by a key held outside the database. Overlapping rotation. Never shared between purposes (M24) | Mandatory 1.0 | - | Rotation causes no failed verification; emergency rotation drill passes | Key theft forges everything | I, D |
| KY-02 | Key service (KMS) or PKCS#11 wrapping | Future, 1.x | KY-01 | - | - | - |

## Audit, administration and integration

| ID | Requirement and rationale | Class, release | Depends | Accepted when | Security implication | Test |
|---|---|---|---|---|---|---|
| AU-01 | An audit record in the same transaction as every security change; no secrets; opaque subject IDs (M27) | Mandatory 1.0 | ST-01 | Killing the server mid-change never separates change and record | Repudiation | I |
| AU-02 | Hash chain per tenant with signed checkpoints for export. Described as "tamper-evident", never "immutable" | Mandatory 1.0 | AU-01 | An edited or removed record is detected against an exported checkpoint | An administrator can rewrite a chain without an outside copy | I |
| AU-03 | Decision log with masking, sampling and retention per tenant | Important 1.0 | AZ-01 | Off by default for permits, on for refusals | Personal data volume | I |
| AD-01 | Administrators cannot grant what they do not hold; platform and tenant administration are separate; administrators need a passkey (M26) | Mandatory 1.0 | AZ-01 | Escalation tests for each role pair | Administrator compromise | I, T |
| AD-02 | Administration pages for users, organizations, clients, sessions, roles, policies, preview, access explorer and audit (B) | Mandatory 1.0 | API-01 | WCAG 2.2 AA checks pass; the main tasks work by keyboard | Strict CSP | X |
| AD-03 | Visual policy editor | Future, later | AD-02 | - | - | - |
| API-01 | Versioned REST management API described by OpenAPI (B) | Mandatory 1.0 | - | The build fails if code and description differ | - | I |
| API-02 | Decision API: AuthZEN 1.0, plus a native form with explanation and revision | Mandatory 1.0 | AZ-01 | AuthZEN examples pass; deny is the default on any error | - | I |
| API-03 | CLI for administration, policy tests, backup and key rotation (B) | Mandatory 1.0 | API-01 | Everything in the install guide works without the web pages | - | X |
| API-04 | Signed webhooks | Important 1.x | OA-08 | - | SSRF, replay | I |
| API-05 | gRPC | Optional, later | - | A measured need | - | - |
| SDK-01 | Sign-in through standard OIDC libraries, with tested examples for Next.js, NestJS and Spring Boot. *These match the owner's own applications* | Mandatory 1.0 | OA-07 | Examples run in the build | Fewer custom SDKs | X |
| SDK-02 | Decision client in Go; clients for other languages generated from OpenAPI | Important 1.x | API-02 | A client treats any failure as refusal | Fail-open in clients | U |
| DA-01 | Remote evaluator with signed bundles, maximum age and `min_revision` | Future, 2.0 | AZ-03 | Partition tests: refuses past the maximum age | Stale access | P, D |
| DA-02 | Revision token returned by every authorization write from 1.0 | Mandatory 1.0 | AZ-03 | Survives restore by changing epoch | Adding it later breaks the API | I |
| SC-01 | SCIM server; deactivation ends sessions, tokens and keys in one transaction | Future, 1.x | ID-02 | - | Outside IDs must never become internal keys | - |
| FD-01 | SAML, through a separate bridge process | Future, on demand | AN-10 | - | Recurring critical bypasses | - |
| FD-02 | LDAP or Active Directory sign-in | Future, on demand | - | - | Wardreeve would handle directory passwords | - |

## Operations and supply chain

| ID | Requirement and rationale | Class, release | Depends | Accepted when | Security implication | Test |
|---|---|---|---|---|---|---|
| OP-01 | One binary and one PostgreSQL; the documented install takes one command after configuration | Mandatory 1.0 | ST-01 | Clean-machine install test | - | X |
| OP-02 | Backup and restore documented and rehearsed; the wrapping key is backed up separately | Mandatory 1.0 | KY-01 | Restore drill meets NF-12 | A backup with its key is a full breach | D |
| OP-03 | Public URL comes from configuration, never from the request; forwarded headers only from listed proxies (M22) | Mandatory 1.0 | - | Forged `Host` does not change any link | Reset-link poisoning | I |
| OP-04 | Metrics, structured logs, health checks, optional OpenTelemetry export | Mandatory 1.0 | - | No token or password appears in any log during the test suite | Secret leakage | I |
| OP-05 | Signed releases, SBOM, pinned build actions, SECURITY.md, private reporting, advisory process (S10) | Mandatory 1.0 | - | A release can be verified from the documentation alone | Supply chain | - |

## Non-functional targets

These are **starting targets**, not measurements. Reference deployment (RD): two instances with 2 vCPU, PostgreSQL with 4 vCPU and 16 GB, same zone, 100,000 users, 1 million tuples, open-loop load at half of saturation. The last column says what Phase 0 measured; those runs used one desktop on loopback.

| ID | Target | Justification | How to measure | Known so far |
|---|---|---|---|---|
| NF-01 Password sign-in | p95 under 500 ms, server side | People notice more; hashing takes 80–200 ms of it | RD load test | Argon2id 64 MiB/t3: 86 ms on the desktop |
| NF-02 Token issuance | p95 under 50 ms | Machine clients call often | RD, client credentials | ES256 signature: 0.03 ms |
| NF-03 Introspection | p95 under 20 ms | Called per request by some APIs | RD | Not measured |
| NF-04 Check, uncached | p50 under 5, p95 under 20, p99 under 50 ms | It is added to every application request; Auth0 publishes 19.5 ms p95 uncached at far larger scale | RD, 1,000 checks/s | Facts 0.34/0.46/0.50 ms, evaluation 0.005/0.010/0.018 ms |
| NF-05 Policy compile and validate | Under 1 s for 500 policies | Editing must feel immediate | Benchmark in the build | **Baseline to be set in Phase 4** |
| NF-06 Traversal | Depth 25, 10,000 nodes, 100 ms hard limit | Real nesting is shallow; the limit stops abuse | Shapes of EXP-02 | 64-level chain 0.4 ms; 2,000 groups 4.5 ms |
| NF-07 Throughput | 1,000 checks/s on RD | One mid-size application | Saturation test | **Baseline to be set in Phase 4** |
| NF-08 Password sign-ins | At least 10/s per vCPU | Keycloak publishes 15/s with cheaper hashing | Saturation test | 275/s on 16 threads at 19 MiB, hashing only |
| NF-09 Concurrent sessions | 500,000 rows with no change to NF-03 | Five per user | Seeded load test | **Baseline to be set in Phase 3** |
| NF-10 Revocation | Next request for sessions, opaque tokens and checks. At most the token lifetime (5 min) for self-contained tokens | No design can do better offline | AZ-03 test | Model checked, EXP-05 |
| NF-11 Policy distribution | Next check centrally. Remote (2.0): p95 under 5 s, refuse past 60 s | Vendors describe "seconds" | Partition test | Model checked, EXP-05 |
| NF-12 Availability and recovery | 99.9% as a design objective; lose at most 5 min; recover within 1 h | The operator controls most of it; needs WAL archiving | Quarterly drill | Not measured |
| NF-13 Memory | Under 256 MB idle, under 1 GB in the sign-in burst test | Small-server users; Rauthy reports far less | Build job | Not measured |
| NF-14 Tenant isolation | Zero cross-tenant results in the two-tenant suite over 100% of endpoints | Not negotiable | TN-02 | Row-level security probe passed, EXP-03 |

## State

As of the work after 1.0.0-beta.4. *Met* means that the acceptance above is checked by the named test in the pipeline.

| ID | State | Test |
|---|---|---|
| ID-01 | Met | `TestSCIM`, `TestTenantInEveryKey` |
| ID-02 | Met; with the exception of signed access tokens until they expire | `TestPermissionsAreEnforced`, `TestRefresh`, `TestLimitsAndFailuresRefuse` |
| ID-03 | Met | `TestScenarios`, `TestDatabaseAgreesWithReference` |
| ID-04 | Met | `TestPasswordSignIn`, `TestClientAuthentication` |
| ID-05 | Met | `TestChain` |
| ID-06 | Not built |  |
| AN-01 | Met; 32 MiB, 3 passes | `TestHashes`, `TestLoad` |
| AN-02 | Met | `TestPasswordRules` |
| AN-03 | Met | `TestThrottleCountsParallelGuesses`, `TestStrangerCannotLockOut` |
| AN-04 | Met in software; **no real authenticator tried** | `TestPasskeys`, `TestConsole` |
| AN-05 | Met | `TestSecondFactorCodesWorkOnce`, `TestBoxBinding` |
| AN-06 | Met | `TestRecovery`, `TestLinksWorkOnceInParallel` |
| AN-07 | Met | `TestOwnAccount` |
| AN-08 | Met | `TestLoginAndConsent`, `TestConformance` |
| AN-09 | Met | `TestEmailCodes` |
| AN-10 | Met | `TestLinking`, `TestOpenIDProvider`, `TestFederation` |
| AN-11 | Rejected in Phase 0; asked for by the mandate: built, off by default (ADR-022) | `TestSecondFactorCodesWorkOnce` |
| AN-12 | Built with signals of its own | `TestRiskAsksForMore` |
| SE-01, SE-02 | Met | `TestSessionLimits`, `TestSignInPages` |
| OA-01, OA-02 | Met; confidential clients can be exempted from PKCE one by one | `TestAuthorizeRefusals`, `TestCodeMisuse` |
| OA-03, OA-04 | Met | `TestParallelRedemption`, `TestRefresh` |
| OA-05 | Met | `TestClientAuthentication` |
| OA-06 | Met | `TestCodeFlow`, `TestContract` |
| OA-07 | Met | `TestConformance`, `TestIntrospectionRevocationExchange` |
| OA-08 | Met | `TestAddresses`, `TestResolvedAddressIsChecked`, `TestNoRedirectsAndSizeLimit` |
| OA-09 | Met | `TestLogout`, `TestConformance` |
| OA-10 | Met | `TestLoginAndConsent` |
| OA-11 | Met | `TestDPoP`, `TestPushedRequests` |
| OA-12 | Met, following a draft: [ADR-043](adr/043-clients-that-nobody-registers.md) | `TestPublishedClient`, `TestMCPClient` |
| OA-13 | Met | `TestDeviceFlow` |
| OA-14 | Met | `TestClientAuthentication` |
| OA-15 | Token exchange and mutual TLS met; FAPI and ID-JAG not built | `TestMutualTLS`, `TestIntrospectionRevocationExchange` |
| OA-16, OA-17 | Kept out | `TestAuthorizeRefusals`, `TestRegistration` |
| AZ-01 | Met | `TestScenarios`, `TestEngineAgreesWithReference` |
| AZ-02 | Met | `TestLimitsAndFailuresRefuse`, `TestFailingForbidRefuses` |
| AZ-03 | Met | `TestRevokedAccessIsGoneAtOnce` |
| AZ-04 | Met | `TestExpiryNeedsNoJob`, `TestScenarios` |
| AZ-05 | Met; 100 ancestors, 10000 memberships | `TestLimitsAndFailuresRefuse` |
| AZ-06 | Met | `TestCompileFindsMistakes` |
| AZ-07 | Met | `TestPolicyLifecycle` |
| AZ-08 | Met | `TestExplanationShowsThePath`, `TestDecisions` |
| AZ-09 | Met | `TestPolicyLifecycle` |
| AZ-10 | Met; a sample of recorded questions | `TestPreviewReportsChangedAnswers` |
| AZ-11 | Met | `TestDatabaseAgreesWithReference` |
| AZ-12 | Met, with more kinds | `TestCombineObligationsIsOrderFree`, `TestDecisions` |
| AZ-13 | Met | `TestDelegation` |
| AZ-14 | Met | `TestTemporaryAccess`, `TestEmergency`, `TestApprovedOperation` |
| AZ-15 | Met | `TestSeparationOfDutiesUnderConcurrency` |
| AZ-16 | Met | `TestReviewAndAnalysis`, `TestFindings` |
| AZ-17, AZ-18 | Kept out |  |
| TN-01, TN-02, TN-03 | Met | `TestTenantInEveryKey`, `TestTwoTenants`, `TestRowSecurity` |
| TN-04 | Met | `TestTenantsDoNotMix`, `TestRouting` |
| TN-05 | Met | `TestExportAndImport` |
| TN-06 | Met; [integration](integrations/README.md#6-test-it) |  |
| ST-01 | Met | `TestOpenRefusesPrivilegedRole`; the check of the version itself has no test against an older server |
| ST-02 | Met | `TestExamples` |
| ST-03 | Met: from each published version | `TestMigrateTwice`, `TestUpgrade` |
| ST-04 | Kept out |  |
| KY-01 | Met | `TestLifecycle`, `TestBoxBinding` |
| KY-02 | Not built |  |
| AU-01, AU-02 | Met | `TestChain`, `TestAppendOnly` |
| AU-03 | Met; refusals and, if wanted, permits; no sampling | `TestDecisions` |
| AD-01 | Met; a second factor is required, not necessarily a passkey | `TestNoEscalation`, `TestPolicyRequiresSecondFactor` |
| AD-02 | Met; checked by axe-core, not by people who depend on it | `TestConsole` |
| AD-03 | Not built |  |
| API-01, API-02 | Met | `TestOpenAPIDocument`, `TestAuthZEN`, `TestConformance` |
| API-03 | Met | `TestCommandLine` |
| API-04 | Met | `TestDeliverWebhook`, `TestWebhookSignature` |
| API-05 | Not built |  |
| SDK-01 | Met, except that Next.js is tried as a function only: examples in six languages, and [frameworks](integrations/frameworks.md) with NestJS and Spring Boot among them | `TestExamples`, `TestContract` |
| SDK-02 | Met, in six languages, written by hand | `TestContract` |
| DA-01, DA-02 | Met | `TestAgent`, `TestReplicaFollows`, `TestRestored` |
| SC-01 | Met | `TestSCIM`, `TestSCIMAndAdministrators` |
| FD-01, FD-02 | Met; see the limits in [compatibility](compatibility.md) | `TestSAML`, `TestUpstreamRefuses`, `TestLDAP` |
| OP-01, OP-02 | Met; the time of a restore was not measured | `scripts/compose-test.sh` |
| OP-03 | Met | `TestRouting`, `TestCallerAddress` |
| OP-04 | Met; the caller's trace is in the logs, no OpenTelemetry export | `TestLimitAndMetrics`, `TestSignInPages`, `TestTrace` |
| OP-05 | Met | `scripts/release-smoke.sh` |
| NF-01 to NF-10, NF-13 | [Performance](performance.md) | `TestLoad` |
| NF-11 | Met on one machine | `TestAgent` |
| NF-12 | **Not measured.** It depends on the operator's PostgreSQL |  |
| NF-14 | Met | `TestTwoTenants` |
