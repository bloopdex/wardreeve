# Roadmap

- Date: 2026-12-29. **Proposed.** Only Phase 0 has been authorized. Each phase needs the owner's approval to start.
- No calendar dates or durations: there is no measured basis for them in this kind of project.
- IDs such as AZ-03 refer to the [requirements](../requirements.md); their "Accepted when" column applies in full. Tasks here add only what is not there.

## Order

The ten phases of the brief are kept. I recommend a different **sequence**:

```
0 Research ─► 1 Specifications ─► 2 Foundation ─► 3 Authentication ─► 4 Authorization
                    ▲ stop?                              ▲ stop?            ▲ stop?
   ─► 7 Developer experience (1.0) ─► 8 Hardening (1.0) ─► 9 Release 1.0
   ─► 5 Distributed authorization ─► 6 Advanced features ─► 7, 8, 9 again for 2.0
```

**Why:** remote evaluation (5) and delegation (6) build on semantics that must first be proven in use. Shipping 1.0 without them gives a real user sooner and keeps the attack surface small.

**Tenants, audit and keys sit in Phase 2**, because adding them later means changing every table.

**Stop points.** After Phases 1, 3 and 4 the owner decides again whether to go on, using the conditions given there.

**Definition of Done for every phase**

1. Its requirements meet their "Accepted when" column in the automated build, with a link to the run.
2. The threat model covers everything added.
3. Decision records are updated with what was learned.
4. Documentation and the Logseq phase page match the code.
5. Known faults are listed, not hidden.

---

## Phase 0 — Research and feasibility

**Status:** done, awaiting approval. Result: CONSIDER, narrowed. [Report](phase-0-report.md).

## Phase 1 — Architecture and specifications

**Objective:** settle everything that is expensive to change, using throwaway code only.
**Depends on:** approval of Phase 0; the owner's decisions listed in the [report](phase-0-report.md#18-outstanding-decisions).

| # | Task | Accepted when |
|---|---|---|
| 1.1 | Run the OpenID conformance suite on throwaway servers built with `zitadel/oidc` and `go-oidc`, on PostgreSQL | Results of Basic and Config saved for both; ADR-012 closed. Needs Docker |
| 1.2 | In the same servers: early PKCE refusal, per-tenant issuer, `at+jwt` and opaque tokens | Each works without changing the library, or the obstacle is recorded |
| 1.3 | Write the data model: tables, keys, constraints, row-level security | Every table maps to requirements; every key contains the tenant; reviewed against R5 §4 |
| 1.4 | Write the OpenAPI description of the 1.0 management and decision API | It passes a linter; every operation names its permission |
| 1.5 | Specify the sign-in state machine, including recovery and step-up | Every transition listed; no path reaches a session without the required methods |
| 1.6 | Specify tuples, schema and how Cedar entities are built from them, with 20 worked examples | The brief's ten-condition example and the BloopLab access rules in `access.rs` files are expressible |
| 1.7 | Fix the four hard-to-undo choices: keys with tenant, revision token, issuer form, passkey domain | Written review; ADR-009 and ADR-011 accepted |
| 1.8 | Choose the product name; search registries and trademarks | Recorded owner decision |

**Deliverables:** specifications, final decision records, conformance results. **Main risks:** R9, R14, R27.
**Stop if** neither library nor a small own implementation can pass Basic and Config, or no first application has been named.

## Phase 2 — Core foundation

**Objective:** an empty but safe server: tenants, users, audit, keys and administration by API.
**Depends on:** Phase 1.

| # | Task | Accepted when |
|---|---|---|
| 2.1 | Repository, build with race detector, fuzzing, vulnerability scan, pinned actions | A deliberately introduced race and a known-vulnerable package each fail the build |
| 2.2 | PostgreSQL test kit with a real server, and failpoints | Tests can stop the server at named points |
| 2.3 | Store with tenant argument, two roles, forced row-level security, transactional upgrades | ST-01, ST-03, TN-01, TN-03 |
| 2.4 | Route list test: permission and second-tenant test for each endpoint | TN-02 fails the build when one is missing |
| 2.5 | Users, organizations, nested groups, service accounts, lifecycle | ID-01 to ID-04 |
| 2.6 | Audit with chain and checkpoints; erasure | AU-01, AU-02, ID-05 |
| 2.7 | Signing keys, wrapping, rotation | KY-01 |
| 2.8 | Configuration, public URL, metrics, logs, health | OP-03, OP-04 |
| 2.9 | First CLI: create installation, tenant and administrator; backup and restore | API-01 for these parts; restore works on a clean machine (OP-02) |

**Deliverables:** server with management API, CLI, test kit. **Main risks:** R12, R17, R18.

## Phase 3 — Authentication

**Objective:** a real application signs users in.
**Depends on:** Phase 2.

| # | Task | Accepted when |
|---|---|---|
| 3.1 | Passwords, rules, throttling | AN-01 to AN-03 |
| 3.2 | Sessions, assurance, step-up | SE-01, AN-08 |
| 3.3 | Passkeys | AN-04, by hand on Windows, Android, iOS and macOS |
| 3.4 | TOTP, recovery, change of methods | AN-05 to AN-07 |
| 3.5 | Code flow, exact redirects, single redemption, refresh families | OA-01 to OA-04 |
| 3.6 | Client credentials, access token formats, discovery to revocation, sign-out | OA-05 to OA-07, OA-09 |
| 3.7 | Consent and server-rendered pages | OA-10; WCAG 2.2 AA check on sign-in |
| 3.8 | Upstream OIDC with the guarded HTTP client | OA-08, AN-10; tried with Entra and Google |
| 3.9 | Conformance suite nightly | Basic, Config and logout profiles pass |
| 3.10 | Tenant separation of issuers | TN-04 |
| 3.11 | First application signs in on a test server | Used for two weeks; every problem recorded |

**Deliverables:** OIDC provider, sign-in pages. **Main risks:** R4, R10, R16, R22.
**Stop if** the first application is better served by an existing provider. Phases 2 and 3 alone are not a reason to exist.

## Phase 4 — Authorization engine

**Objective:** prove the core claim: one transaction, one decision, one explanation.
**Depends on:** Phase 3 for identities; tasks 4.1 to 4.4 can start after Phase 2.

| # | Task | Accepted when |
|---|---|---|
| 4.1 | Tuples, bounded traversal, roles, expiry | AZ-04, AZ-05 |
| 4.2 | Schema, facts, Cedar, strict combiner | AZ-01, AZ-02, AZ-06 |
| 4.3 | Naive reference evaluator; five properties of the model | A million generated cases without disagreement |
| 4.4 | Same-commit revocation; revision token | AZ-03, DA-02 |
| 4.5 | Versions, publication, rollback, scenarios | AZ-07, AZ-09 |
| 4.6 | Explanation | AZ-08; five people unfamiliar with the project explain a refusal correctly from it |
| 4.7 | Decision API with AuthZEN; obligations | API-02, AZ-12 |
| 4.8 | Lists and preview | AZ-10, AZ-11 |
| 4.9 | Aegis administers itself through its own engine | AD-01 |
| 4.10 | Load test on the reference deployment | NF-04 to NF-07 measured and published, whether met or not |
| 4.11 | First application uses decisions | Its hand-written rules are removed or the reason is recorded |

**Deliverables:** decision engine, preview, measured baselines. **Main risks:** R5, R13, R15.
**Stop if** AZ-01 to AZ-03 cannot be met, or the first application's rules are clearer without Aegis.

## Phase 7 — Developer experience (1.0 part)

**Objective:** a stranger can install it and connect an application.
**Depends on:** Phases 3 and 4.

| # | Task | Accepted when |
|---|---|---|
| 7.1 | Administration pages | AD-02 |
| 7.2 | Complete CLI; policy tests usable in a build | API-03 |
| 7.3 | Tested examples: Next.js, NestJS, Spring Boot | SDK-01; each refuses when Aegis is stopped |
| 7.4 | Go decision client | SDK-02 |
| 7.5 | One-command install, Compose file, guides | OP-01, ST-02, TN-06; one outside person succeeds without help |
| 7.6 | Tenant export and import; decision log | TN-05, AU-03 |

**Main risks:** R20, R21.

## Phase 8 — Hardening and verification (1.0 part)

**Objective:** find out what is wrong before others do.
**Depends on:** Phase 7.

| # | Task | Accepted when |
|---|---|---|
| 8.1 | Check every threat in the threat model against a named test | No threat without a test or a written acceptance |
| 8.2 | Fuzz redirect matching, tokens, WebAuthn and policy input | 24 hours each without a new finding |
| 8.3 | Fault injection on every state-changing operation | No permit and no split between change and audit |
| 8.4 | Drills: restore, database failover, emergency key rotation, interrupted upgrade | NF-12 met, times recorded |
| 8.5 | Load tests of all targets | NF-01 to NF-13 measured |
| 8.6 | **Outside penetration test** | Report received; critical and high findings fixed and re-tested |
| 8.7 | Practice advisory from report to release | Done once, with written times |

**Main risks:** R4, R6, R7. Without 8.6 the release is called **beta**.

## Phase 9 — Release and maintenance

**Objective:** publish 1.0 and keep it safe.
**Depends on:** Phase 8 and the owner's approval of name, licence and publication.

| # | Task | Accepted when |
|---|---|---|
| 9.1 | Signed release, SBOM, SECURITY.md, support policy | OP-05; published files checked after download on each system (BloopLab rule L2) |
| 9.2 | Self-certification at the OpenID Foundation, if the owner wants the fee and membership | Entry in the public list, or recorded decision against |
| 9.3 | Upgrade test from every released version | Runs in the build from the first release on |
| 9.4 | Maintenance rhythm: dependencies weekly, standards yearly | First cycle recorded |

**Main risks:** R7, R24, R25, R26.

## Phase 5 — Distributed authorization (2.0)

**Objective:** decisions near the application, with a stated maximum staleness.
**Depends on:** 1.0 in use, **and** a measurement showing that central decisions are not enough. Otherwise skip it.

| # | Task | Accepted when |
|---|---|---|
| 5.1 | Specify bundles, signatures, epochs and maximum age | The model of EXP-05 extended to it, with no stale permit past the limit |
| 5.2 | Change feed by long poll | No committed change skipped under parallel writes |
| 5.3 | Evaluator mode of the same program | DA-01 |
| 5.4 | Partition, clock and restore tests | Refuses past maximum age; `min_revision` honoured |

**Main risks:** stale permits; R13.

## Phase 6 — Advanced features (2.0)

**Objective:** controlled temporary access. Each task needs a user who asks for it.
**Depends on:** Phase 4 in use.

| # | Task | Accepted when |
|---|---|---|
| 6.1 | Delegation checked against the delegator at decision time | AZ-13 |
| 6.2 | Just-in-time and emergency access with approval | AZ-14 gets its criteria first |
| 6.3 | Static separation of duties | AZ-15 |
| 6.4 | Reports on unused and excessive access | AZ-16 |
| 6.5 | SCIM server | SC-01 (candidate for 1.x if a user needs it) |
| 6.6 | DPoP and PAR | OA-11, conformance profiles pass |

**Main risks:** R2, R4. SAML and LDAP stay outside this plan until a committed user appears (ADR-015).
