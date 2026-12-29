# Phase 0 research: summary, verdict and topic index

- Date: 2026-12-29. Status: complete, awaiting the owner's decision.
- Sources with URLs are in the five notes [R1](notes/R1-identity-platforms.md), [R2](notes/R2-authorization-engines.md), [R3](notes/R3-standards-security.md), [R4](notes/R4-languages-frameworks.md), [R5](notes/R5-storage-distributed.md). All were accessed on 2026-12-29. My own measurements are in [experiments](../../experiments/README.md).
- In this file, "found" means documented by a linked source or measured. Judgements are marked as mine.

## Verdict

**CONSIDER, narrowed.** Scored with the nine dimensions of source of truth §13.1. All scores are my judgement.

| Dimension | Narrow product | Full brief | Reason |
|---|---|---|---|
| Real usefulness | 6 | 6 | Six BloopLab projects hand-wrote identity code, but none asks to replace it. No named first application |
| Engineering depth | 9 | 9 | Atomic protocol steps, three-valued decisions, consistency, tenant isolation |
| Originality | 5 | 3 | Each feature exists elsewhere. Only the combination was not found in a mature open-source product |
| Technical learning | 9 | 9 | OIDC, WebAuthn, policy semantics and key management are new to the portfolio |
| Reusability | 7 | 6 | Any later server project could sign in through it |
| Feasibility | 5 | 2 | One person, ten released projects to maintain, high security load |
| Long-term value | 7 | 6 | Identity does not go out of date, but it never stops needing care |
| Ecosystem contribution | 6 | 5 | Uses real assets (below); closes no recorded edge |
| Open-source potential | 6 | 5 | Crowded field; name must change |
| **Average** | **6.7** | **5.7** | |

"Build" needs an average of 6.5, Usefulness 7 **and** Feasibility 6. The narrow product passes the average and misses both gates. The framework has no exact label for that case; CONSIDER is the closest. The full brief also risks tripping the anti-clone rule (§13.3).

**What would change the verdict**

1. Usefulness reaches 7 if the owner names one real application that will use it, for example Taissir or ThornWA. Neither has a recorded need for it today; that is unknown, not negative.
2. Feasibility reaches 6 if the owner accepts the narrow 1.0, pays for or finds an outside security review, and accepts that other projects get less time.

If neither happens, the honest result is to learn from this research and not build.

## The gap

**What already exists**

- Authorizer: Apache-2.0, one Go binary, OpenFGA inside the process since June 2026, tenants, SAML, SCIM.
- FusionAuth bought Permify in November 2025.
- Ory has offered both parts for years. Keycloak evaluates policies over its own users and has an experimental AuthZEN endpoint.
- Topaz combined policies with a relationship directory. Its company closed in 2025 because the business did not work.
- Several tiny 2026 projects (Strig, pg_cedar, Sentinel) list nearly the same engine features ([R2 §13](notes/R2-authorization-engines.md)).

**What I did not find** in a mature open-source product: users, groups and organizations that *are* the relationships used in decisions, changed in one transaction, with every decision explained across role, relationship and policy, and policy changes previewed. In Authorizer and FusionAuth the application writes the membership data a second time. Auth0's own synchronization documents that a lost event leaves access in place.

**How strong is this?** Moderate. Absence from a search is weak evidence. Commercial suites (Axiomatics, PlainID, Ping) were not studied in depth. No buyer evidence was found.

**Anti-clone test**

| Rule | Result |
|---|---|
| Is it a SaaS clone? | The full brief would be. The narrow product is not, as long as preview and explanation come before protocol breadth |
| Is it an existing tool rewritten in another language? | No. Cedar, an OIDC library and PostgreSQL are used, not rewritten |
| Is there a stated uncovered gap? | Yes, above. Narrow |

## Demand inside BloopLab

| Project | Hand-written identity or access code |
|---|---|
| Tallyset (ConfigHub) | `auth.rs`, 288 lines |
| Weftcheck (DataWeave) | `api/access.rs`, 633 lines |
| OpsPilot | `api/access.rs`, 900 lines |
| GuardChange (SecretFlow) | `policy.rs` 211 and `oidc.rs` 723 lines |
| PaperFlow | `auth.ts`, 189 lines |
| Vaultline Dashboard | Accounts and TOTP |

This shows repeated work, not demand. These tools are self-contained on purpose; making them depend on a PostgreSQL-backed identity server would harm them. The plausible users are the owner's web products (ThornWA, Taissir, HesabPro, Regard), whose needs are not recorded.

**Assets reused (source of truth §10):** real-database test kits, failpoint testing, HMAC audit chain, append-only triggers, sealed authorization state, format-freezing tests, and the release and verification pipeline. Most existing code is Rust, so with Go (ADR-002) the designs carry over but the code does not. That lowers the ecosystem score.

## Name check

| Where | Result |
|---|---|
| Same field | **Aegis Identity Software**, an identity-management vendor; current status unverified |
| Same problem | **Aegis Authenticator**, a widely used Android 2FA app, about 14,000 stars |
| Cryptography | AEGIS, a cipher family, RFC 10032 (September 2026) |
| Security frameworks | Forrester AEGIS |
| Nearly identical project | `jinwovo/aegis`, "Zero Trust IAM"; `theinventorylib/aegis`, authentication for Go |
| crates.io, npm, PyPI | `aegis` taken on all three. `aegis-iam` free on all three |
| GitHub | `aegis-iam` returned 404 |
| Trademarks | **Not searched** |

**Conclusion:** the name collides within the same field, at least as badly as the ones that led ConfigHub, DataWeave and SecretFlow to be renamed. Keep "Aegis" as a working name and choose another before any public code. This is a decision for the owner. Details: [R1 §13](notes/R1-identity-platforms.md).

## Topic index

Each topic required by the brief: what was found, what it means, where the evidence is.

### 1. IAM ecosystem

Seven main platforms and about a dozen smaller ones were studied. The category is mature, and security cost is the clearest signal: in 2026 Zitadel published 67 advisories, better-auth and Authorizer 39 each, Keycloak 18. Counts partly measure openness and auditing effort. → [R1](notes/R1-identity-platforms.md), [matrix](competitive-matrix.md)

### 2. Authentication standards

WebAuthn Level 3 became a W3C Recommendation in August 2026. NIST SP 800-63-4 (July 2025) sets the password, throttling and recovery rules that became AN-02 to AN-07. Passkeys are the strongest method that is widely available; recovery is where accounts are usually lost. → [R3 §3–5](notes/R3-standards-security.md)

### 3. OAuth and OpenID Connect

OAuth 2.1 is **still a draft** (version 18, December 2026). The published equivalent is RFC 6749 with RFC 9700, RFC 10017 and RFC 10070, so Aegis may say "aligned with the OAuth 2.1 draft" and not "compliant". The most repeated server flaw found was a code or token redeemed twice in parallel. → [R3 §1–2](notes/R3-standards-security.md), [EXP-08](../../experiments/README.md#exp-08-oidc-libraries-in-go)

### 4. SAML

The committee closed in 2023. Critical signature bypasses keep recurring in Ruby, Node, PHP and Go libraries. Entra, Okta and Google all offer OIDC. → postponed, and only ever in a separate process: [ADR-015](../adr/015-deferred-protocols.md), [R3 §6](notes/R3-standards-security.md)

### 5. Federation

Upstream identities must be keyed by connection, issuer and subject, never by email; automatic linking by email is a known takeover. Entra needs tenant plus object ID. → AN-10, [R3 §7](notes/R3-standards-security.md)

### 6. Enterprise identity

SCIM is the most valuable enterprise addition, but only if deactivation ends sessions and tokens at once. LDAP sign-in would send directory passwords through Aegis. → SC-01, FD-02, [R3 §7](notes/R3-standards-security.md)

### 7. Authorization models

Roles, relationships, attributes, context and denials can be combined in one decision, and the theory for errors and unknown values exists (XACML's extended results, Kleene logic). Nothing new needs to be invented. NIST's NGAC is the strongest conceptual ancestor for access graphs and delegation. → [authorization model](../authorization-model.md), [R2 §11](notes/R2-authorization-engines.md)

### 8. Policy engine comparison

Four engines (Cedar in three builds, OPA, Casbin, OpenFGA) answered the same 5,000 requests without a mismatch, so correctness on ordinary cases does not separate them. Missing data does: with a legal-hold flag absent, Cedar and OPA answered Allow, Casbin and OpenFGA returned errors. → [EXP-01](../../experiments/README.md), [ADR-005](../adr/005-cedar-policy-engine.md), [R2 §1–10](notes/R2-authorization-engines.md)

### 9. Policy language comparison

| | Cedar | Rego | Casbin model | OpenFGA DSL | SpiceDB schema |
|---|---|---|---|---|---|
| Typed against a schema | Yes, strict | Optional | No type check found | Relations typed | Relations typed |
| Always terminates | Yes | Yes, may be exponential | Depends on functions | Bounded by limits | Bounded by limits |
| Conflict rule | Denial wins | Author writes it | Chosen per model | "but not" only | Exclusion only |
| Attributes | Native | Native | Expressions | CEL conditions | CEL caveats |
| Relationships | Through entity parents | By hand | Shallow | Native | Native |
| Definition machine-checked | Yes, in Lean | No | No | No | No |

→ Cedar, unchanged. No own language: [R2 §3–7](notes/R2-authorization-engines.md)

### 10. Relationship authorization

Every Zanzibar-style engine examined stores tuples in SQL or key-value stores. On 990,029 tuples one recursive PostgreSQL query answered in 0.5 ms at p99. → [ADR-006](../adr/006-relationships-in-sql.md), [EXP-02](../../experiments/README.md#exp-02-relationship-traversal)

### 11. Database and storage

Databases differ in meaning, not syntax: comparison rules, default isolation, transactional upgrades. PostgreSQL alone met every need tested, and even there careless code redeemed one code twice in 39 of 40 rounds. → [ADR-004](../adr/004-postgresql-single-store.md), [EXP-03](../../experiments/README.md#exp-03-database-guarantees), [R5 §1](notes/R5-storage-distributed.md)

### 12. Programming language

Seven languages were scored; the owner then limited the choice to Go, Rust or Java, one only. Go is the only one of the three with a proven OIDC provider library **and** a native Cedar engine. Rust is a close second. → [ADR-002](../adr/002-language-go.md), [R4 A, E–G](notes/R4-languages-frameworks.md)

### 13. Framework

Go's standard HTTP server covers every need. → [ADR-003](../adr/003-http-standard-library.md), [R4 B](notes/R4-languages-frameworks.md)

### 14. SDK ecosystem

Generic OIDC libraries are downloaded far more than the SDKs of self-hosted products: `openid-client` 26.4 million a week against 0.02 million for Zitadel's client. Counts include automated installs. So Aegis ships tested examples for sign-in, one small Go decision client, and generated clients for the rest. → SDK-01, SDK-02, [R4 C](notes/R4-languages-frameworks.md)

### 15. Distributed authorization

At least nine advisories came from cached or shared decisions. OpenFGA and Keto still lack a working freshness token. A model of the options confirmed that only the primary database or a caller's token prevents stale permits. → [ADR-009](../adr/009-central-decisions-first.md), [EXP-05](../../experiments/README.md#exp-05-consistency-and-combining-rules), [R5 §2](notes/R5-storage-distributed.md)

### 16. Competitive analysis

→ [Capability matrix](competitive-matrix.md)

## Corrections to assumptions in the brief

| Brief | Finding |
|---|---|
| "OAuth 2.1 provider" | A draft, not a standard |
| Unified RBAC, ABAC and ReBAC as differentiator | Not new; several products have it |
| Independent engine or policy language as an option | Evidence is against it for one person: funded teams still publish wrong-decision flaws (OpenFGA 34 advisories, SpiceDB 21) |
| "Immutable" audit | Not achievable against the server's own administrator. "Tamper-evident with an outside copy" is |
| "Database independence" | Achievable for the application's database. For Aegis's own store it would weaken security |
| Immediate revocation everywhere | Not possible for self-contained tokens; the bound is their lifetime |

## Discrepancies in BloopLab documents

1. `BloopLab-Project-Lifecycle.md` does not exist. The source of truth says so itself; its §11 was used.
2. The brief's comprehensive vision conflicts with the narrow-scope rule (§13.3) and the feasibility rule (§13.2). Resolved by proposing the narrow product; the owner decides.
3. Some projects named in the brief are published under other names, such as ConfigHub as Tallyset, DataWeave as Weftcheck and SecretFlow as GuardChange.
4. BloopLab servers normally embed SQLite. ADR-004 departs from that and gives its reasons.

## What was not done

- No competitor product was installed. Statements about them come from documentation, source files and advisories.
- The OpenID conformance suite was not run: it needs Docker, which this machine lacks. This leaves [ADR-012](../adr/012-oidc-protocol-library.md) open.
- The Cedar proof that a denial can never fail (SymCC) was not tried. It needs the Rust tools and is not required by the proposed design.
- No measurement used the reference deployment. All numbers come from one desktop over loopback.
- Trademarks, buyers and commercial authorization suites were not researched.
