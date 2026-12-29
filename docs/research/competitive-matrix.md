# Competitive capability matrix

- Date: 2026-12-29. No product was installed or tested; cells come from vendor documentation, source files, release data and advisories.
- **Sources:** each column heading links to the section with the URL behind every cell.
- "?" = not established. "Paid" = only in a paid tier. Advisory counts are those published on GitHub; they measure openness and auditing effort as well as quality.

## Identity platforms you can run yourself

| | [Keycloak 26.8](notes/R1-identity-platforms.md#2-keycloak) | [Ory 26.2](notes/R1-identity-platforms.md#5-ory-kratos--hydra--keto--polis) | [Zitadel 4.23](notes/R1-identity-platforms.md#6-zitadel) | [FusionAuth 1.72](notes/R1-identity-platforms.md#7-fusionauth) | [Authorizer 2.5](notes/R1-identity-platforms.md#10-question-a-who-really-combines-native-authn-and-fine-grained-authz) |
|---|---|---|---|---|---|
| 1 Architecture | One Java server, embedded cache | Separate Go servers per task | Go server, event-sourced; TypeScript sign-in | Java server, optional search engine | One Go binary with OpenFGA inside |
| 2 Authentication | Passkeys, OTP, recovery codes, Kerberos, step-up | Kratos: identity and sign-in (methods not itemized) | Sign-in V2 app (methods not itemized) | Not itemized | Not itemized |
| 3 Protocols | OIDC, SAML both roles, PAR, DPoP, mTLS, token exchange, device, SCIM | OIDC, device; SAML through Polis; no DPoP found | OIDC, SAML both roles, device, token exchange, SCIM users; DPoP and PAR open requests | OIDC, SAML, device; SCIM, DPoP, token exchange paid | OIDC, SAML both roles, SCIM, token exchange |
| 4 Authorization | Policies over own users: role, group, time, script | Keto, a separate server | Roles and delegated project grants | Roles; Permify as separate server | OpenFGA; application writes the tuples |
| 5 Policy language | None; JSON objects and JavaScript | Ory Permission Language | None found | Permify's language | OpenFGA's language |
| 6 Relationship model | None documented | Zanzibar-style | None | Zanzibar-style | Zanzibar-style |
| 7 Tenancy | Realms, and organizations inside | Open-source edition single-tenant | Instance, organization, project | Tenants | Multi-tenant |
| 8 Database | PostgreSQL, MySQL, MariaDB, Oracle, SQL Server | PostgreSQL, MySQL, CockroachDB | PostgreSQL only; dropped CockroachDB | PostgreSQL; MySQL works but untested by vendor | SQL, shared with OpenFGA |
| 9 Distribution | Cluster; sessions can live in the database only | Stateless servers over SQL | Several nodes; eventually consistent | Stateless nodes over SQL | ? |
| 10 SDKs | Recommends generic OIDC libraries | Generated for 9 languages | gRPC and REST; SDK list not gathered | 12 listed | ? |
| 11 Published performance | 15 password sign-ins/s per vCPU | No sizing numbers found | About 1 database core per 100 req/s | 30–50 sign-ins/s on m5.large with weak hashing | ? |
| 12 Security record, 2026 | 18 advisories, 1 critical | SQL injection through page tokens in three servers | 67 advisories, 8 critical | Two account-takeover fixes; little detail | 39 advisories, 4 critical |
| 13 Administration | Full console | Open-source edition: CLI only | Console | Console | Console |
| 14 Licence | Apache-2.0 | Apache-2.0, with paid edition | AGPL-3.0 | Proprietary, free edition | Apache-2.0 |
| 15 Extensibility | Java plugins | ? | Webhook actions | JavaScript functions, webhooks | ? |
| 16 Operational effort (my view) | High: JVM and cache tuning | High: several servers | Medium | Medium | Low |
| 17 Limits stated by the vendor | SCIM lists only local users; AuthZEN experimental | Multi-tenancy not in open source | Eventual consistency; suggests outside tools for fine-grained access | Several SAML gaps; immutable IDs | Tuples are the application's job |

## Hosted identity platforms

| | [Auth0](notes/R1-identity-platforms.md#3-auth0-okta-customer-identity) | [Okta Workforce](notes/R1-identity-platforms.md#4-okta-workforce-identity) | [Microsoft Entra ID](notes/R1-identity-platforms.md#8-microsoft-entra-id) |
|---|---|---|---|
| 1 Architecture | Hosted; private cloud option | Hosted, one isolated organization per customer | Partitioned directory, one writer per partition |
| 2 Authentication | Broad (not itemized) | Broad, with device and location policies | Broad, with Conditional Access |
| 3 Protocols | OIDC, SAML, DPoP, device, inbound SCIM; PAR and mTLS paid | OIDC, SAML, SCIM, PAR, DPoP, token exchange, CIBA | OIDC, SAML, device, certificate-bound tokens; no PAR or DPoP in metadata |
| 4 Authorization | Roles; Auth0 FGA is a separate product and contract | Access policies per application | Roles, groups; Azure attribute conditions |
| 5 Policy language | OpenFGA's | Rules in the console | Conditions on Azure roles |
| 6 Relationship model | Through FGA | Through Auth0 FGA | None found |
| 7 Tenancy | Tenants with organizations | Organizations | Tenants |
| 8 Database | ? | ? | Own directory |
| 9 Distribution | Vendor's | Vendor's | Geo-distributed reads |
| 10 SDKs | Broad official set | ? | ? |
| 11 Published limits | 100 requests/s sustained (enterprise public cloud) | Rate limits per bucket | 200 requests/s per external tenant |
| 12 Security record | Mostly SDK flaws | 2024: sign-in without password for very long usernames, in some conditions | 2025: critical flaw across all tenants, fixed by Microsoft |
| 13 Administration | Console | Console with access testing tool | Console with What If tool |
| 14 Licence | Proprietary | Proprietary | Proprietary |
| 15 Extensibility | JavaScript actions | ? | ? |
| 16 Operational effort (my view) | Low, but frequent forced migrations | Low | Low to medium |
| 17 Limits stated by the vendor | FGA sync can miss a removal, and "the user keeps access they no longer have" | 100-group limit in tokens | 200 groups in a token; nested groups ignored for app roles |

## Authorization engines

Sources: [R2 §2](notes/R2-authorization-engines.md#2-comparison-matrix) and the section per engine. "Measured" cells are from [EXP-01](../../experiments/README.md).

| | Cedar | OPA/Rego | Casbin | OpenFGA | SpiceDB | Keto |
|---|---|---|---|---|---|---|
| 1 Architecture | Library | Library or server | Library | Server or Go library | Server | Server |
| 2, 3 Sign-in, protocols | No sign-in | No sign-in; took part in AuthZEN interop | No sign-in | No sign-in; AuthZEN experimental | No sign-in | No sign-in |
| 4 Models | Roles, attributes native; relations encodable | All by hand | Roles; attributes by expression | Relations, conditions | Relations, conditions | Relations |
| 5 Language | Cedar, typed | Rego | Model file and text rows | OpenFGA's, typed | SpiceDB's, typed | TypeScript-like |
| 6 Relationships stored | No | As data | Shallow | Yes | Yes | Yes |
| 7 Tenancy | Up to the caller | Up to the caller | Not examined | Stores | Not examined | Not examined |
| 8 Database | None | Memory, bundles | Adapters | PostgreSQL, MySQL, SQLite | CockroachDB, Spanner, PostgreSQL, MySQL | PostgreSQL, MySQL, CockroachDB |
| 9 Freshness control | Not applicable | Bundle version | Watcher | Two modes, no token | Token, four modes | Field exists, no effect |
| 10 Languages | Rust, Go, Java through JNI, WASM | Go, WASM | Many, uneven | Generated clients | Generated clients | Generated clients |
| 11 Measured p99, my case | Go 47 µs, Rust 107 µs, with JSON input | 51 µs | 16 µs | 1,906 µs over HTTP | Not run | Not run |
| 12 Published advisories | 3 recent in the core, 5 in Go | 7 on one day in December 2026 | None in OSV | 34 | 21 | 1 recent |
| 12b Rule fails for lack of data (measured) | Allow, error in diagnostics | Allow, no error | Error | Error 400 | Conditional (documented) | Not run |
| 13 Explanation | Deciding policies | Trace, decision log | Matched rule | Expand tree | Check trace | Expand tree |
| 14 Licence, home | Apache-2.0, CNCF sandbox | Apache-2.0, CNCF graduated | Apache-2.0, ASF incubating | Apache-2.0, CNCF incubating | Apache-2.0, AuthZed | Apache-2.0, Ory |
| 15 Extensibility | Extension types | Built-in functions | Custom functions | Conditions | Conditions | ? |
| 16 Operational effort (my view) | None | Low to medium | None | Medium, second store | Medium to high | Medium |
| 17 Limits stated by the project | Go version: no templates or partial evaluation; validator experimental | WASM build has fewer features | Features differ by language | Depth 25; no token | Cycles are errors | Depth 5 by default |

Zanzibar itself is described in [R2 §9](notes/R2-authorization-engines.md#9-zanzibar). Topaz, Permify, Cerbos, Oso, OPAL and Warrant are in [§10](notes/R2-authorization-engines.md#10-briefer-engines). authentik, Authelia, Logto, SuperTokens, Casdoor, Rauthy, Kanidm and Better Auth are in [R1 §9](notes/R1-identity-platforms.md#9-brief-ones).

## What this means for Aegis

1. **Protocol breadth is lost ground.** Keycloak covers nearly every protocol with 2,048 contributors. Aegis should not compete there.
2. **Joining two products leaves a gap between them.** Auth0's documentation says so about its own pair. This is the only problem I found that a rival documents and the single-transaction design removes.
3. **Explanation exists only within one layer** in the products examined. Keycloak explains policies, Zanzibar engines explain relationships. I found none that explains both together with the identity facts.
4. **Failing rules are the sharpest difference between engines,** and the defaults of the best ones are unsafe for a denial.
5. **Small footprint with tenants in the free edition** is a convenience, not a moat. Authorizer has it too.
6. **AuthZEN lowers the value of bundling**, since any provider can be paired with any engine. It is also the reason Aegis can be adopted one half at a time.

## Verdict per capability

| Capability | Verdict | Basis |
|---|---|---|
| OAuth/OIDC protocol handling | **Integrate** a library | [ADR-012](../adr/012-oidc-protocol-library.md) |
| Token storage and single use | **Develop independently** | Library sample storage redeemed twice (EXP-08) |
| Passkeys | **Integrate** `go-webauthn` | Its README says conformance-tested; still v0, one main maintainer; checks verified by AN-04 ([R4 A3](notes/R4-languages-frameworks.md)) |
| Password, TOTP, recovery flows | **Adopt** NIST rules, develop the flows | [R3 §4–5](notes/R3-standards-security.md) |
| Upstream OIDC | **Integrate** a client library, **develop** linking rules | AN-10 |
| SAML | **Deliberately avoid** in the server; integrate a bridge on demand | [ADR-015](../adr/015-deferred-protocols.md) |
| LDAP, Kerberos | **Deliberately avoid** until a committed user | FD-02 |
| SCIM | **Develop** later | SC-01, 1.x |
| Policy language and evaluation | **Integrate** Cedar | [ADR-005](../adr/005-cedar-policy-engine.md) |
| Handling of failed rules | **Improve** on Cedar's default | [ADR-007](../adr/007-deny-overrides-and-indeterminate.md) |
| Relationship storage | **Develop independently**, on the published Zanzibar model | [ADR-006](../adr/006-relationships-in-sql.md) |
| Identity and relationships in one transaction | **Develop independently** | AZ-03; the core claim |
| Decision API | **Adopt** AuthZEN, **extend** with reason and revision | [ADR-008](../adr/008-rest-and-authzen.md) |
| Explanation across layers | **Develop independently** | AZ-08 |
| Policy tests and versions | **Adopt** the common pattern (OPA, OpenFGA) | AZ-07, AZ-09; standard, not an innovation |
| Preview of gains and losses | **Improve**: exists at AWS, Google and in small projects | AZ-10 |
| "Who can access this?" | **Adopt** the pattern, **develop** on own data | AZ-11 |
| Delegation, just-in-time access | **Develop** later | AZ-13, AZ-14; ideas from NGAC and Kubernetes |
| Obligations | **Adopt** the AuthZEN draft's refusal rule | AZ-12 |
| Freshness tokens | **Adopt** SpiceDB's idea | DA-02 |
| Remote evaluation | **Develop** later | DA-01, 2.0 |
| Workload identity | **Integrate** outside issuers; **avoid** being SPIRE | OA-14 |
| Tenant isolation | **Develop independently** | TN-01 to TN-04 |
| Audit | **Extend** BloopLab's audit chain design | AU-01, AU-02 |
| Key storage | **Develop** the minimum, **integrate** key services later | [ADR-013](../adr/013-keys-and-cryptography.md) |
| Scripts inside the server | **Deliberately avoid** | authentik: code execution through a policy test page, 2026 |
| Risk scoring, bot detection | **Deliberately avoid** | Needs signals Aegis does not own |
| Sign-in SDKs | **Integrate** generic OIDC libraries | SDK-01 |
