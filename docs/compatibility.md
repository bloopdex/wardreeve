# Compatibility matrix

As of the work after 1.0.0-beta.4. An item is called supported only if a test uses it against something real, or against a stand-in written from the
standard. The table says which.

| Status | Meaning |
|---|---|
| **Supported** | Built, tested in every run, limits named |
| **Limited** | Works, with the limits in the table, or tested only against a stand-in |
| **Experimental** | Works in tests; may change |
| **Planned** | Not built; in the [roadmap](project/roadmap.md) |
| **Not supported** | Not built, and why |

Evidence: **S** conformance suite of the OpenID Foundation, **K** Keycloak 26.8.4, **B** a real browser, **I** another independent implementation,
**T** our own tests only. Details in [conformance](security/conformance.md); security of each method in [security](security/README.md).

## Signing in

| Item | Status | Standard | Evidence | Limits |
|---|---|---|---|---|
| Passwords | Supported | NIST SP 800-63B-4 rules; Argon2id | T, reference vector | Imports Argon2id, bcrypt, scrypt and PBKDF2 (SHA-256, SHA-512) hashes |
| Passkeys, security keys | Supported | WebAuthn Level 3 | B with a virtual authenticator | No hardware key and no phone was tried. No attestation, so no level 3 |
| Authenticator apps | Supported | RFC 6238 | T, vectors of the RFC | 6 digits, 30 seconds, SHA-1, as all apps do |
| Recovery codes | Supported | | T | Ten |
| Code by email | Supported | | T | Off by default; never a second factor |
| Code by SMS | Limited | NIST: restricted | T with a stand-in gateway | Off by default; second factor of last resort; you bring the gateway |
| Magic links | Not supported | | | A code does the same and cannot be used up by mail scanners |
| Social sign-in | Limited | OpenID Connect; GitHub's OAuth | T, stand-ins | Any OpenID provider; GitHub. Google, GitHub and others were not tried with real accounts |
| Risk checks, step-up, reauthentication | Supported | `acr`, `max_age` | S, T | Four signals of its own; no reputation data |
| Client certificates of people (smart cards) | Not supported | | | Only programs sign in by certificate |

## Protocols

| Item | Status | Standard | Evidence | Limits |
|---|---|---|---|---|
| OpenID Connect provider, code flow | Supported | Core, Discovery | S, K, I | No `claims` parameter, no `address`, no request objects, no pairwise subjects |
| Implicit and hybrid flow, password grant | Not supported | | | RFC 9700 advises against them |
| PKCE | Supported | RFC 7636 | S | `S256` only; required unless a confidential client is exempted |
| Logout: by the application, back and front channel | Supported | OpenID Connect logout specifications | S | Wardreeve does not sign out of upstream providers |
| Wardreeve proves itself to an upstream provider with a key | Supported | `private_key_jwt`, OpenID Connect Core §9, RFC 7523 | K, S | RS256; no certificate for Entra ID |
| Back-channel logout from an upstream OpenID provider | Supported | OpenID Connect Back-Channel Logout 1.0 | K | Not from SAML providers; no front channel |
| Refresh, client credentials | Supported | RFC 6749, 9700 | S, T | |
| Device flow | Supported | RFC 8628 | T | |
| Token exchange | Limited | RFC 8693 | T | Access tokens of the same tenant only |
| Introspection, revocation, server metadata | Supported | RFC 7662, 7009, 8414 | T | |
| Pushed authorization requests | Supported | RFC 9126 | T | |
| DPoP | Supported | RFC 9449 | T | No server nonces |
| Mutual TLS | Supported | RFC 8705 | T | CA or self-signed certificates |
| Client assertions; workload tokens | Supported | RFC 7523, SPIFFE JWT-SVID | T | Tokens of GitHub Actions: with GitHub itself, `TestGitHubActions` |
| Access tokens as JWT | Supported | RFC 9068 | I: `jose`, PyJWT, Nimbus | |
| Client registration | Limited | RFC 7591 | T | Only with a token; no RFC 7592 |
| Clients that describe themselves, for MCP | Experimental | Client ID Metadata Documents, draft 03; MCP 2026-07-28 | I: the official TypeScript client of MCP, 2.6.0 | The standard is a draft. Off until an application lets them in ([guide](integrations/mcp.md)) |
| Protected resource metadata | Supported | RFC 9728 | T | Made by the client libraries, served by your API |
| FAPI 2.0 | Planned | | | Its parts are here: PAR, DPoP, mTLS, `private_key_jwt`. The profile was not run |
| CIBA, OpenID4VCI, OpenID4VP | Not supported | | | No user needs them yet |
| SAML 2.0, both roles | Limited | SAML 2.0 Web SSO | K | In [`wardreeve-saml`](deployment/README.md#the-saml-bridge). No single logout, no artifact binding. Several instances with a [shared memory](deployment/README.md#the-saml-bridge) |
| WS-Federation, Kerberos, RADIUS | Not supported | | | |

## Identity providers

| Item | Status | Evidence | Limits |
|---|---|---|---|
| Any OpenID provider | Supported | K, T | Discovery required |
| Keycloak | Supported | K | 26.8.4 |
| Microsoft Entra ID, Okta, Google Workspace, Auth0 | Limited | Written from their documentation | Never tried. Entra: use the issuer of your own tenant, not `common` |
| GitHub | Limited | Stand-in | |
| LDAP, Active Directory | Limited | I: UnboundID in memory; AD from documentation | Bind, search, groups; LDAPS and StartTLS. AD never tried |
| SCIM 2.0 into Wardreeve | Limited | T, from the RFCs | No client of another vendor was tried. No bulk, sorting, ETags |
| SCIM out of Wardreeve | Not supported | | Use webhooks |

## Authorization

| Item | Status | Evidence | Limits |
|---|---|---|---|
| RBAC, scoped, nested, with an end | Supported | T, naive evaluator | |
| ReBAC | Supported | T, naive evaluator | Union only; exceptions go into policies |
| ABAC, contextual, PBAC | Supported | T, naive evaluator | Attributes of objects come from the application |
| ACL and explicit denial | Supported | T | |
| Delegation, on behalf of | Supported | T | Chain of 5 |
| Temporary and emergency access, approvals, reviews, separation of duties | Supported | T | One stage of approval |
| Lists: which objects, who may | Supported | T, equal to checks | 5000 candidates |
| Versions, scenarios, preview of effects | Supported | T | The preview is a sample of recorded questions |
| Visual policy editing | Limited | B | Editor with checks, a starting example and scenarios; no drag and drop |

## Policy engines

| Engine | Status | Why |
|---|---|---|
| Cedar | Supported | `cedar-go` 1.9.5, with a stricter way to combine results |
| OPA, Rego | Not supported | Rules that fail are undefined instead of refused, which changes who gets in. An application can keep OPA and use Wardreeve for sign-in |
| Casbin | Not supported | Its model and policies map to roles and relations; there is no importer |
| OpenFGA, SpiceDB | Not supported | Relations map to a [model](authorization/README.md#the-model); intersection and exclusion must become policies. There is no importer |
| XACML | Not supported | |
| AuthZEN 1.0, as decision point | Supported | S: 180 of 180 tests of the variant `core`. Attributes of subject and action are not used, and are named in the answer |

## Running it

| Item | Status | Evidence |
|---|---|---|
| Linux amd64 | Supported | Every run |
| Windows, macOS | Limited | Weekly runs; meant for development |
| Linux arm64 | Limited | Built, not run |
| Podman, without root | Supported | The [local application](testing/local-full-stack-environment.md) in a pipeline on Linux ([guide](deployment/podman.md)). Podman on Windows and macOS was not tried |
| Container; Docker Compose | Supported | Every run: development, one server with backup and restore, several services with an agent |
| Kubernetes | Supported | Weekly, in `kind`. No Helm chart, no operator |
| Several servers | Supported | `TestLoad` runs two; the job lock is tested |
| Failover to a PostgreSQL standby | Supported | Weekly, with a synchronous standby, promoted by the test, and by Patroni 4 with etcd by itself ([times](reliability.md#measured), [guide](deployment/high-availability.md)) |
| Agent beside the application, also over HTTPS | Supported | `TestAgent`, `TestReplicaFollows`, `TestAgentHTTPS`. [What it does not guarantee](deployment/agent.md#what-it-can-and-cannot-guarantee) |
| Several active regions, offline for days | Not supported | |
| PostgreSQL 18 | Supported | Every run |
| Managed PostgreSQL (RDS, Cloud SQL, Azure) | Limited | Needs only two roles and no extension; never tried |
| MySQL, SQLite, CockroachDB | Not supported | [ADR-004](adr/004-postgresql-single-store.md) |

## Applications

| Item | Status | Evidence |
|---|---|---|
| Go, TypeScript, Python, Java libraries | Supported | 95 shared cases, and an example against a real server each |
| C# (.NET 10), PHP 8.3 libraries | Supported, after 1.0.0-beta.4 | same |
| `net/http`, Express, FastAPI; after 1.0.0-beta.4 also Flask, Django, Starlette, Fastify, Hono, NestJS, Spring Boot, ASP.NET Core, Laravel, Symfony | Supported | The same requests in each [framework](integrations/frameworks.md) itself |
| Next.js | Limited | Its route handler is tested as a function, without Next.js |
| Gin, Echo, Quarkus, Micronaut, Ktor, Remix, others | Limited | Through the library's general calls; not tried |
| Ruby, Rust, Swift, Dart, Elixir | No library | REST and OpenAPI work today ([why](product-evolution/SDK-AND-INTEGRATION-ROADMAP.md)) |
| Browser and mobile applications | Limited | Public clients, PKCE, DPoP; no library for them |
| oauth2-proxy 7.15, for programs without a sign-in | Supported | `TestSignInProxy` in the weekly run ([guide](integrations/proxy.md)) |

## Tenants, integration, operations

| Item | Status | Evidence |
|---|---|---|
| Console | Supported | Chrome or Edge in every run, with axe-core for WCAG 2.2 AA. Firefox and Safari were not tried |
| Tenants with own issuer, keys, policies, audit | Supported | Every route is tried by a second tenant |
| Host names of tenants; branding | Supported | T |
| Organizations, departments, teams | Supported | Groups of a kind, nested |
| Limits per tenant: requests, people, applications, relationships | Supported | `TestTenantLimits`, `TestNoisyTenant`. Requests are counted by each server for itself |
| A database per tenant | Not supported | Run separate installations |
| REST, OpenAPI, webhooks, command line | Supported | T |
| Setup in files, with a plan and a search for changes made by hand | Supported | `wardreeve state` ([how](cli/README.md#common-tasks)), T |
| gRPC, GraphQL, message brokers, a Terraform provider | Not supported | |
| Audit log with proof of integrity | Supported | T |
| Prometheus metrics, JSON logs | Supported | T |
| Traces | Limited | `TestTrace`: the caller's W3C trace is in the logs and passed on. No spans |
| Encrypted backup, restore, export and import of a tenant | Supported | Every run |
| Recovery to a moment | Supported | Weekly, `TestPointInTime`, with tools of PostgreSQL |
| Keys in a KMS or HSM | Planned | |
| Languages: English, Arabic, French, German, Japanese, Portuguese, Spanish | Supported | `TestTexts`, `TestLanguages`, `TestConsoleLanguages`. All but English were translated by a machine and checked by nobody who speaks them ([what that means](languages.md)) |
