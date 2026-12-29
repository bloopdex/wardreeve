# Architecture proposal

Nothing here is built or approved. Each statement carries a label:

- **[R]** confirmed requirement, from the owner's brief or later instruction
- **[A]** assumption
- **[O]** open option
- **[P]** proposed decision, with its ADR

## 1. System context

```
 Browser ──sign in──►┌───────────────────────────┐
                     │          Aegis            │──► upstream OIDC provider (optional)
 Application ─OIDC──►│  one Go program, 1..n     │──► SMTP
 Application ─check─►│  identical instances      │──► webhooks (later)
 Admin / CLI ─REST──►└────────────┬──────────────┘
                                  │ one connection pool, TLS
                          ┌───────▼────────┐      wrapping key (file, environment;
                          │ PostgreSQL 18+ │      key service later) is NOT in here
                          └────────────────┘
 Application ──► its own database. Aegis never connects to it.
```

- [R] Aegis is an outside service. Applications keep their database, ORM, language and structure.
- [R] One implementation language, chosen from Rust, Go or Java. [P] Go (ADR-002).
- [P] Modular monolith: one program, one database, no broker, no cache server (ADR-004, 009, 010).
- [A] A typical installation has under 100 tenants, 100,000 users and 1 million tuples.

## 2. Components

| Module | Owns | May call |
|---|---|---|
| `directory` | Tenants, organizations, users, groups, service accounts | `store` |
| `authn` | Passwords, passkeys, TOTP, recovery, throttling, upstream sign-in | `directory`, `session` |
| `session` | Sessions, assurance level | `store` |
| `oidc` | Clients, codes, tokens, consent, protocol endpoints | `session`, `directory`, `keys` |
| `authz` | Tuples, schema, policies, decision, explanation, preview | `directory` (read), `store` |
| `keys` | Signing keys, wrapping, rotation | `store` |
| `audit` | Audit records, chain, export | `store` |
| `store` | Transactions, tenant setting, queries | PostgreSQL |
| `api`, `web`, CLI | REST, administration pages, commands | all of the above |

Rules:

- [R] `authn` and `authz` do not call each other. Aegis's own administration is authorized through `authz`, called from `api`.
- [P] These are packages in one Go module, not services. Interfaces exist only at three seams with a real second implementation: key wrapping, mail, and the clock in tests.
- [P] `store` functions take a tenant as a required argument. There is no query function without one, except in platform administration, which is a separate type.

## 3. Authentication

- [P] Sign-in is a state machine kept on the server. A half-finished sign-in is a different type from a session and cannot be used as one.
- [P] Sign-in pages are HTML from the server, working without JavaScript except passkeys (ADR-014).
- [P] Upstream identities are keyed by connection, issuer and subject. Linking needs a signed-in session.
- [P] Protocol messages come from a library behind `oidc`; storage, consent, tenants and policy are Aegis's own (ADR-012).

## 4. Authorization

```
check(q) ─► one read transaction (repeatable read) ─► tuples + attributes + policy version
                                                         │ bounded recursive query
                                                         ▼
                                       typed entities ─► schema check ─► cedar-go ─► strict combiner
                                                                                        │
                                              decision, reasons, obligations, revision ◄┘
```

- [P] The formal rules are in [authorization-model.md](authorization-model.md).
- [P] Entities are built through typed Go calls from Aegis's own rows. JSON from outside never reaches the engine's entity parser, which had bypass advisories in October 2026.
- [R] Applications send business attributes with the request. [A] They are trusted because the calling client is authenticated. Aegis records them as "stated by client X", not as facts.

## 5. Storage

- [P] One PostgreSQL database, version 18 or newer. Relational rows are the truth; the audit record is written in the same transaction (ADR-004).
- [P] Two database roles: an owner for upgrades, and a runtime role without ownership.

| Data | Consistency needed | Note |
|---|---|---|
| Codes, refresh tokens, TOTP steps, recovery codes | Consumed at most once | Conditional `UPDATE`, never read-then-write |
| Last administrator, separation of duties | No write skew | Serializable, with bounded retry |
| Tuples, roles, policies | One snapshot per decision | Revision counter per tenant |
| Sessions | Revocation seen immediately | "Last seen" written at most once a minute |
| Audit | Same transaction as the change | Monthly partitions; chain sealed in batches |
| Keys | Published before use | Private part encrypted; tenant and record ID bound into the encryption |

Backup: base backup plus WAL archiving. The wrapping key is backed up separately. A restore raises the epoch.

## 6. Tenants

- [P] Two levels (ADR-011). A **tenant** is the security boundary: own users, issuer, keys, policies and audit. An **organization** is a group of members inside a tenant, used for B2B customers.
- [P] Issuer: `https://<host>/t/<tenant>` or the tenant's own domain. The tenant comes only from the URL or the authenticated caller, never from a header.
- [P] All tenants share the schema. A customer who needs hard separation runs a second installation.
- [A] Departments and teams are nested groups. No further hierarchy type.

## 7. Applications and clients

- [P] An **application** groups one or more OAuth clients (web, mobile, service), its resource types, schema and policies.
- [R] Applications in one tenant share users and keep separate authorization. A policy names its application; a client can ask only about its own application.
- [P] Development, test and production are separate tenants.

## 8. Distributed deployment

| Stage | What | Status |
|---|---|---|
| 1.0 | Central decisions. Any number of identical instances against one primary | [P] ADR-009 |
| 2.0 | Remote evaluator: the same binary beside the application, pulling signed bundles by long poll, with a maximum age | [O] Build only if a user measures a need |
| Not planned | Active/active regions; decisions from read replicas | Replicas lag silently |

- [P] Every authorization write returns a revision token from the first release.
- [P] No decision is cached between requests in 1.0.
- The guarantees and failure behaviour are in the [model](authorization-model.md#consistency).

**Roles of the parts.** Administration point: `api` and `web`. Decision point: `authz`. Information point: Aegis's directory plus attributes the application sends. **Enforcement point: always the application.**

## 9. API

- [P] Management: REST and JSON under `/api/v1`, described by OpenAPI, which the build checks against the code (ADR-008).
- [P] Decisions: AuthZEN 1.0, plus a native endpoint for explanation, revision and preview.
- [P] Protocol endpoints per tenant issuer: authorize, token, JWKS, discovery, UserInfo, introspection, revocation, sign-out.
- [P] Page cursors are authenticated. Forged ones led to SQL injection in three Ory products.
- [P] Within `/v1`, only additions. Removal needs `/v2` and at least one release with both.

## 10. SDKs and integration

- [P] Sign-in needs no Aegis SDK; standard OIDC libraries work. Aegis supplies tested examples.
- [P] First-party code stays in one language: the server, CLI, Go decision client and, later, the remote evaluator. Clients for other languages are **generated** from OpenAPI and published only when somebody asks.
- [P] Every client refuses on error by default.

| Kind of application | Integration |
|---|---|
| Web app, SPA with a backend | OIDC code flow |
| Browser-only SPA | OIDC with PKCE, public client; a backend is recommended |
| API | Validate the token, then call the decision API |
| Command line | OIDC with loopback redirect; device flow later |
| Background job, service | Client credentials with a private key |
| Serverless | Same as API; expect one network call per check |
| Legacy application behind a proxy | Proxy that speaks OIDC in front of it |

## 11. Audit

- [P] Append-only table; the runtime role may only insert and read.
- [P] Records use opaque subject IDs. Names, emails and IP addresses live in an erasable table.
- [P] One hash chain per tenant over salted commitments, sealed in batches, with signed checkpoints that an operator exports. Until a batch is sealed there is a short window without tamper evidence, and the documentation says so.

## 12. Security

- [P] Trust boundaries, threats and controls: [threat-model.md](threat-model.md).
- [P] Go standard-library cryptography. No own cryptographic code.
- [P] No scripts, templates or HTML supplied by tenants on the issuer's origin. Branding is a logo and colours.

## 13. Technology summary

| Part | Proposal | Main alternatives | ADR |
|---|---|---|---|
| Language | Go | Rust, Java | 002 |
| HTTP | `net/http` | chi, echo, axum, Spring Boot | 003 |
| Database | PostgreSQL 18+ with pgx | MySQL, MariaDB, SQLite, CockroachDB | 004 |
| Policy engine and language | cedar-go, Cedar | OPA, Casbin, OpenFGA, SpiceDB, own | 005 |
| Relationships | SQL tuples, recursive query | Graph database, OpenFGA | 006 |
| Protocol library | zitadel/oidc, to be confirmed by a test | go-oidc, own | 012 |
| Pages | Go templates, little own JavaScript | React, Vue, htmx | 014 |

## Open options

1. Protocol library: decided by a conformance run early in Phase 1 (ADR-012).
2. Whether a remote evaluator is ever needed.
3. Tenant domains: path only in 1.0, or own domains too. This must be fixed before the first passkey, because passkeys are tied to the domain.
4. Product name and licence (owner decisions).
