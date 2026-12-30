# Architecture

## The whole

```
 Browser ──sign in──────►┌────────────────────────────┐──► identity providers: OpenID Connect, GitHub, LDAP
 Application ──OIDC─────►│  wardreeve serve               │──► SMTP, SMS gateway, webhooks
 Application ──check────►│  one Go program,           │
 Directory ────SCIM─────►│  1..n identical instances  │◄── wardreeve-saml ──► SAML providers and applications
 Console, CLI ─REST─────►└─────────────┬──────────────┘
                                       │ one connection pool            master keys: environment or file,
                              ┌────────▼────────┐                       NOT in the database
                              │ PostgreSQL 18+  │
                              └─────────────────┘
 Application ──check──► wardreeve agent ──signed copy of the state, by long poll──► wardreeve serve
 Application ──► its own database. Wardreeve never connects to it.
```

- Wardreeve stands beside applications. They keep their database, ORM, language and structure, and use standard
  protocols or a small REST API.
- A modular monolith: one program and one database; no broker, no cache server
  ([ADR-004](adr/004-postgresql-single-store.md), [009](adr/009-central-decisions-first.md),
  [010](adr/010-outbox-without-broker.md)). Two parts can run apart: the [agent](#the-agent), for
  decisions beside the application, and the SAML bridge, because SAML parsers have a bad history
  ([ADR-019](adr/019-saml-in-a-separate-program.md)).
- One implementation language, Go ([ADR-002](adr/002-language-go.md)). Client libraries exist in the languages of
  the applications.

## Packages

| Package | Owns |
|---|---|
| `cmd/wardreeve` | The command line: server, agent, operator commands, client for people and scripts |
| `cmd/wardreeve-saml` | The SAML bridge. Talks to Wardreeve only over OpenID Connect |
| `internal/server` | Configuration, listeners, finding the tenant of a request, limits, headers, metrics |
| `internal/web` | The hosted pages for sign-in and account, and the console. Console and account page are two programs for the browser, and use only the public API |
| `internal/api` | REST API, SCIM, AuthZEN. One table of routes with the permission of each; OpenAPI is made from it |
| `internal/oauth` | OAuth and OpenID Connect endpoints, clients, tokens |
| `internal/authn` | Passwords, passkeys, codes, recovery, throttling, the sign-in flow, risk |
| `internal/federation` | People from other providers and directories |
| `internal/session` | Sessions |
| `internal/directory` | Users, groups, service accounts |
| `internal/authz` | Relationships, roles, models, policies, decisions, lists, delegation, copies for agents |
| `internal/governance` | Requests, approvals, emergency access, reviews, analysis |
| `internal/agent` | The program beside the application |
| `internal/keys`, `internal/secret` | Signing keys; encryption at rest; random values and their hashes |
| `internal/audit` | Audit events, hash chain, checkpoints |
| `internal/ops` | Background work, delivery, export and import, restoring |
| `internal/tenant`, `internal/mail`, `internal/safehttp`, `internal/db` | Tenants and settings; messages; guarded outgoing requests; transactions, migrations |

Rules that hold the parts apart:

- `authn` and `authz` do not call each other's decisions. `authn` establishes who somebody is and how surely;
  `authz` receives that as part of the question. Administration of Wardreeve is authorized through `authz` like
  everything else. An application can use either half alone.
- The database is reached only through `db.InTenant` and its siblings, which set the tenant for row-level
  security. `TestEveryQueryNamesTheTenant` reads the source and fails if a query on a tenant's table does not name
  the tenant.
- `wardreeve-saml` shares only the client library and the helpers for random values. It has no database, and reaches Wardreeve only as a client does.

## A request

1. `internal/server` finds the tenant from the host name or the path `/t/{slug}`; nothing else counts. An address
   of the caller is believed from `X-Forwarded-For` only if a listed proxy sent it.
2. The sign-in pages, protocol endpoints and API authenticate the caller in their own way: cookie, client
   authentication, access or API token.
3. One transaction reads the caller's rights, does the work, writes the audit event and the messages to send, and
   raises the tenant's revision. They commit together or not at all.
4. Mail, SMS and webhooks leave from the outbox afterwards, so a slow receiver never holds up a request.

## Authentication

A sign-in is a state machine kept in the database (`login_flows`), 15 minutes at most. It collects factors,
applies the tenant's rules and the risk score, and ends in exactly one session. A half-finished sign-in is a
different thing from a session and cannot be used as one (`TestOneFlowOneSession`). OAuth requests wait in the
database meanwhile, so nothing about them can be changed in the browser.

The same state machine has two faces ([ADR-038](adr/038-two-kinds-of-pages.md)). The hosted pages draw it themselves. Applications of the
organization can draw it on [their own pages](authentication/own-pages.md): their server takes the steps over `/api/v1/login…`, and gets an
authorization code in the end like everybody else.

Pages come from the server; the console
is a React application that is built into the program and uses the public API like everybody else
([ADR-028](adr/028-react-console.md)).

Details: [security](security/README.md), [protocols](compatibility.md).

## Authorization

```
check ─► one transaction, one snapshot ─► relationships, roles, attributes, active version
                                                      │ bounded recursive query
                                                      ▼
                    typed Cedar entities ─► schema check ─► cedar-go ─► strict combiner ─► obligations ─► answer
```

The exact rules are in the [authorization model](authorization/README.md). Compiled versions are kept in memory:
they never change, so there is nothing to invalidate. **No fact and no decision is cached.** That costs a query
per check ([performance](performance.md)) and buys the statement that a committed change is seen by the next check.

In the usual terms: administration point: the API and console. Decision point: `internal/authz`, in the server or the
agent. Information point: the directory, plus what the application states. **The enforcement point is always the
application.**

## The agent

`wardreeve agent` holds a signed copy of what one application needs, follows the changes by long poll, and runs the same
decision function as the server. `TestReplicaFollows` compares both on random worlds. It answers in microseconds
and keeps answering while the server is away, up to a maximum age; the price is that access taken away can last that
long during an outage ([consistency](authorization/README.md#consistency), [ADR-020](adr/020-agent-with-signed-copies.md)).

## Data

Relational rows are the truth; there is no event sourcing. The change log exists only to feed agents and is cut after
7 days.

| Data | What it needs | How |
|---|---|---|
| Codes, refresh tokens, one-time codes, links, assertions | At most one use | One conditional `UPDATE` or `INSERT … ON CONFLICT`; never read, then write |
| Last owner, separation of duties, throttling | No race between two transactions | Lock on the tenant's row, or one statement that counts |
| Relationships, roles, versions | One snapshot per decision | Repeatable read, one connection |
| Sessions, tokens | End at once | Looked up on every use; self-contained access tokens excepted |
| Audit | Same transaction as the change | Rows are only added; sealed in a chain by a job |
| Signing keys, secrets | Useless without the master key | AES-256-GCM, bound to tenant, purpose and record |

Every table of a tenant has the tenant in its primary key, unique constraints and foreign keys
(`TestTenantInEveryKey`), and row-level security as a second barrier (`TestRowSecurity`). The server's database role
does not own the tables, and refuses to start if it does (`TestOpenRefusesPrivilegedRole`).

## Several instances

All instances are the same and keep nothing that another one needs. Put as many as you like behind a load balancer,
without sticky sessions. Background work runs on one of them at a time, held by a lock in the database; if that one
dies, another takes over. The database is the one part whose failure stops everything: run it with a standby and
automatic failover, which PostgreSQL offers and Wardreeve does not add to. Agents bridge an outage for decisions, not for
sign-in.

Several active regions, and decisions from read replicas, are not supported: replicas lag without saying so.

## Tenants

A tenant is the boundary: own users, issuer, signing keys, policies, settings and audit log. An organization is a kind
of group inside a tenant, for the customers of a B2B product ([ADR-011](adr/011-tenants-and-organizations.md)). The
issuer is `https://host/t/{slug}` or a host name of the tenant, after proof by DNS. Test and production are separate
tenants. Whoever needs separate databases runs separate installations, and can move a tenant with
[export and import](administration/operations.md#moving-a-tenant).

The tenant `system` administers the platform: it can create, suspend and list tenants, and cannot see into them.

## Technology

| Part | Choice | Decision |
|---|---|---|
| Language, HTTP | Go 1.27, `net/http` | [002](adr/002-language-go.md), [003](adr/003-http-standard-library.md) |
| Database | PostgreSQL 18+ through `pgx` | [004](adr/004-postgresql-single-store.md) |
| Policies | Cedar through `cedar-go` | [005](adr/005-cedar-policy-engine.md) |
| Signatures, encryption of tokens | `go-jose` and the standard library | [013](adr/013-keys-and-cryptography.md), [016](adr/016-own-protocol-endpoints.md) |
| Passkeys | `go-webauthn` | [022](adr/022-sign-in-methods-and-assurance.md) |
| LDAP; SAML | `go-ldap`; `crewjam/saml` in its own program | [019](adr/019-saml-in-a-separate-program.md) |

Fourteen direct dependencies, three of them only for tests. Licences are collected by
[`scripts/licenses.sh`](../scripts/licenses.sh) and shipped with every release.
