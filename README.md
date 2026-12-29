# Wardreeve

One self-hosted server for who people are and what they may do: sign-in, OpenID Connect, and fine-grained authorization over one
graph of people, groups, objects and policies.

**Status: 1.0.0-beta.2. Complete, tested, and not yet examined by anybody outside the project. Do not put other people's accounts on it
until that has happened** ([policy](SECURITY.md), [limitations](docs/limitations.md)).

- **A change counts at once.** Somebody leaves a group: the next check refuses, their sessions and tokens end, in the same transaction.
- **Every answer has a reason.** Which path, which policy, which version, and what is missing.
- **Changes to policies can be tried first.** Scenarios must pass; the effect on recorded questions is shown.
- **When in doubt, no.** Errors, limits, missing data and failing policies never become access.
- **Small to run.** One Go program and PostgreSQL. Your applications keep their database, language and structure.

```sh
export WARDREEVE_DATABASE_URL='postgres://postgres:secret@localhost:5432/wardreeve?sslmode=disable'
export WARDREEVE_PUBLIC_URL=http://localhost:8080 WARDREEVE_DEV=true WARDREEVE_MASTER_KEYS=$(wardreeve genkey)
wardreeve setup --owner olga --tenant acme    # prints a link for olga
wardreeve serve                               # then http://localhost:8080/t/acme/console/
```

With HTTPS on a server: [deployment](docs/deployment.md). Connecting an application in six steps: [integration](docs/integration.md).

## What it does

| | |
|---|---|
| Sign-in | Passkeys, passwords, authenticator apps, recovery codes, codes by mail and SMS, step-up, risk checks |
| Protocols | OpenID Connect and OAuth 2 with PKCE, device flow, token exchange, DPoP, mutual TLS, pushed requests, logout in both channels; SAML 2.0 by a bridge; SCIM 2.0; LDAP |
| Authorization | Roles, relationships, attributes, context, denials and Cedar policies in one decision; obligations; lists; delegation; AuthZEN 1.0 |
| Governance | Temporary and emergency access, approvals, separation of duties, reviews, unused access |
| Tenants | Each with its own issuer, keys, policies, audit log and host names |
| For developers | REST with OpenAPI, webhooks, command line, libraries for Go, TypeScript, Python and Java, an agent for decisions beside the application |

What exactly is supported, tested against what: [compatibility](docs/compatibility.md).

## Documents

| For | Read |
|---|---|
| Everybody | [What it is and is not](docs/project/overview.md), [limitations](docs/limitations.md), [changelog](CHANGELOG.md) |
| Developers of applications | [Integration](docs/integration.md), [authorization model](docs/authorization-model.md), [API](docs/api.md), [libraries](sdk/README.md) |
| Operators | [Deployment](docs/deployment.md), [configuration](docs/configuration.md), [operations](docs/operations.md), [command line](docs/cli.md), [performance](docs/performance.md) |
| Security | [Security architecture](docs/security.md), [threat model](docs/threat-model.md), [conformance](docs/conformance.md), [testing](docs/testing.md) |
| Contributors | [Contributing](CONTRIBUTING.md), [architecture](docs/architecture.md), [decisions](docs/adr/INDEX.md), [extending](docs/extending.md), [maintenance](docs/maintenance.md), [requirements](docs/requirements.md) |
| The project | [Roadmap](docs/project/roadmap.md), [risks](docs/project/risk-register.md), [handoff](docs/project/HANDOFF.md), [research of phase 0](docs/project/phase-0-report.md) |

`experiments/` holds the experiments of the research phase. They are not part of the product.

[Apache-2.0](LICENSE). A [BloopLab](https://github.com/bloopdex) project.
