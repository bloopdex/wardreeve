# Wardreeve

**One self-hosted server for who people are and what they may do.** Sign-in, OpenID Connect, and fine-grained authorization over one graph of
people, groups, objects and policies. Written in Go, stores everything in PostgreSQL, Apache-2.0.

> [!WARNING]
> **1.0.0-beta.4 is a beta for evaluation.** All features listed here are built and tested, but **no independent penetration test has taken place**, and
> connections to some identity providers (Entra ID, Okta, Google, Active Directory) have not been tried against the real ones. Do not treat it as
> production-certified security infrastructure, and do not put other people's accounts on it yet. [What it does not do](docs/limitations.md) ·
> [security policy](SECURITY.md)

![The access explorer: adam may read the document Brand guidelines, because adam has the role Workspace admin for the workspace that contains it](docs/images/console/access-explorer.jpg)

## Why

Usually an identity provider knows who somebody is, a second service decides what they may do, and messages between the two arrive late or never.
Here it is one database, one transaction and one engine:

- **A change counts at once.** Somebody leaves a group: the next check refuses, their sessions and tokens end, in the same transaction.
- **Every answer has a reason.** Which path, which policy, which version, and what is missing.
- **Changes can be tried first.** Scenarios must pass; the effect on recorded questions and on people is shown before you publish.
- **When in doubt, no.** Errors, limits, missing data and failing policies never become access.
- **Small to run.** One program and PostgreSQL. Your applications keep their database, language and structure.

## What it does

| | |
|---|---|
| **Sign-in** | Passkeys, passwords, authenticator apps, recovery codes, codes by mail and SMS, step-up, risk checks; on [pages of your own](docs/authentication/own-pages.md) or on hosted ones |
| **Protocols** | OpenID Connect and OAuth 2 with PKCE, device flow, token exchange, DPoP, mutual TLS, pushed requests, logout in both channels; SAML 2.0 by a bridge; SCIM 2.0; LDAP |
| **Authorization** | Roles, relationships, attributes, context, denials and [Cedar](https://www.cedarpolicy.com/) policies in one decision; obligations; lists; delegation; AuthZEN 1.0 |
| **Governance** | Temporary and emergency access, approvals, separation of duties, reviews, unused access |
| **Tenants** | Each with its own issuer, keys, policies, audit log and host names |
| **For developers** | [Libraries](sdk/README.md) for Go, TypeScript, Python, Java, C# and PHP, REST with OpenAPI, a command line, webhooks, an [agent](docs/deployment/agent.md) for decisions beside the application |

What exactly is supported, and tested against what: [compatibility](docs/compatibility.md).

## Quick start

With Docker Compose 2.24 or newer:

```sh
git clone https://github.com/bloopdex/wardreeve
cd wardreeve/deploy/development
docker compose up          # prints an invitation link for the first administrator
```

Or download the program for Linux, macOS or Windows from the [releases](https://github.com/bloopdex/wardreeve/releases), and use a PostgreSQL 18 of yours:

```sh
export WARDREEVE_DATABASE_URL='postgres://postgres:secret@localhost:5432/wardreeve?sslmode=disable'
export WARDREEVE_PUBLIC_URL=http://localhost:8080 WARDREEVE_DEV=true WARDREEVE_MASTER_KEYS=$(wardreeve genkey)
wardreeve setup --owner admin --tenant acme    # prints the link
wardreeve serve
```

Open the link of `acme`, and you are in the console. Then connect your project:

```sh
wardreeve login http://localhost:8080/t/acme
wardreeve init docs        # an application, a client, a first policy, and .env for your code
```

[Getting started](docs/getting-started/README.md) goes on from here, to a refusal and its reason.
With HTTPS, on a server: [deployment](docs/deployment/README.md) with [Docker](docs/deployment/docker.md), Kubernetes or by hand.

## In your code

**Ask who may do what** (TypeScript; the same in [Go, Python and Java](docs/getting-started/README.md#ask-the-first-question)):

```ts sdk/typescript/example/quickstart.ts
await wardreeve.write('docs', {
  add: [{ object: { type: 'docs.document', id: '1' }, relation: 'owner', subject: { type: 'user', id: person } }],
});

// Throws if there is no answer: an error is never a permit.
const decision = await wardreeve.check({
  principal: person, // or token: the access token that came with a request
  action: 'read',
  resource: { type: 'docs.document', id: '1' },
});
```

**Let people sign in.** Any OpenID Connect library works; ours need two calls:

```ts sdk/typescript/example/app.ts
app.get('/login', async (_req, res) => {
  const { url, login } = await wardreeve.begin({ redirect: address + '/callback' });
```

and `finish` when the browser comes back ([a complete application](sdk/typescript/example/app.ts)). That uses the hosted pages. If the application is yours, it can also have
[sign-in, registration and account pages of its own](docs/authentication/own-pages.md), and nobody sees a page of Wardreeve.

**Or from a terminal:**

```sh
wardreeve check --explain ada read docs.document:1     # which path, which policy; exit code 3 for no
wardreeve role assign auditor ada --for 8h             # and then it ends by itself
wardreeve policy test docs ./policy                    # in your pipeline
wardreeve audit query --target ada --json
```

[Command line](docs/cli/README.md) · [every command](docs/cli/reference.md) · [API](docs/api/README.md)

## The console

A React application inside the program, on the public API: an overview of what needs attention, an explorer that answers *why*, *who can* and *what if*, a
studio for policies with tests and comparison, people, roles, identity providers, webhooks, requests, reviews, audit log, and a portal for developers with examples that carry your
own settings. It speaks of people and things by their names and never asks for an internal ID. It is for administrators only: people manage their own account on a page apart from it, or on yours. It works by keyboard, in light and dark, and on a phone; every page
is checked for WCAG 2.2 AA. [Administration](docs/administration/README.md)

## How it is built

```mermaid
flowchart LR
  B[Browser] -->|sign in| W
  A[Your application] -->|OpenID Connect, check| W
  A -.->|check, optional| G[Agent] -.->|signed copies| W
  C[Console, command line] -->|API| W
  I[Other providers, SCIM, LDAP] <--> W
  W[wardreeve serve<br/>one or more] --> P[(PostgreSQL 18)]
```

The server keeps nothing of its own, so you can run several. No fact and no decision is cached. [Architecture](docs/architecture.md) ·
[decisions](docs/adr/INDEX.md) · [performance](docs/performance.md)

## Security

A [threat model](docs/security/threat-model.md) with a test for each threat, the OpenID conformance suite, tests that attack, scans in every build,
releases with checksums, SBOM and provenance: [how security is worked on](docs/security/README.md#how-security-is-worked-on). It has **not** been
examined by anybody outside the project. Please report weaknesses [privately](SECURITY.md).

## More

[All documentation](docs/README.md) · [troubleshooting](docs/troubleshooting/README.md) · [changelog](CHANGELOG.md) ·
[roadmap](docs/project/roadmap.md) · [support](SUPPORT.md) · [contributing](CONTRIBUTING.md) ·
[what it is and is not](docs/project/overview.md)

`experiments/` holds the experiments of the research phase, which are not part of the product. The product was called Aegis until 1.0.0-beta.1.

[Apache-2.0](LICENSE). A [BloopLab](https://github.com/bloopdex) project.
