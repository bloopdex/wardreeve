# Codebase inventory

What there is, how large it is, and where the risk sits. Counted on the branch `engineering-quality-review` on 2027-01-01; the state before is commit `da78771`.
How the parts work together: [architecture](../architecture.md).

## The product, in Go

Lines include comments. *Tests* are in the same folder.

| Package | Lines | Tests | What it is responsible for | What goes wrong if it is wrong |
|---|---:|---:|---|---|
| `internal/authz` | 5,600 | 3,052 | Decisions, relationships, roles, versions of policies, lists, copies for agents | Somebody may do what they may not |
| `internal/oauth` | 3,686 | 2,527 | OAuth 2 and OpenID Connect: clients, codes, tokens, devices, sign-out | Somebody is somebody else |
| `internal/authn` | 2,536 | 1,917 | Passwords, passkeys, codes, links, recovery, attempts | The same |
| `internal/session` | 303 | in `authn`, `oauth` | Sessions and everything that ends with them | Access outlives its end |
| `internal/federation` | 2,025 | 1,718 | Other identity providers, directories (LDAP) | Somebody comes in through a stranger's word |
| `internal/governance` | 1,289 | 1,368 | Requests, approvals, reviews, findings | Approval without approvers |
| `internal/directory` | 498 | in `api` | People and groups | – |
| `internal/tenant` | 517 | in `api`, `ops` | Organizations and their settings | One organization sees another |
| `internal/keys`, `internal/secret`, `internal/safehttp` | 785 | 523 | Signing keys, encryption at rest, calls to chosen addresses | Keys leak; calls into the inside network |
| `internal/api` | 6,599 | 3,596 | The HTTP API, SCIM, AuthZEN, the description in OpenAPI | Every one of these |
| `internal/web`, `internal/i18n` | 1,755 | 548 | Sign-in and account pages, seven languages | – |
| `internal/audit` | 686 | 365 | Audit log with a chain of seals | Something happened and nobody can tell |
| `internal/ops`, `internal/mail` | 1,900 | 1,467 | Background work, messages, export, import, end of an organization | Work is lost or done twice |
| `internal/db` | 541 | 422 | Transactions, the organization of a transaction, migrations | Everything |
| `internal/server`, `internal/agent` | 1,579 | 1,404 | Start, stop, limits, metrics; the agent beside an application | It is not there when needed |
| `cmd/wardreeve` | 3,377 | 7,056 | The program: server, administration, client; tests of the whole | – |
| `cmd/wardreeve-saml` | 1,278 | 968 | The bridge to SAML, a program of its own | Somebody comes in with a forged assertion |
| `client` | 2,207 | 429 | The Go library | Applications trust a wrong answer |

21 migrations in `internal/db/migrations`; 192 operations in `docs/openapi.json`; five places marked `shortcut:` in all languages together.

## Around it

| Part | Lines | Checked by |
|---|---:|---|
| Console (`console/`), React and TypeScript | about 4,500 | Its types, 17 tests of its rules, and the browser tests in `cmd/wardreeve` |
| Libraries for TypeScript, Python, Java, C#, PHP (`sdk/`) | about 4,300 | One set of cases for all (`sdk/contract`), servers that lie or say nothing, and the real server |
| Five workflows (`.github/workflows`) | | Pull request, complete run on demand, fuzzing each month, release, check of a release |
| Deployment (`deploy/`) | | Containers and Kubernetes are started in the pipeline |

## Where people come in

Everything from outside enters through one of these, and each was read: `internal/server` (limits, size, time), the routes in `internal/api`, the pages in `internal/web`,
`internal/oauth`, SCIM, the callbacks of providers in `internal/federation`, the agent's own address, the bridge, and the command line with its files.

## What was not read line by line

The libraries that are used, the fonts, the built files of the console, and the examples' style sheets. Earlier migrations were read for what they lock, not changed.
