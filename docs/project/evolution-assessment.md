# Assessment before the second stage

What was found when 1.0.0-beta.1 was examined on 2026-12-29, before it was changed, and what became of it in 1.0.0-beta.2. Written for whoever goes on:
[technical debt](technical-debt.md), [developer experience](developer-experience-assessment.md), [security](security-readiness.md) and the
[plan](feature-roadmap.md) have the details.

## What was examined

The whole tree, all 26 decision records of that time, the documents, the schema, the workflows, the settings of the repository, the history, and the evidence of the
release: [run 52538162080](https://github.com/bloopdex/wardreeve/actions/runs/52538162080).

**What that run shows:** formatting, vet, staticcheck and govulncheck; all tests with the race detector on Linux against PostgreSQL 18; the same on
Windows and macOS without the race detector; the shared cases of four client libraries; Compose with backup and restore; Kubernetes in `kind`; Keycloak in both
directions; the conformance suite; 90 seconds of each fuzz target; the published files on four systems.

**What it does not show:** that somebody with experience in attacking such systems has tried; any identity provider except Keycloak; hardware keys and phones; a failing
database server; an encrypted connection to a directory; an upgrade from an earlier version, since there was none; anything about months of operation.
A green pipeline says that the product does what its authors thought of.

## What works, and should stay as it is

| Part | Why |
|---|---|
| One graph and one engine for identity and authorization ([ADR-006](../adr/006-relationships-in-sql.md), [ADR-024](../adr/024-one-engine-open-edges.md)) | It is the reason for the product. A change counts at once because there is nothing to synchronize |
| One program and PostgreSQL, no broker, no cache ([ADR-004](../adr/004-postgresql-single-store.md), [ADR-010](../adr/010-outbox-without-broker.md)) | Measured fast enough; each further part would have to be operated and secured |
| Tenant in every key, query and signature, with row-level security behind it | Tested on every route |
| Own protocol endpoints with the conformance suite ([ADR-016](../adr/016-own-protocol-endpoints.md)) | Passes; no library fits all of it |
| Pages for sign-in from the server ([ADR-014](../adr/014-server-rendered-pages.md)) | Work without scripts except for passkeys; the smallest surface where passwords are typed |
| The compact style of the code | Fourteen direct dependencies in Go; readable by one person |

## What was incomplete, fragile or wrong

| Found | What was done in beta.2 |
|---|---|
| The name belonged to many other security products | [Wardreeve](renaming-decision.md), with old settings accepted until 1.0.0 |
| **The policy that the console suggested gave access to people it should have refused** | Replaced, tested by scenarios, and named in the [changelog](../../CHANGELOG.md) |
| The console was forms and tables; nobody could see what needs attention, or try a change | Written anew in React ([ADR-028](../adr/028-react-console.md)): overview, status, *What if?*, policy studio, portal for developers |
| The command line could run the server, test policies and call the API, and little else | Commands for applications, clients, people, roles, sessions, audit, backup, restore, diagnostics, completion |
| Starting needed four settings and a database of one's own | A development setup with one command; `wardreeve init` writes a project's settings and first policy |
| The libraries could not pass on the ID of a request, and nobody could observe them | Request IDs, observers, cancellation in all four |
| Backup and restore were steps in a document | `wardreeve backup` and `restore`, tested, with the age of the last backup in the console |
| A database that vanished without closing its connections stopped the service for as long as callers waited, plus 15 seconds | Found by the new [failover test](../reliability.md); recovery is now a matter of seconds |
| Encrypted directory connections had only refusals tested | `TestLDAPEncrypted` with LDAPS and StartTLS |
| Upgrades could not be tested | `TestUpgrade` from each published version |
| The documents explained the product, not how to use it | Arranged by task; commands, links and quoted code are tested |
| Secrets of images: nothing scanned the container | The pipeline fails from *medium* |

## What remains open

- **An outside examination** ([security readiness](security-readiness.md)). Nothing written here replaces it.
- Trials with real providers, devices, directories and managed databases.
- A real application that depends on it.
- What is listed in [technical debt](technical-debt.md) and in [limitations](../limitations.md).

## What can change without breaking anybody

Within `/v1` only additions ([rule](../api/README.md#compatibility)). The console, the pages, texts, the log's additional fields and the layout of documents are not
part of the promise. The schema belongs to its program version ([ADR-026](../adr/026-exact-schema-version.md)), so it can change with any version that
brings a migration.
