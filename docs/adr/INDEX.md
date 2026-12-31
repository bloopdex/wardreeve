# Architecture decision records

Records 001 to 026 were written when the product was called Aegis, and still say so ([ADR-027](027-new-name-and-old-identifiers.md)).

Accepted by the owner's mandate of 2026-12-29, which gives autonomy in technical decisions. Records are not
rewritten when things change: a later one supersedes or amends them, and the earlier one says so.

| # | Decision | Status |
|---|---|---|
| [001](001-narrow-product-scope.md) | Narrow product | Superseded by 017 |
| [002](002-language-go.md) | Go, a single language | Accepted |
| [003](003-http-standard-library.md) | Standard HTTP server | Accepted |
| [004](004-postgresql-single-store.md) | One PostgreSQL 18+ | Accepted |
| [005](005-cedar-policy-engine.md) | Cedar; no language of our own | Accepted |
| [006](006-relationships-in-sql.md) | Relationships in SQL | Accepted |
| [007](007-deny-overrides-and-indeterminate.md) | Denial wins, errors refuse | Accepted, extended by 018 |
| [008](008-rest-and-authzen.md) | REST and AuthZEN | Accepted |
| [009](009-central-decisions-first.md) | Central decisions, no cache, revisions | Accepted, extended by 020 |
| [010](010-outbox-without-broker.md) | Outbox, no broker | Accepted |
| [011](011-tenants-and-organizations.md) | Tenants and organizations | Accepted |
| [012](012-oidc-protocol-library.md) | OpenID Connect from a library | Superseded by 016 |
| [013](013-keys-and-cryptography.md) | Keys and algorithms | Accepted |
| [014](014-server-rendered-pages.md) | Pages from the server | Accepted, amended by 021 |
| [015](015-deferred-protocols.md) | SAML, LDAP, SCIM deferred | Superseded by 017 |
| [016](016-own-protocol-endpoints.md) | Own OAuth and OpenID Connect endpoints on `go-jose` | Accepted |
| [017](017-complete-platform.md) | The complete platform, in one model | Accepted |
| [018](018-obligations-aegis-can-settle.md) | Wardreeve checks the obligations it can check | Accepted |
| [019](019-saml-in-a-separate-program.md) | SAML in a separate program | Accepted |
| [020](020-agent-with-signed-copies.md) | Decisions beside the application, from signed copies | Accepted |
| [021](021-console-as-static-modules.md) | Console as static modules on the API | Amended by 028 |
| [022](022-sign-in-methods-and-assurance.md) | Sign-in methods and two levels of assurance | Accepted |
| [023](023-governance-in-the-same-graph.md) | Requests, approvals and reviews in the same graph | Accepted |
| [024](024-one-engine-open-edges.md) | One decision engine; contracts at the network | Accepted |
| [025](025-beta-until-examined.md) | Beta until somebody else has examined it | Accepted |
| [026](026-exact-schema-version.md) | The program runs only with its own schema | Accepted |
| [027](027-new-name-and-old-identifiers.md) | A new name, and what keeps the old one | Accepted |
| [028](028-react-console.md) | The console is written in React and TypeScript | Accepted |
| [029](029-moving-database.md) | The server follows its database to another machine by itself | Accepted |
| [030](030-backup-command.md) | Backup and restore are commands | Accepted, amended by 034 |
| [031](031-account-scope-and-way-back.md) | Applications send people to Wardreeve's pages and get them back | Accepted, amended by 037 |
| [032](032-room-for-every-tenant.md) | One tenant cannot take the room of the others | Accepted |
| [033](033-ends-reach-everybody.md) | The end of a session reaches everybody who relied on it | Accepted |
| [034](034-backups-that-nobody-can-read.md) | Backups are encrypted, and a restore ends what might have been withdrawn | Accepted |
| [035](035-what-was-examined-and-left-out.md) | What was examined and left out | Accepted |
| [036](036-libraries-in-registries.md) | Libraries reach the registries from a release | Accepted |
| [037](037-application-owned-sign-in.md) | An application may own its sign-in and account pages | Accepted |
| [038](038-two-kinds-of-pages.md) | The management console and the account page are two things | Accepted |
| [039](039-names-and-catalogs.md) | People see names, and the server says what there is to choose from | Accepted |
| [040](040-design-language.md) | A design language of its own, and the console keeps its colors | Accepted |
| [041](041-navigation-by-task.md) | The console is ordered by tasks, and addresses stay | Accepted |
| [042](042-ends-of-accounts-and-tenants.md) | Accounts and tenants can end by themselves | Accepted |
| [043](043-clients-that-nobody-registers.md) | Clients that describe themselves, let in by an application | Accepted |
| [044](044-changes-at-the-same-time.md) | Two people cannot undo each other's change unnoticed | Accepted |
| [045](045-how-accounts-arrive.md) | How accounts arrive: import and registration | Accepted |
| [046](046-networks-for-administration.md) | Networks bind administration and tokens, not sign-in | Accepted |
| [047](047-an-address-counts-when-proven.md) | An address counts when somebody has read mail there | Accepted |
| [048](048-setup-in-files.md) | The setup of an organization in files, without a store of its own | Accepted |
| [049](049-languages.md) | Seven languages, with the English text as the key | Accepted |
| [050](050-languages-of-the-libraries.md) | Libraries in six languages, by hand, with one set of tests | Accepted |
| [051](051-keeping-the-audit-log.md) | How long the audit log is kept | Accepted |
| [052](052-a-key-at-providers.md) | A key instead of a secret at identity providers | Accepted |

The records of Phase 0 (001 to 015) use other headings: *Problem* and *Context* hold the context and requirements,
*Options* the alternatives, *Why* and *Assessment* the criteria and evidence, *Proposed direction* the decision,
*Trade-offs* the risks, *Revisit when* the conditions for looking again.
