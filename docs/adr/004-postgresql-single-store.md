# ADR-004: Use one PostgreSQL database, version 18 or newer, for everything

- Status: **Accepted.**
- Date: 2026-12-29

**Problem.** Which storage for identities, credentials, sessions, clients, tokens, policies, relationships, audit and key data, and how many systems?

**Context.** Each kind of data was examined separately ([R5 §1.1](../research/notes/R5-storage-distributed.md)). Codes, uniqueness, membership and audit all need atomic changes across several rows, in the same store as relationships. BloopLab normally uses embedded SQLite; this ADR departs from that and so must justify it.

**Options.**

| Option | For | Against |
|---|---|---|
| **PostgreSQL only** | All needed guarantees; row-level security; transactional upgrades | A separate server to run |
| SQLite embedded | Simplest install; fast; correct by single writer | One host; about 700 writes/s in EXP-03 for all tenants together; no row-level security |
| SQLite with Raft (Rauthy's model) | No database server and still redundant | Consensus code to own or trust; the library is Rust |
| MySQL, MariaDB | Common | `Admin` equals `admin` by default; upgrades do not roll back; no row-level security |
| CockroachDB | Serializable by default | Proprietary licence with telemetry; slowest reads here, on one node |
| Several backends behind an interface | Wider reach | Meaning differs, not syntax. OpenFGA had an authorization flaw from MySQL's collation. Zitadel dropped its second database |
| Specialized stores per data type | Each optimal | Loses the one transaction |
| Event sourcing | Full history | Zitadel is moving away from it |

**Proposed direction.** One PostgreSQL 18+. Rows are the truth; the audit record is written in the same transaction. No abstraction over databases is advertised.

**Why.** The probes confirmed the differences ([EXP-03](../../experiments/README.md#exp-03-database-guarantees)). PostgreSQL was the only database tested that combined exact comparison, transactional upgrades, row-level security and high write rates.

**Assessment.** Security: second tenant barrier; its own flaws require prompt minor updates. Performance: 2,173 authorization writes/s for one tenant, 24,438 across 32, on a desktop. Operations: backup, replication and hosting are well understood. Compatibility: applications are unaffected, since they never see this database. Cost: one test matrix.

**PostgreSQL is not safe by default.** At default isolation, read-then-write redeemed one code more than once in 39 of 40 rounds, and two administrators removed each other in 30 of 30. Hence OA-03 and the serializable rule in the architecture.

**Trade-offs.** Not a zero-dependency install.

**Consequences.** "Database independence" means the application's database is untouched. It does not mean Aegis runs on any database. PostgreSQL 17 and older are refused.

**Revisit when** the owner requires a program with no database server. That would favour SQLite for single-host installs and must be decided **before** Phase 2.

**As built (2026-12-29).** PostgreSQL 18 is required at start. Every table has the tenant in its keys; see [architecture](../architecture.md#data).
