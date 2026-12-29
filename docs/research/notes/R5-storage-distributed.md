# R5 - Storage, distributed authorization, non-functional targets, multi-tenancy

All sources accessed 2026-12-29. Labels: **[F]** documented fact with URL; **[V]** vendor/self-reported claim or benchmark; **[S]** secondary source or search summary only; **[I]** my interpretation; **[U]** unverified.
GitHub advisories: `https://github.com/<owner>/<repo>/security/advisories/<GHSA-id>`. NVD: `https://nvd.nist.gov/vuln/detail/<CVE-id>`.

---

## 0. Conclusions (all [I]; evidence below)

| # | Conclusion | Main evidence | What would change it |
|---|---|---|---|
| 1 | One SQL backend, PostgreSQL. Do not promise several. | Zitadel dropped CockroachDB; OpenFGA MySQL collation CVE; Keycloak and Ory vendor-specific bugs (1.4) | A hard zero-dependency single-binary requirement; then Rauthy's embedded SQLite+Raft is the model |
| 2 | No graph database. Tuples in a relational table, batched traversal, optional materialized closure later. | Zanzibar, SpiceDB, OpenFGA, Keto, Permify, Himeji all run on SQL/KV (1.6) | Measured p95 failure on real models after batching and closure |
| 3 | Relational source of truth, with the audit/domain event written in the same transaction. No event sourcing. | Zitadel is moving away from pure event sourcing (1.5) | Need for replay/time travel as a product feature |
| 4 | No Redis and no broker at the start. Outbox table plus polling/long poll; NOTIFY only as an optional wake-up hint. | authentik removed Redis; NOTIFY serializes commits (2.5, 2.6) | Sustained fan-out PostgreSQL cannot serve |
| 5 | Return an opaque revision token from every authorization write from day one, even if ignored at first. | OpenFGA and Keto still lack a working one years later (2.2) | Nothing; adding it later changes the API |
| 6 | No cross-request decision cache at first. If added: canonical length-prefixed keys including tenant, model and revision; absolute TTL; never cache an errored or cancelled result. | At least 9 cache/dedupe advisories (2.7) | Measured need |
| 7 | Every key is `(tenant_id, id)`, including uniqueness and FKs. FORCE RLS is the backstop, not the primary control. Issuer and signing keys per tenant. | Zitadel and Casdoor cross-tenant criticals (4.5) | - |

---

## 1. TASK A - Storage

### 1.1 Requirements per subsystem [I]

| Subsystem | Access pattern | Consistency need | Notable storage need |
|---|---|---|---|
| Tenants | Read on every request, rare write | Strong; suspension must act quickly | Root of every composite key |
| Identities | Point lookup by normalised identifier | Unique per tenant under concurrency | Unique constraint; PII separable for erasure |
| Credentials | Point read, few writes; counter updates (passkey, TOTP replay) | Strong, atomic compare-and-set | Encryption/hash format versioning |
| Sessions | High read, frequent touch | Revocation visible on next check | Expiry index; throttle last-seen writes |
| Clients | Read-mostly, cacheable | Strong on secret rotation and redirect URI change | Cache key must include tenant (Keycloak CVE-2026-94215) |
| Codes/tokens | Write-heavy, short-lived, one-time use | Atomic consume; refresh family revocation | Time partitioning or batched delete; store hashes |
| Policies + versions | Read-mostly, immutable versions | One evaluation uses a single version | Append-only versions + active pointer |
| Roles | Small, join-heavy | Same snapshot as tuples | FKs scoped by tenant |
| Relationship tuples | Traversal both ways, batch reads | Snapshot reads; causal ordering with content | Forward and reverse index; revision column |
| Audit events | Append, time-range read, delete by retention | Same transaction as the change | Partitioning, hash chain, separable PII |
| Key metadata | Read-mostly | Rotation ordered (publish before sign) | Private key encrypted, wrapping key outside the DB |

Credentials, codes, uniqueness and audit all need multi-row ACID in one store. That eliminates pure KV and eventually consistent stores as the primary.

### 1.2 Candidate comparison

| Database | Isolation: default / strongest | RLS | Recursive CTE and cycles | Change capture | Licence | Support (Dec 2026) | Cost for one engineer [I] |
|---|---|---|---|---|---|---|---|
| **PostgreSQL 18/19** | Read Committed / Serializable (SSI; retry 40001) [F] https://www.postgresql.org/docs/18/transaction-iso.html | Yes [F] https://www.postgresql.org/docs/18/ddl-rowsecurity.html | UNION dedup or `CYCLE` clause [F] https://www.postgresql.org/docs/18/queries-with.html | Logical decoding [F] https://www.postgresql.org/docs/18/logicaldecoding-explanation.html | PostgreSQL Licence https://www.postgresql.org/about/licence/ | 5 years per major https://www.postgresql.org/support/versioning/ | Low; managed everywhere |
| MySQL 8.4 / 9.7 LTS | Repeatable Read with next-key locks / Serializable [F] https://dev.mysql.com/doc/refman/8.4/en/innodb-transaction-isolation-levels.html | None found | UNION DISTINCT; `cte_max_recursion_depth` 1000; no CYCLE seen [F] https://dev.mysql.com/doc/refman/8.4/en/with.html | Binlog [U] | GPLv2/commercial [U] | 9.7 LTS to 2034-04 https://endoflife.date/mysql | Low, but app-only tenancy |
| MariaDB 11.8 | Repeatable Read; `innodb_snapshot_isolation` on by default from 11.6.2 [F] https://mariadb.com/docs/server/reference/sql-statements/administrative-sql-statements/set-commands/set-transaction | None found | UNION; `max_recursive_iterations` https://mariadb.com/docs/server/reference/sql-statements/data-manipulation/selecting-data/common-table-expressions/recursive-common-table-expressions-overview | Binlog [U] | GPLv2 [U] | 11.8 to 2028-06 https://endoflife.date/mariadb | As MySQL; behaviour is diverging |
| SQLite 3.55 | Serializable via single writer; WAL reads are snapshots [F] https://www.sqlite.org/isolation.html | None | UNION dedup https://www.sqlite.org/lang_with.html | None built in; Litestream copies the WAL asynchronously, with a loss window https://litestream.io/how-it-works/ | Public domain | Support intended to 2050 https://www.sqlite.org/lts.html | Lowest; one host only (WAL cannot use a network FS https://www.sqlite.org/wal.html) |
| CockroachDB 26.4 | Serializable; client retries [F] https://www.cockroachlabs.com/docs/stable/transactions | Yes; bypassed by FKs, owner unless FORCE; CDC not filtered https://www.cockroachlabs.com/docs/stable/row-level-security | Yes https://www.cockroachlabs.com/docs/stable/common-table-expressions | Changefeeds | Proprietary; free tier under $10M revenue, annual renewal, mandatory telemetry https://www.cockroachlabs.com/docs/stable/licensing-faqs | - | High; licence risk for a self-hosted product |
| YugabyteDB | Read Committed only when enabled, otherwise maps to Snapshot https://docs.yugabyte.com/stable/architecture/transactions/isolation-levels/ | Yes https://docs.yugabyte.com/stable/explore/ysql-language-features/advanced-features/ | PG-compatible [U] | PG slots or gRPC https://docs.yugabyte.com/stable/additional-features/change-data-capture/ | Core Apache 2.0 https://raw.githubusercontent.com/yugabyte/yugabyte-db/master/LICENSE.md | - | High: RF3, 16+ cores/64 GB for production YSQL https://docs.yugabyte.com/stable/deploy/checklist/ |
| TiDB | Snapshot labelled Repeatable Read; write skew possible; no Serializable https://docs.pingcap.com/tidb/stable/transaction-isolation-levels/ | None seen [U] | Yes [U] | TiCDC [U] | Apache 2.0 https://raw.githubusercontent.com/pingcap/tidb/master/LICENSE | 8.5 LTS | High: PD+TiKV+TiDB nodes https://docs.pingcap.com/tidb/stable/hardware-and-software-requirements/ |
| SQL Server 2025 | Read Committed (locking) / Serializable https://learn.microsoft.com/en-us/sql/t-sql/statements/set-transaction-isolation-level-transact-sql | Yes, applies even to dbo; `SESSION_CONTEXT` can be `@read_only`; side channels and CDC leaks documented https://learn.microsoft.com/en-us/sql/relational-databases/security/row-level-security | Yes [U] | CDC | Proprietary editions https://learn.microsoft.com/en-us/sql/sql-server/editions-and-components-of-sql-server-2025 | To 2036-01 (extended) https://endoflife.date/mssqlserver | Licence cost |
| FoundationDB 7.4 | Strict serializable, optimistic https://apple.github.io/foundationdb/developer-guide.html | None | None: build it yourself | [U] | Apache 2.0 [U] | - | High: 5 s and 10 MB transaction limits https://apple.github.io/foundationdb/known-limitations.html ; SQL, indexes and migrations are yours |
| libSQL / Turso | Turso adds concurrent MVCC writes [V] https://raw.githubusercontent.com/tursodatabase/turso/main/README.md | None | SQLite family | - | MIT [U] | libSQL server last released 2025-02; README points to Turso as the intended direction https://raw.githubusercontent.com/tursodatabase/libsql/main/README.md | Moving target |
| Neo4j | Read committed; stronger effects need explicit locks https://neo4j.com/docs/operations-manual/current/database-internals/concurrent-data-access/ | n/a | Native | Enterprise [U] | Community GPLv3 https://neo4j.com/licensing/ | Monthly releases | High: second store; clustering is Enterprise |
| Memgraph | Not checked | n/a | Native | - | BSL; RBAC, HA, multi-tenancy are Enterprise https://memgraph.com/docs/database-management/enabling-memgraph-enterprise | - | High |
| Apache AGE | PostgreSQL's | [U] | Cypher | PostgreSQL's | Apache 2.0 [U] | README lists PG 11-18, not 19 https://raw.githubusercontent.com/apache/age/master/README.md | Tied to an extension's upgrade pace |
| Dgraph v25 | Not checked | n/a | Native | - | Apache 2.0 https://raw.githubusercontent.com/dgraph-io/dgraph/main/README.md | - | High |
| Valkey / Redis | No relational constraints | None | None | Streams | Valkey BSD-3 https://valkey.io/topics/faq/ ; Redis RSALv2/SSPLv1/AGPLv3 https://redis.io/legal/licenses/ | - | Cache only; second failure domain |
| MongoDB | Multi-document transactions [U] | None | `$graphLookup` [U] | Change streams [U] | SSPL https://www.mongodb.com/legal/licensing/server-side-public-license/faq | - | No advantage for this data |

Support dates come from endoflife.date (secondary, consistent with the vendor pages opened). PostgreSQL 19 is GA since 2026-11-19 (19.0); 18.7 is current and supported to 2030-11.
[I] Target PostgreSQL 18 as the minimum. 19 has only its initial release so far.

**HA, backup, migrations for PostgreSQL**
- [F] PITR uses a base backup plus WAL archiving. https://www.postgresql.org/docs/18/continuous-archiving.html
- [F] Serializable isolation is not available on a hot standby. https://www.postgresql.org/docs/18/hot-standby.html - [I] do not plan strongly consistent checks against replicas.
- [F] An abandoned replication slot retains WAL and can take the database down; slots may resend changes after a crash. https://www.postgresql.org/docs/18/logicaldecoding-explanation.html
- [F] Unique and primary keys on a partitioned table must include the partition key. https://www.postgresql.org/docs/18/ddl-partitioning.html - [I] an audit table partitioned by time cannot by itself enforce globally unique event IDs.
- [I] PostgreSQL DDL is mostly transactional, so failed migrations roll back; MySQL migrations can stop half-applied. This was a recurring theme in the Ory issues in 1.4.

### 1.3 Surprise: SQL/PGQ did not ship in PostgreSQL 19

- [F] Property-graph queries were committed to master on 2026-03-16 (commit 2f094e7ac6) and **reverted on 2026-09-07** (commit b1f106c80c) before GA, after open design issues. https://www.postgresql.org/message-id/E1x3f62-00000003sxF-0zQO@gemulon.postgresql.org , https://www.postgresql.org/message-id/CAAKRu_bEtjWYWhYxSo0o_t3DaZYRQd5PkC0abA0g9Mp4+ovH0w@mail.gmail.com
- [F] The PG19 release notes contain no graph feature. https://www.postgresql.org/docs/19/release-19.html
- [S] A vendor page puts it at PG20 (2027) at the earliest. https://neon.com/postgresql/postgresql-19/sql-pgq-graph-queries
- [I] Any article that presents PGQ as a shipped PG19 feature is out of date.

### 1.4 What comparable products use, and why

| Product (version Dec 2026) | Store | Documented reason or lesson |
|---|---|---|
| Keycloak 26.8.4 | PostgreSQL, MySQL, MariaDB, Oracle, MSSQL and variants https://www.keycloak.org/server/db | Pays for it: READ COMMITTED switch for MySQL/MariaDB login deadlocks; vendor bugs #41504, #15528, #40784, #27590, #38293, #38470, #52875 (https://github.com/keycloak/keycloak/issues). 26.8 stateless mode removes the external Infinispan https://www.keycloak.org/docs/latest/release_notes/index.html |
| Zitadel 4.23.2 | PostgreSQL only since v3 | Cloud left CockroachDB for data residency, latency, compute and roughly 3x cost [V] https://zitadel.com/blog/move-to-postgresql ; "operational complexity and specific compatibility issues outweighed the benefits" https://zitadel.com/docs/support/advisory/a10015 ; several backends "increased our maintenance burden and complicated our testing matrix" https://zitadel.com/blog/zitadel-v3-announcement |
| Ory 26.2.0 | PostgreSQL, MySQL, CockroachDB; SQLite not for production https://www.ory.com/docs/self-hosted/deployment | MySQL migration pain: ory/kratos #1984, #2167, #505; ory/hydra #1348, #377, #1790 |
| FusionAuth | PostgreSQL or MySQL, but tests only with PostgreSQL https://fusionauth.io/docs/get-started/download-and-install/system-requirements | "Supported" and "tested" differ |
| authentik 2026.11 | PostgreSQL only; Redis removed in 2025.10 https://goauthentik.io/blog/2025-11-13-we-removed-redis/ | One fewer component, hard Redis HA, licence doubt. Cost: about 50% more PG connections, four releases of migration; session-deletion bug CVE-2025-29928 affected DB session storage |
| Rauthy 0.38.5 | Embedded Hiqlite (SQLite+Raft) by default, or PostgreSQL https://raw.githubusercontent.com/sebadob/rauthy/main/README.md | Best evidence for a tiny self-contained HA deployment: about 40 MB single, 65 MB HA [V] |
| Kanidm 1.12 | SQLite as a durable KV; own index layer; refuses other SQL backends https://kanidm.github.io/kanidm/stable/frequently_asked_questions.html | Eventually consistent replication |
| OpenFGA 1.23.1 | PostgreSQL, MySQL, SQLite (beta) | CVE-2026-55170: MySQL's case-insensitive collation let two distinct checks share a result (GHSA-cf98-j28v-49v6). A portability choice became an authorization bug |
| SpiceDB 1.58.0 | CockroachDB, Spanner, PostgreSQL, MySQL https://raw.githubusercontent.com/authzed/docs/main/app/spicedb/concepts/datastores/page.mdx | PostgreSQL recommended for a single region; MySQL "not recommended" |
| Permify 1.7.6 | PostgreSQL, or memory https://docs.permify.co/setting-up/configuration | - |
| Keto 26.2.0 | As Ory | N+1 SQL per traversal: over 1 s for one object in about 200 projects (https://github.com/ory/keto/issues/1519, open) |

**Cost of several SQL backends [I].** The cost is semantics, not syntax: collation, default isolation, deadlock behaviour, DDL inside transactions, and no RLS in MySQL. Each multiplies the security test matrix. An internal storage interface is fine; advertising a second backend is not.

### 1.5 Event sourcing in Zitadel

- Benefits [F]: full audit trail, time travel, new projections by replay. https://zitadel.com/docs/concepts/eventstore/overview
- Costs, in their own words [F]: a "complexity tax"; username uniqueness impossible without lookup tables; joins reimplemented in the application. They now "write to relational tables first, then generate events", starting with v5. https://zitadel.com/blog/relational-core-event-driven-soul-evolving-zitadel-for-scale
- https://github.com/zitadel/zitadel/issues/9599 [F]: projections are eventually consistent (this breaks Terraform), cannot be updated concurrently, get stuck, and have no foreign keys.
- Measured effect [V]: in their v4.17.1 benchmark, human password login reached 49/s with p95 16.6 s, and 86% of top-query time was waiting on a projection advisory lock. https://github.com/zitadel/zitadel/tree/main/apps/docs/content/apis/benchmarks/v4.17.1
- [I] The useful part (who changed what, atomically) comes from inserting an event row in the same transaction.

### 1.6 Is a graph database necessary?

**No**
- [F] Zanzibar stores tuples in Spanner and flattens group nesting in the Leopard index. https://www.usenix.org/system/files/atc19-pang.pdf
- [S] Airbnb Himeji: Aurora plus sharded in-memory cache, CDC invalidation, 850k entities/s, p99 about 12 ms, about 98% hit rate. https://www.infoq.com/news/2021/05/airbnb-himeji
- [S] Carta: precomputed subpaths in two index sets modelled on Zanzibar's; median 7 ms, p95 12 ms including network. A companion post gives 50 ms p95 with filters. https://medium.com/building-carta/user-authorization-in-less-than-10-milliseconds-f20d277fec47 (read only as a search summary; that it runs on PostgreSQL is [U])
- [F] GitLab stores resolved project membership in a `project_authorizations` table. https://docs.gitlab.com/development/permissions/predefined_roles/
- [V] Melange compiles OpenFGA models to PL/pgSQL. https://raw.githubusercontent.com/pthm/melange/main/README.md . The `zanzibar` crate uses a recursive CTE and claims fitness to about 10M rows before memory spikes. https://docs.rs/crate/zanzibar/0.1.0

**Yes**
- [V] Neo4j customer Telenor: 20 minutes to milliseconds (2013). https://neo4j.com/?p=49958
- [F] A ReBAC paper found neighbour retrieval about 20x faster in Neo4j than MySQL (2015). https://arxiv.org/pdf/1503.06154
- [V] Permit.io moved from an in-memory graph to SurrealDB beyond tens of millions of relationships. https://surrealdb.com/customer/permitio.md
- [F] AWS presents Neptune as complementary to a ReBAC engine, not a replacement. https://aws.amazon.com/blogs/database/graph-powered-authorization-relationship-based-access-control-for-access-management/

**Assessment [I].** The pro-graph evidence is old, vendor-supplied, or not about bounded checks. Authorization checks start from two known nodes, are depth-limited, and must be transactional with identity data. The known failure is naive N+1 traversal. Mitigations in order: batch each breadth-first level into one query; depth and fan-out limits; covering indexes in both directions; a materialized closure for group nesting only. I found no independent head-to-head benchmark, so measure on Aegis' own models.

### 1.7 Audit storage

- [F] History trees (Crosby and Wallach) give compact proofs and support agreed deletion with proof. https://static.usenix.org/event/sec09/tech/full_papers/crosby.pdf . RFC 9162 defines Merkle inclusion and consistency proofs. https://www.rfc-editor.org/rfc/rfc9162.txt . Tessera is a production tile-log library. https://raw.githubusercontent.com/transparency-dev/tessera/main/README.md
- [F] AWS ended QLDB support on 2025-07-31 and recommends Aurora PostgreSQL. https://aws.amazon.com/blogs/database/migrate-an-amazon-qldb-ledger-to-amazon-aurora-postgresql/ - [I] a warning against specialised ledger products.
- [F] GDPR storage limitation, Art. 5(1)(e) https://gdpr-info.eu/art-5-gdpr/ ; erasure and its legal-obligation exception, Art. 17(3)(b) https://gdpr-info.eu/art-17-gdpr/
- [F] EDPB Guidelines 02/2025 v2.0 (July 2026), about blockchains: a keyed or salted hash is still personal data; after the key or salt is deleted it should no longer be linkable; **unkeyed hashes are generally not sufficient** on a public chain; recording hashed personal data on-chain is still "not advisable"; if strong integrity is not needed, use other tools (paras 52-54, 103-104). https://www.edpb.europa.eu/system/files/2026-07/edpb_guidelines_202502_blockchain_v2_en.pdf - [I] applies by analogy to a private hash chain, with less force because the operator can delete old segments.
- [F] CNIL recommends keeping access logs between 6 months and 1 year. https://www.cnil.fr/fr/la-cnil-publie-une-recommandation-relative-aux-mesures-de-journalisation
- [I] Design: append-only monthly partitions; INSERT-only role; pseudonymous actor IDs; PII in a separate erasable table; chain over a per-record salted commitment; one chain per tenant; periodic signed checkpoint exported outside the database. A chain kept only in the same database does not stop an administrator who can rewrite all of it.
- [I] A single chain head serializes writers. Chain asynchronously in batches, accepting a short unsealed window.

---

## 2. TASK B - Distributed authorization and consistency

### 2.1 Zanzibar numbers [F] https://www.usenix.org/system/files/atc19-pang.pdf

| Item | Value |
|---|---|
| Scale | over 2 trillion tuples, about 100 TB, over 30 locations, over 10,000 servers, over 10M client QPS |
| Mix (peak) | Check 4.2M, Read 8.2M, Expand 760K, Write 25K |
| Check "Safe" (zookie older than 10 s) p50/p95/p99 | 3.0 / 9.46 / 15.0 ms |
| Check "Recent" | 2.86 / 60.0 / 76.3 ms |
| Write | 127 / 233 / 401 ms |
| Availability | over 99.999% across 3 years (5 s and 15 s thresholds) |
| Leopard | 1.56M QPS median; under 150 us median, under 1 ms p99 |

Lessons: a zookie means "at least as fresh as", which solves the new-enemy problem; evaluation times are rounded (1 or 10 s) so caches can share; asking for recent data costs about 6x at p95.

### 2.2 Consistency offered by available engines

| Engine | Modes | Token | Notes |
|---|---|---|---|
| SpiceDB | minimize_latency (default), at_least_as_fresh, at_exact_snapshot, fully_consistent | ZedToken | 5 s default quantization. On CockroachDB fully_consistent does not guarantee read-after-write, because of clock skew. https://raw.githubusercontent.com/authzed/docs/main/app/spicedb/concepts/consistency/page.mdx , https://authzed.com/blog/prevent-newenemy-cockroachdb |
| OpenFGA | MINIMIZE_LATENCY, HIGHER_CONSISTENCY (skips cache) | **None**; roadmap #67 still open, "Not yet" in 2025-06 https://github.com/openfga/roadmap/issues/67 | Strong when caching is off (default), but the production guide recommends turning the cache on. https://raw.githubusercontent.com/openfga/openfga.dev/main/docs/content/interacting/consistency.mdx , https://openfga.dev/docs/best-practices/running-in-production |
| Keto | latest | `snaptoken` is in the API but **"not implemented yet and has no effect"** | https://raw.githubusercontent.com/ory/keto/master/proto/ory/keto/relation_tuples/v1alpha2/check_service.proto |
| Permify | Snap tokens | Yes | https://docs.permify.co/operations/snap-tokens |
| AWS Verified Permissions | Eventually consistent policy changes, "a few seconds" | None found | https://docs.aws.amazon.com/verifiedpermissions/latest/apireference/API_CreatePolicy.html |

- OpenFGA's documentation sample for choosing a mode appears **inverted** (recently modified objects take the cached branch). Do not copy it.
- SpiceDB Materialize (Leopard-like) excludes caveats, wildcards, `.all` and expiring relationships on the path, and lags. https://raw.githubusercontent.com/authzed/docs/main/app/materialize/getting-started/limitations/page.mdx

### 2.3 Where decisions are evaluated

| Model | Example | Revocation latency | When the control plane is down | Fit [I] |
|---|---|---|---|---|
| Central service | SpiceDB, OpenFGA, AVP | Next check, plus cache TTL | No decisions: caller must deny | Phase 1 default |
| Sidecar, pulled policy | OPA bundles | Poll interval (sample 60-120 s) or long poll | Keeps last bundle; can start from disk. https://www.openpolicyagent.org/docs/management-bundles | Policy yes, relationship data no |
| Sidecar, pushed policy | Cerbos Hub, OPAL https://docs.opal.ac/overview/architecture | Seconds [V] | Cached bundle; CDN start-up https://docs.cerbos.dev/cerbos-hub/decision-points | Later phase |
| Edge with local directory | Topaz/Aserto | Sync interval | Continues, resyncs later https://docs.aserto.com/docs/edge-authorizers/overview | Heavier client |
| Read-only fallback | Oso | Sync every 30 min https://www.osohq.com/docs/deploy/fallback-nodes.md | Used only on 5xx or connection failure | Explicit staleness trade |
| Local data, central rules | Oso Local Authorization returns SQL https://www.osohq.com/docs/develop/facts/local-authorization.md | Local data is current | - | Good for list filtering |

**Fail-open traps**
- [F] OPA returns HTTP 200 with no `result` when a decision is undefined; the policy or caller must default to deny. https://www.openpolicyagent.org/docs/integration
- [F] Bundle signature checking applies only if configured; on verification failure OPA keeps the old bundle. https://www.openpolicyagent.org/docs/management-bundles
- [U] No documented maximum bundle age after which OPA denies. [I] Aegis should specify one: a bundle carries `not_after`, and the evaluator denies beyond it.

### 2.4 Published revocation and propagation figures [F]

| System | Figure |
|---|---|
| AWS IAM | Eventually consistent, no number https://docs.aws.amazon.com/IAM/latest/UserGuide/troubleshoot_general.html |
| Google Cloud IAM | Typically 2 min, possibly 7+ min; group changes can take hours https://cloud.google.com/iam/docs/access-change-propagation |
| Entra CAE | Near real time for critical events; policy/group changes up to one day; tokens up to 28 h in CAE sessions https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-continuous-access-evaluation |
| AVP behind API Gateway | Authorizer caches decisions 120 s by default https://docs.aws.amazon.com/verifiedpermissions/latest/userguide/policy-stores-api-userpool-considerations-troubleshooting.html |
| Auth0 FGA load test | 10 s cache (URL in 3.1) |
| SpiceDB | 5 s quantization by default |

Standards [F]: CAEP 1.0 final (session-revoked, token-claims-change, credential-change) https://openid.net/specs/openid-caep-1_0-final.html ; SSF 1.0 final with push (RFC 8935) and poll (RFC 8936) https://openid.net/specs/openid-sharedsignals-framework-1_0-final.html . BeyondCorp bases access on device and user, not network. https://research.google.com/pubs/archive/43231.pdf
[I] A self-contained access token cannot be revoked faster than its TTL without an online check. State the bound per validation mode and document it.

### 2.5 PostgreSQL pitfalls for change streams

1. **Sequence numbers are not commit order.** [F] `nextval` is non-transactional. https://www.postgresql.org/docs/18/functions-sequence.html . A reader using `id > last_seen` skips a lower ID that commits later. Fix: store `pg_current_xact_id()` and read only rows below `pg_snapshot_xmin(pg_current_snapshot())`. https://event-driven.io/en/ordering_in_postgres_outbox/
   - Cost [I]: one long-running write transaction stalls the stream. Set timeouts and alert on lag.
2. **xid8 revisions are tied to one cluster.** [F] SpiceDB uses xid8 plus `pg_snapshot` (https://github.com/authzed/spicedb/tree/main/internal/datastore/postgres). After dump/restore or logical migration, data can appear "in the future" and be invisible until `datastore repair`. https://github.com/authzed/spicedb/issues/1642
   - It still needed correctness fixes in 2026: PR #3532 (Watch redelivery), PR #3243 (replica guard).
   - [I] Simplest alternative: a per-tenant revision row incremented with `UPDATE ... RETURNING` in the same transaction. It serializes authorization writes per tenant, survives restore, and gives commit-ordered revisions. Zanzibar's peak write rate is about 0.6% of its check rate, so this is probably affordable; benchmark it.
   - [I] The token should include an epoch that is bumped after a restore. Otherwise tokens issued before a PITR refer to revisions that will be reused.
3. **NOTIFY serializes commits.** [F] Payload under 8000 bytes, 8 GB queue, commit fails if the queue is full. https://www.postgresql.org/docs/18/sql-notify.html . [V] It caused a production outage at Recall.ai through a global lock at commit. https://www.recall.ai/blog/postgres-listen-notify-does-not-scale
   - **Contradiction:** that post now says it is fixed in core. The cited commit (282b1cde9d, PG19) claims only fewer wake-ups, and PG19's `async.c` still takes `LockSharedObject(DatabaseRelationId, InvalidOid, 0, AccessExclusiveLock)`. https://github.com/postgres/postgres/blob/REL_19_STABLE/src/backend/commands/async.c . I treat it as not fixed.
4. **LISTEN does not work through PgBouncer transaction pooling.** [F] https://www.pgbouncer.org/features.html

### 2.6 Distributing changes without a broker

| Method | Good | Limit | Verdict [I] |
|---|---|---|---|
| Outbox + long poll with cursor | Resumable, plain HTTP; same shape as OPA bundle long polling and RFC 8936 | Holds connections | **Default** |
| SSE | Simple push, resume by event ID | Proxy buffering | Optional later |
| Webhooks + outbox | Fits third parties | Retries, SSRF, ordering | For customers. Use Standard Webhooks: signed `id.timestamp.payload`, HMAC-SHA256 or ed25519, id as idempotency key https://raw.githubusercontent.com/standard-webhooks/standard-webhooks/main/spec/standard-webhooks.md |
| Logical decoding | Complete, commit order | Slot can fill the disk; needs replication privileges | Not initially |
| NATS (Apache 2.0) / Kafka | Fan-out, replay | One more stateful system; still needs the outbox for atomicity | Only with measured need |

### 2.7 Authorization bugs caused by caching or consistency

| Product | Reference | Cause |
|---|---|---|
| SpiceDB | https://github.com/authzed/spicedb/issues/3431, fixed v1.57.1 | TTL was extended on every read since v1.54.0, so hot results never expired; on MySQL an expired relationship could keep granting indefinitely, even with fully_consistent |
| SpiceDB | GHSA-4342-4fvm-jj66; CVE-2026-46668 | Canonical cache-key collisions (nested exclusion; nested caveat lists) |
| OpenFGA | CVE-2026-137181 (high) | A timeout or cancellation produced a wrong result, which was cached |
| OpenFGA | CVE-2024-56323, CVE-2026-33729, CVE-2026-41131, CVE-2026-48096 | Cache-key construction |
| OpenFGA | CVE-2026-34972; CVE-2026-55170 | BatchCheck deduplication; MySQL collation |
| OpenFGA / SpiceDB | GHSA-5278-rrxc-mgf7; GHSA-6qhq-x5q6-h5cm | Not caching: exclusion ("but not") mishandled, so excluded subjects or objects were listed |
| Keycloak | CVE-2026-94215 | Per-request client cache without realm check |
| Keycloak | CVE-2026-9802; CVE-2026-8922 | Revoked refresh token replay after restart; introspection ignored realm notBefore |
| authentik | CVE-2025-29928 | Deleted sessions stayed valid with DB session storage |
| Rauthy | GHSA-c4pr-25qq-29vr | Revoked device kept refreshing |

Totals: OpenFGA 34 published advisories, SpiceDB 21. [I] These are specialist teams. The repeating traps are cache-key encoding, errors treated as "not in the excluded set", and lists disagreeing with checks. Property tests should compare cached with uncached, list with check, and the evaluator with a naive reference evaluator.

---

## 3. TASK C - Non-functional targets

### 3.1 Published numbers

| Source | Conditions | Result |
|---|---|---|
| SpiceDB [V] https://authzed.com/blog/google-scale-authorization | 1M QPS, 100B relationships, about 96% cache hits, large CockroachDB cluster | Check p50 3.05, p95 5.8 ms; write p95 48-74 ms; own target check p95 under 25 ms |
| Auth0 FGA [V] https://auth0.com/blog/getting-unlimited-scalability-with-okta-fine-grained-authorization.md | 1.05M RPS, 100B tuples, 0% cache | p50 11.9, p95 19.5, p99 38.5 ms; about 3,500 RPS per 16 vCPU |
| Keycloak [V] https://www.keycloak.org/high-availability/single-cluster/concepts-memory-and-cpu-sizing | Per vCPU | 15 password logins/s; 120 client-credential grants/s; 120 refreshes/s; 1250 MB base RAM per pod |
| Zitadel v4.17.1 [V] (URL in 1.5) | 600 closed-loop users, 7 app nodes of 6 vCPU, one 8 vCPU DB, saturated | Introspection 2,297/s, p50 46 ms, p95 1.16 s; password login 49/s, p50 4.76 s |
| Hiqlite [V] https://raw.githubusercontent.com/sebadob/hiqlite/main/README.md | 3 nodes on localhost, NVMe | 24.5k inserts/s; not a network figure |

Caution: the Zitadel percentiles are at saturation with a closed loop; they show the bottleneck, not normal latency. SpiceDB and Auth0 used very different cache rates and are not comparable.

**Memory [V]:** Rauthy 35-65 MB; Oso fallback 256 MB; Zitadel about 512 MB (https://zitadel.com/docs/self-hosting/manage/production); FusionAuth 512 MB-1 GB; Keycloak 1250 MB; authentik minimum 2 CPU/2 GB (https://docs.goauthentik.io/install-config/install/docker-compose/).

### 3.2 Availability commitments

| Service | SLA |
|---|---|
| Auth0 | 99.99% monthly https://auth0.com/docs/troubleshoot/customer-support/services-level-descriptions.md |
| Okta | 99.99% https://www.okta.com/blog/2020/07/99-point-99-percent-uptime-for-all |
| Entra | 99.99% promised; reported low 99.568% (March 2021); calculation changed April 2025 https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-sla-performance |
| Cognito | Credits below 99.9% (Lite/Essentials) or 99.99% (Plus) https://aws.amazon.com/cognito/sla/ |
| AVP | Credits below 99.9% https://aws.amazon.com/verified-permissions/sla/ |

RTO/RPO: a page on okta.com states six-hourly backups, "near-zero" RPO and "immediate" RTO, without numbers. https://www.okta.com/identity-101/identity-cloud-scalability-and-reliability/ . I found no contractual RTO/RPO from any vendor [U].
Entra's backup authentication system serves only users who used the same app and device in the last 3 days. https://learn.microsoft.com/en-us/entra/architecture/backup-authentication-system

### 3.3 Proposed starting targets [I] - hypotheses to benchmark, not facts

Reference deployment: 2 app instances with 2 vCPU, one PostgreSQL with 4 vCPU/16 GB, same zone, 100k users, 1M tuples, open-loop load at 50% of saturation.

| Metric | Target | Basis |
|---|---|---|
| Check, uncached, depth up to 5 | p50 under 5, p95 under 20, p99 under 50 ms | p95/p99 near Auth0's uncached figures; p50 is ambitious but at far smaller scale |
| Client-credentials token | p95 under 50 ms | Judgement |
| Introspection | p95 under 20 ms | One indexed read |
| Password login, server side | p95 under 700 ms, hash 200-400 ms of it | Hashing dominates; size by CPU |
| Password throughput | Derive from hash cost: 1 / hash CPU seconds per vCPU | Keycloak publishes 15/s with its own hash settings; a 250 ms hash caps at 4/s per vCPU |
| Revocation via introspection or check | Next request, no cache | - |
| Revocation, offline JWT | Token TTL (5 min default) | Document it |
| Policy to remote evaluators | p95 under 5 s; deny when over the maximum age | AVP "seconds", Cerbos push |
| Availability | 99.9% as a design objective, not an SLA | Self-hosted; the operator controls most of it |
| RPO / RTO | 5 min / 1 h with WAL archiving; must be proven by a restore drill | Judgement |
| Memory | Under 256 MB per instance idle | Rauthy shows far less is possible |

---

## 4. TASK D - Multi-tenancy

### 4.1 Isolation models

| Model | Practical tenant count | For | Against |
|---|---|---|---|
| Shared schema + `tenant_id` | Millions | One migration, simple pooling | One missing predicate leaks; per-tenant restore is hard |
| Schema per tenant | Hundreds | Easier export | Migrations and catalogue grow with tenants |
| Database per tenant | Tens | Strong isolation, own backup | Connections, migrations, operations |

Counts [V] https://www.crunchydata.com/blog/designing-your-postgres-database-for-multi-tenancy ; restore and noisy-neighbour guidance [F] https://learn.microsoft.com/en-us/azure/architecture/guide/multitenant/approaches/storage-data

**New evidence against schema-per-tenant:** authentik offered exactly that (a `t_*` PostgreSQL schema per tenant, enterprise preview) and **removed multi-tenancy in 2026.11**, directing customers to separate instances. [F] https://github.com/goauthentik/authentik/blob/main/website/docs/releases/2026/v2026.11/index.mdx , https://github.com/goauthentik/authentik/blob/main/website/docs/sys-mgmt/tenant-extraction.mdx . The section I read does not give the reason [U].

[I] Shared schema for all tenants; a customer needing hard isolation gets a separate deployment of the same product. Provide per-tenant export/import early, since single-tenant restore depends on it.

### 4.2 RLS as defence in depth

Rules
- [F] Table owner, superuser and BYPASSRLS roles skip policies; use `FORCE ROW LEVEL SECURITY` and a non-owner runtime role (FORCE does not bind superusers or BYPASSRLS). No policy means deny. FK and unique checks always bypass RLS (existence leak). https://www.postgresql.org/docs/18/ddl-rowsecurity.html
- [F] Under transaction pooling, session `SET` is unsupported. https://www.pgbouncer.org/features.html . Use `set_config('app.tenant_id', $1, true)` inside each transaction; plain `SET` can leave one tenant's context for the next request.
- [F] Views bypass RLS by default; index the policy columns; wrap functions in a subselect. https://supabase.com/docs/guides/database/postgres/row-level-security
- [I] A missing setting must raise or match nothing. Test every query with no tenant and with the wrong tenant.

RLS itself has had holes [F] https://www.postgresql.org/support/security/

| CVE | Issue | Fixed in |
|---|---|---|
| CVE-2026-120154 | INSERT ... ON CONFLICT can read rows despite policies | 18.7 |
| CVE-2026-116311 | DROP OWNED can remove restrictive policies on non-owned tables | 18.7 |
| CVE-2026-14666 | Row-security caching disregards role modifications | 18.6 |
| CVE-2025-8713 | Optimizer statistics expose sampled rows | 17.6 |
| CVE-2024-10976 | Policies below subqueries disregard user ID changes | 17.1 |

[I] Two concern role changes: select the tenant with a setting, not with `SET ROLE` per tenant. RLS is a net, and it requires prompt minor upgrades.

### 4.3 How competitors model tenants

| Product | Model | Issuer / keys |
|---|---|---|
| Keycloak | Realm = isolated; Organizations = B2B grouping inside a realm https://www.keycloak.org/2024/06/announcement-keycloak-organizations | Per realm |
| Zitadel | Instance > organization > project https://zitadel.com/docs/concepts/structure/instance | Issuer per instance, shared by organizations |
| Auth0 | Tenant, with Organizations inside https://auth0.com/docs/manage-users/organizations/organizations-overview.md | Per tenant |
| Ory | Project = tenant; open-source Kratos is single-tenant https://www.ory.com/docs/kratos/guides/multi-tenancy-multitenant | Per project [I] |
| authentik | None since 2026.11; "brands" cover branding and default flows https://docs.goauthentik.io/brands/ | Not checked |

Keycloak with many realms scales poorly: O(N^2) start-up regression with 732 realms (https://github.com/keycloak/keycloak/issues/46605) and an unusable admin API at about 150 realms in 26.8.3 (https://github.com/keycloak/keycloak/issues/56436).
[I] Two levels are the common pattern: **tenant** (security boundary) and **organization** (grouping inside it). Do not use one concept for both.

### 4.4 Issuer and keys

- [F] A client using several authorization servers must defend against mix-up, through `iss` or distinct redirect URIs. https://www.rfc-editor.org/rfc/rfc9700.txt (4.4), https://www.rfc-editor.org/rfc/rfc9207.txt . Path-based issuers have defined metadata locations. https://www.rfc-editor.org/rfc/rfc8414.txt
- [I] `https://host/t/{tenant}` as issuer, own JWKS, `iss` always returned. Look up keys by (tenant, kid); a shared key turns any missing `iss` check into cross-tenant access.
- [I] Take the tenant from the URL or authenticated principal only, never from a client-supplied header.

### 4.5 Real cross-tenant failures

| Case | Cause |
|---|---|
| Entra CVE-2025-55241 (CVSS 10) | Legacy API did not validate the originating tenant of unsigned "Actor" tokens; no logs. https://dirkjanm.io/obtaining-global-admin-in-every-entra-id-tenant-with-actor-tokens/ |
| Zitadel GHSA-5gr8-8wfj-3rhc, GHSA-68mv-8rxc-2rrr (critical) | Caller-chosen ID reused another organization's project/user ID; uniqueness checked only within the organization. Both begin in 4.15.2 |
| Zitadel GHSA-pq2q-2c6r-75c4 (critical) | Permission checked against the organization named in a request header, not the target's |
| Zitadel GHSA-j24h-w6rf-r4c6 (high) | Grant looked up by ID alone |
| Zitadel GHSA-g7q4-vwjg-vxcq (high) | Domain claim used LIKE with wildcards |
| Casdoor CVE-2026-90942 | One instance-wide signing key readable by organization admins |
| Casdoor CVE-2026-9094 | Token exchange accepted across organizations |
| Keycloak CVE-2025-1391, CVE-2026-94215 | Organization mapping; cache without realm |

[I] 4.15.2 is also the Zitadel release that fixed CVE-2026-55670 (recycled IDs), so the fix may have introduced the two criticals. I did not find the vendor saying so.
[I] Pattern: mostly lookups or uniqueness checks that omit the tenant, or a tenant taken from the wrong place. Controls: server-generated IDs only; `PRIMARY KEY (tenant_id, id)`; composite FKs; repository methods that cannot be called without a tenant; an automated two-tenant test for every endpoint.

---

## 5. Contradictions
1. Recall.ai says NOTIFY contention is fixed in core; PG19 source still takes the global lock (2.5).
2. SQL/PGQ was announced for PG19 during development but reverted before GA (1.3).
3. OpenFGA describes strong defaults, but its production guide recommends a cache that weakens them; the sample code looks inverted (2.2).
4. SpiceDB's `fully_consistent` is weaker than its name on CockroachDB, and before v1.57.1 on MySQL (2.2, 2.7).
5. Keto exposes a snaptoken that does nothing (2.2).
6. FusionAuth supports MySQL but tests only PostgreSQL (1.4).

## 6. Not verified
- Himeji and Carta originals (HTTP 403): figures are from InfoQ and a search summary. Carta on PostgreSQL is unconfirmed.
- Items marked [U] in table 1.2, including some licences and change-capture features written from general knowledge.
- Contractual RTO/RPO for any vendor. Multi-region semantics of hosted Auth0 FGA.
- Why authentik removed multi-tenancy.
- Whether OPA has a maximum bundle age.
- The contents of OPAL's 8 published advisories were not read.
- No independent graph-versus-relational benchmark for authorization was found.
- No named public post-mortem of an RLS pooling leak was found; the mechanism is documented, incidents are not.
- No benchmark was run. All 3.3 targets are proposals.
