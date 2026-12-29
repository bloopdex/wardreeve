# Phase 0 experiments

Research prototypes only. Nothing here is Aegis product code, and none of it should be copied into it.

**Machine:** Intel i5-14400F (16 threads), 16 GB RAM, Windows 11 Pro, everything on loopback. Run 2026-12-29.
**Read the numbers as ratios and orders of magnitude.** One desktop, no network, warm caches, one run (two for EXP-01). They are not service-level figures.

| # | Question | Answer | Used by |
|---|---|---|---|
| [EXP-01](exp01-policy-engines/) | Do the engines agree on one realistic policy? What happens when a deny rule fails? | All agree on 5,000 cases. **Cedar and OPA fail open** when a deny rule lacks data | ADR-005, ADR-007 |
| [EXP-01b](exp01-policy-engines/go-guard/) | Can Go alone (`cedar-go`) close that hole? | Yes: schema check plus a strict combiner. The schema check alone is not enough | ADR-002, ADR-005, ADR-007 |
| [EXP-02](exp02-traversal/) | Is a SQL tuple table fast enough for relationship checks? | Yes. PostgreSQL recursive CTE: p99 0.5 ms over 990,029 tuples | ADR-004, ADR-006 |
| [EXP-03](exp03-db-contract/) | Which guarantees does each database really give? | They differ in ways that matter for security | ADR-004, ADR-010, ADR-011 |
| [EXP-04](exp04-crypto/) | What do password hashing and token signing cost? | Go and Rust are comparable; ES256 signs about 23 times faster than RS256 in Go | ADR-002, ADR-013 |
| [EXP-05](exp05-consistency/) | Which cache/replica designs can return a stale Allow? | Only a caller-supplied revision or reading the primary prevents it | ADR-007, ADR-009 |
| [EXP-08](exp08-oidc-libraries/) | Do the two Go OIDC libraries redeem a code only once under concurrency? | Not with their own sample storage; yes with atomic storage | ADR-012 |

**Not run:** EXP-06 (never defined) and EXP-07 (proving "no deny rule can fail" with Cedar's SymCC and the cvc5 solver). EXP-07 needs the Rust toolchain in the product's release process, which the single-language rule excludes.

## EXP-01: policy engines

One policy ("approve a document") combining role, relationship, tenant, department, state, amount, assurance level, device trust, two unconditional denials and an approval threshold. 5,000 generated cases (seed 20261229, 1,133 allowed), checked against an independent reference evaluator in Python.

| Engine | Mismatches | p50 / p95 / p99 (µs) | Deny rule's input is missing |
|---|---|---|---|
| Cedar 4.16 (Rust), JSON in | 0 / 5,000 | 73 / 93 / 107 | **Allow**, error only in diagnostics |
| cedar-go 1.9.5, JSON in | 0 / 5,000 | 20 / 29 / 47 | **Allow**, error only in diagnostics |
| Cedar 4.16 as WASM inside Go (wazero) | 0 / 5,000 | 160 / 218 / 292 | Rejected (the wrapper validated input) |
| OPA 1.23.3 as a Go library | 0 / 5,000 | 15 / 24 / 51 | **Allow**, no error at all |
| Casbin 2.135 as a Go library | 0 / 5,000 | 9 / 11 / 16 | Error, whole call refused |
| OpenFGA 1.23.1 over HTTP, in-memory store | 0 / 5,000 | 619 / 1,308 / 1,906 | HTTP 400, refused |

- The rows do **not** time the same work. Input parsing differs, Casbin and OpenFGA hold the group graph themselves, and OpenFGA includes a network hop. Do not rank engines by this table.
- OPA's Allow comes from the policy as I wrote it (`deny if input.resource.legalHold`). A Rego author can write it defensively; nothing forces them to.
- WASM worked, at 1.2 s to compile the module and about 8 times cedar-go's latency. **Rejected** on 2026-12-29: the owner requires one language.

`cedar-go`'s own conformance suite was also run (commit `c9ff7ac`): 747,738 subtests passed, 0 failed, 0 skipped. The corpus ships with that project; I did not check independently how it was generated.

### EXP-01b: the same guard in Go only

| Check | Result |
|---|---|
| Misspelled attribute in a policy | Rejected at publish time |
| Wrong type in a policy | Rejected at publish time |
| Arithmetic that can overflow | **Accepted** by the validator |
| Overflowing deny rule at run time, valid input | Plain Cedar: **Allow**. Strict combiner: indeterminate, so deny |
| Missing `legalHold`, input check on or off | Indeterminate, so deny |
| 5,000 cases through the strict combiner | 0 mismatches |
| Cost with typed Go input and input check | p50 4.6, p95 10.4, p99 17.6 µs |

## EXP-02: relationship traversal

990,029 tuples: 20 tenants, each with 2,000 users, 400 nested groups, 2,000 nested folders and 12,000 documents, plus one tenant of pathological shapes. 1,000 random "can this user view this document?" checks after 100 warm-up checks. Every strategy on every database gave the same 483 allows, with no disagreement.

p50 / p95 / p99 in ms:

| Database | One query per node | Batched breadth-first | Recursive CTE |
|---|---|---|---|
| PostgreSQL 18.7 | 5.03 / 6.84 / 7.81 | 1.92 / 2.81 / 3.19 | **0.34 / 0.46 / 0.50** |
| MySQL 8.4.13 | 4.99 / 6.76 / 8.13 | 1.97 / 2.79 / 3.06 | 0.47 / 0.55 / 0.60 |
| MariaDB 11.8.10 | 3.95 / 5.28 / 5.79 | 1.68 / 2.41 / 2.81 | 0.42 / 0.50 / 0.54 |
| CockroachDB 26.4.3, 1 node | 14.69 / 19.93 / 22.34 | 6.19 / 18.43 / 19.47 | 15.35 / 17.18 / 18.16 |
| SQLite (pure-Go driver) | 0.80 / 1.06 / 1.25 | 0.37 / 0.54 / 0.66 | 0.30 / 0.39 / 0.58 |

PostgreSQL recursive CTE on the hard shapes (median of 20): 64-level chain with a cycle 0.4 ms; user in 2,000 groups 4.5 ms; group with 100,000 members 0.2 ms.

**Limits:** data fits in memory; sequential checks, no concurrent load; loopback, so any strategy with many round trips would do worse over a network; one CockroachDB node is not its intended deployment.

## EXP-03: database guarantees

| Probe | PostgreSQL 18.7 | MySQL 8.4 | MariaDB 11.8 | CockroachDB 26.4 | SQLite |
|---|---|---|---|---|---|
| 16 clients redeem one code, read-then-write | **39/40 rounds redeemed twice** | **40/40** | 0/40 | 0/40 | 0/40 |
| Same, one conditional `UPDATE` | 0/40 | 0/40 | 0/40 | 0/40 | 0/40 |
| Two admins remove each other, default isolation | **30/30 left no admin** | **30/30** | **30/30** | 0/30 | 0/30 |
| Same, serializable (SQLite: immediate) | 0/30 | 0/30 | 0/30 | 0/30 | 0/30 |
| Is `Admin` equal to `admin` by default? | No | **Yes** (and `ádmin`) | **Yes** (and `ádmin`, `admin␠`) | No | No |
| Reader following a sequence misses a late commit | **Yes** | **Yes** | **Yes** | Reader blocked (2 s limit) | Single writer |
| `CREATE TABLE` rolls back | Yes | **No** | **No** | **No** | Yes |
| Row-level security, no tenant set | 0 rows | None | None | 0 rows | None |
| Authorization writes/s, one tenant / 32 tenants | 2,173 / 24,438 | 331 / 4,400 | 2,393 / 11,294 | 521 / 7,513 | 695 / 674 |

- The write test bumps a per-tenant revision, inserts a tuple and an audit row in one transaction, 32 clients, 5 s, default durability settings. SQLite had 17 and 20 lock timeouts.
- PostgreSQL superusers ignore row-level security (saw 2/2 rows), as documented.
- On CockroachDB the "superuser" probe was still filtered (1/2 rows). I did not investigate why.

## EXP-04: cryptography cost

Median per operation:

| Operation | Go 1.27.5 | Rust (argon2 0.6, aws-lc-rs) | Java (Temurin 25) |
|---|---|---|---|
| Argon2id 19 MiB, t=2, p=1 | 16.7 ms | 14.7 ms | Not in the JDK |
| Argon2id 46 MiB, t=1, p=1 | 21.3 ms | 21.7 ms | - |
| Argon2id 64 MiB, t=3, p=1 | 85.6 ms | 79.6 ms | - |
| RS256 sign / verify | 650 / 21 µs | 431 / 16 µs | 768 / 27 µs |
| ES256 sign / verify | 28 / 58 µs | 16 / 42 µs | 137 / 449 µs |
| Ed25519 sign / verify | 16 / 36 µs | 37 / 134 µs | 505 / 510 µs |

Go, 16 threads, Argon2id 19 MiB: 275 hashes/s for the whole machine. Password hashing, not the language, sets login capacity. Go's 64 MiB, t=3, p=4 took 28.5 ms by using four threads.

## EXP-05: consistency and combining rules

`model.py` explores every interleaving of a small system: two writes, one evaluator, a link that can drop at any time, 8 time steps, 6,840 states per design.

| Design | Stale Allow after an acknowledged revoke |
|---|---|
| TTL cache over the primary (TTL 2) | Up to 1 step |
| Local copy, push updates only | **Unbounded** |
| Local copy with a maximum age (3) | Up to 3 steps |
| Local copy, caller sends the newest revision it knows | None reachable |
| Always read the primary | None reachable |

Restoring a backup while using a bare counter makes an evaluator believe it is current while holding different data. Adding a restore epoch detects it.

All 210 combinations of up to four policy outcomes: the strict combiner is order-independent, adding a deny rule never grants access, and errors never turn a refusal into an Allow. Plain Cedar rules give Allow in 21 of them although a deny rule failed.

**Limit:** this checks a model I wrote, not an implementation. The implementation needs its own tests against the same properties.

## EXP-08: OIDC libraries in Go

32 clients redeem one authorization code at once, 20 rounds, over HTTP.

| Library | Storage | Rounds with more than one success | Most successes |
|---|---|---|---|
| zitadel/oidc 3.57.1 | its example storage | **20 / 20** | 27 |
| zitadel/oidc 3.57.1 | consumes the code atomically | 0 / 20 | 1 |
| luikyv/go-oidc 0.27.0 | its default in-memory storage | **5 / 20** | 3 |
| luikyv/go-oidc 0.27.0 | compare-and-set | 0 / 20 | 1 |

- **This is a finding about the storage contract, not a vulnerability report.** Both sample stores are demo code, and both libraries leave atomicity to whoever implements storage. Neither interface comment I read says so.
- Both reject a wrong verifier and a second sequential use.
- `go-oidc` refuses a request without PKCE at the authorization endpoint when configured to require it. `zitadel/oidc` issued a code and refused it later at the token endpoint, so Aegis would have to add the early check.
- `iss` in the authorization response is built in to both, but off by default in the zitadel example.

**Limit:** only these behaviours were tested. The OpenID conformance suite was not run (it needs Docker, which this machine does not have).

## Rerun

Go 1.27.5 is required. EXP-02 and EXP-03 need throwaway servers on 127.0.0.1 ports 55501 (PostgreSQL, user `aegis`, trust), 55502 (MySQL, `root`), 55503 (MariaDB, `root`) and 55504 (CockroachDB, insecure).

```sh
cd exp03-db-contract && go run .                 # also exp02-traversal, exp04-crypto/go, exp08-oidc-libraries
cd exp01-policy-engines/go-guard && go run . ../corpus.json ../policy.cedar ../schema.cedarschema
cd exp05-consistency && uv run --no-project python model.py
```

Raw output is in the `results*` file in each folder. `clock.go` uses the Windows performance counter, so timing programs run on Windows only.
