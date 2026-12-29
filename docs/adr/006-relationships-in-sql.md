# ADR-006: Store relationships as SQL tuples and follow them with a recursive query

- Status: **Accepted.** Depends on ADR-004.
- Date: 2026-12-29

**Problem.** Where do relationships live, and is a graph database necessary?

**Context.** Zanzibar, SpiceDB, OpenFGA, Keto and Permify all use SQL or key-value stores. The arguments found for graph databases are old, from vendors, or not about bounded checks ([R5 §1.6](../research/notes/R5-storage-distributed.md)). SQL graph queries were removed from PostgreSQL 19 before release.

**Options.** Tuple table with a recursive query; the same table walked level by level from Go; a table of precomputed memberships; a graph database; embedded OpenFGA.

**Proposed direction.** One tuple table indexed in both directions, one bounded recursive query per check. No graph database.

**Why.** Measured on 990,029 tuples ([EXP-02](../../experiments/README.md#exp-02-relationship-traversal)): recursive query p99 0.5 ms, level by level 3.2 ms, one query per node 7.8 ms. One statement also reads one consistent snapshot, which the other two need a longer transaction for. Embedded OpenFGA would keep a second copy of membership, which is the problem Aegis exists to remove.

**Assessment.** Security: same transaction as identity, so no gap after removal. Performance: above; a user in 2,000 groups took 4.5 ms. Operations: nothing extra. Compatibility: tuples can be exported in the common object/relation/subject form. Cost: limits and cycle handling are Aegis's code.

**Trade-offs.** Not built for billions of tuples.

**Consequences.** Limits on depth, nodes and time; exceeding one refuses. Codes and names compare byte by byte.

**Revisit when** p95 misses NF-04 on a real customer model. First step then: precompute group nesting only, updated in the same transaction. A graph database stays last.

**As built (2026-12-29).** One recursive query loads groups, roles and ancestors. Measured in [performance](../performance.md).
