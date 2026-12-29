# ADR-009: Decide centrally first, without a decision cache, and return a revision token

- Status: **Accepted.** Depends on ADR-004.
- Date: 2026-12-29

**Problem.** Where are decisions made, what is cached, and what freshness is promised?

**Context.** At least nine published flaws, most of them in OpenFGA and SpiceDB, came from caching or deduplicating checks. OpenFGA and Keto still lack a working consistency token years after launch ([R5 §2](../research/notes/R5-storage-distributed.md)).

**Options.** Central service; central with a time-based cache; evaluator beside each application with pushed or pulled policy; library in each application.

**Proposed direction.**

1. 1.0: central decisions on the primary database, one snapshot, no cache between requests.
2. Every authorization write returns a token (tenant, epoch, counter) from the first release.
3. 2.0, if needed: the same program beside the application, with signed bundles, a maximum age, and refusal beyond it.

**Why.** In the model, a time-based cache or a local copy could always return a stale Allow; push without a maximum age had no bound at all; only a caller's token or the primary prevented it (EXP-05). Reading the facts cost 0.5 ms at p99 on loopback, so there is nothing to cache yet.

**Trade-offs.** Every check is a network call, and Aegis being down means refusals. Availability of the database is availability of decisions.

**Consequences.** Guarantees and failure behaviour are specified [per mode](../authorization/README.md#consistency). Read replicas are not used for decisions.

**Revisit when** NF-04 or NF-07 is missed after query tuning, or a user needs decisions during an outage.

**As built (2026-12-29).** Extended by [ADR-020](020-agent-with-signed-copies.md). Compiled versions are kept in memory; facts and decisions never are.
