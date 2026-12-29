# ADR-010: Publish changes through a database outbox, without a message broker

- Status: **Accepted.** Depends on ADR-004.
- Date: 2026-12-29

**Problem.** How do webhooks and later remote evaluators learn of changes?

**Context.** 1.0 itself needs no event delivery: all instances read the same database. This ADR fixes only what is expensive to add later.

**Options.** Outbox table with long polling; PostgreSQL LISTEN/NOTIFY; logical replication; NATS or Kafka; Redis streams.

**Proposed direction.** Changes are ordered by the per-tenant revision counter. Readers ask "what changed after N?" and wait. No broker.

**Why.** A sequence number is not safe: a reader following it skipped a committed row on PostgreSQL, MySQL and MariaDB (EXP-03). A counter updated in the writing transaction is assigned in commit order. NOTIFY takes a global lock at commit. A broker would still need the outbox.

**Trade-offs.** Authorization writes within one tenant wait for each other: 2,173/s measured on a desktop. I expect real tenants to stay far below that; it is not verified.

**Consequences.** Large imports run in batches. Long transactions in one tenant hold up its other authorization writes, so they have a time limit.

**Revisit when** many remote evaluators make polling costly.

**As built (2026-12-29).** Mail, SMS and webhooks leave from one outbox, at least once, 12 attempts over about two days.
