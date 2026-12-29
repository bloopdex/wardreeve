# Proposed changes to the BloopLab Source of Truth

**Status: proposed, not applied.** The Source of Truth itself was not modified.

Target: `BloopLab-SOURCE-OF-TRUTH.md`, version 2.0.2 (checked 2026-12-29). If it has changed since, use the
next free numbers. This replaces the proposal of phase 0, which was written before anything was built.

## Why it is not applied

The Source of Truth lists what BloopLab stands behind. Wardreeve is a beta in a private repository, under a name
nobody has cleared, examined by nobody outside. The entry should be made by the owner together with the
decision about the name, because the name goes into the entry, the repository and the packages.

## The entry

- **§3 Portfolio:** new row. Wardreeve (working name), identity and authorization server, stage BETA, version
  1.0.0-beta.1, private repository `bloopdex/wardreeve`.
- **§4 Projects:** new entry from the [overview](overview.md), the [architecture](../architecture.md) and the
  [limitations](../limitations.md). It must say: no external examination, no use in production.
- **§5 Ecosystem:** no edge to another project. Wardreeve can sign people in to any of them by OpenID Connect,
  but none uses it, and none needs it.
- **Appendix C Changelog:** one line.

## Deviations to record

| Section | Deviation | Reason |
|---|---|---|
| §6.1 Languages | The server, the command line and the agent are written in Go | [ADR-002](../adr/002-language-go.md) |
| §6.4 Storage | PostgreSQL 18 as the only store, owned by the service | [ADR-004](../adr/004-postgresql-single-store.md) |

## A gap in the framework

§13.1 has no verdict for a candidate whose average is 6.5 or more but which misses a gate for Build. Wardreeve was
such a case (6.7, two gates missed). Proposed wording:

> | **Consider** | Average 5–6.5, **or** average ≥ 6.5 with a gate for Build missed |
