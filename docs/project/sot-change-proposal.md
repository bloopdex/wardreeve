# Proposed changes to the BloopLab Source of Truth — Aegis

**Status: PROPOSED, not applied.** Nothing in the Source of Truth was modified.

**Target file:** `A:\BloopLab\BloopLab-SOURCE-OF-TRUTH.md`, version 2.0.2 (checked 2026-12-29). If it has changed since, use the next free numbers.

Aegis has no code, no repository and no approval. It must **not** be added to §3 or §4 and must not change the count of ten projects.

## Now, if the owner agrees

**§13.4 Candidate sources** — add one item:

> - **Aegis (working name)** — self-hosted identity and authorization server. Phase 0 completed 2026-12-29 in `A:\BloopLab\Aegis`. Verdict under 13.1: **Consider, narrowed**: average 6.7, Usefulness 6, Feasibility 5; two Build gates missed. Not started; needs explicit owner authorization, a first real application and a new name. `[PLANNED]`

**Appendix B Open decisions** — add one item:

> - Aegis: approve, narrow further or drop after Phase 0. The decisions are listed in `A:\BloopLab\Aegis\docs\project\phase-0-report.md`, section 18.

**Appendix C Changelog** — one line for the next version.

## Suggested clarification of the framework

§13.1 has no verdict for a candidate whose average is 6.5 or more but which misses a Build gate. Aegis is such a case (6.7, gates missed). Proposed wording:

> | **Consider** | Average 5–6.5, **or** average ≥ 6.5 with a Build gate missed |

## Only if Phase 1 is approved

- §3 portfolio: new row at stage RESEARCH or later.
- §4: new entry, written from the approved decision records.
- §6.1 and §6.4: Go and PostgreSQL as an own store, marked as deviations with reasons (ADR-002, ADR-004).
- §5: no edge to other projects. None was found that adds value today.
