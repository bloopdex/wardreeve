# Implementation of authorization

`internal/authz`, `internal/governance` and the agent, read for decisions that are wrong, missing or not said to be missing. What the rules are: [authorization](../authorization/README.md).

## Order of a decision

Read in `check.go`, `engine.go`, `facts.go`, and compared with the documents: the organization and its state; the person and their state; a prohibition; limits; a prohibition that failed; a permission; otherwise *no*. What cannot be decided is *no* and says so.
Two other programs answer the same questions in tests: a naive one (`TestEngineAgreesWithReference`, `TestDatabaseAgreesWithReference`) and the agent's (`TestReplicaFollows`, `FuzzReplica`).

## Findings

| # | What was wrong | Why | Now |
|---|---|---|---|
| AZ-1 | Entries of the decision log were lost together | One statement for all, and one value that the database does not take | Such a value is made readable first; if the statement still fails, each goes by itself |
| AZ-2 | `complete: true` beside open questions | The list counted only its own limits | A question that could not be decided makes it `false` |
| AZ-3 | Approvers were not told, also of emergencies | The limit counted candidates | It counts people with access |
| AZ-5 | Previews showed every old question as *sign in again* | The age of a sign-in was measured to today | To the time of the question |
| AZ-6 | Objects that others approved were missing in lists | Candidates came from relationships only | Approved requests are candidates, too |
| AZ-7 | A review took access that was given after it began | It compared only who and what, not since when | What is newer stays |
| AZ-8 | A way to more rights was not named | Only the group itself was looked at, not those around it | All around it |
| AZ-9 | A copy that was too old answered after sleep | The clock of the process stands still while a machine sleeps | The time of day counts, too |
| AZ-10 | A chain of delegations was read once for each object | – | Once for each list |

None of these gave a permit that the rules refuse. AZ-9 came closest: a permit from a moment that is longer ago than the setting allows.

## What one may hand on

Read for roles, relationships, groups, clients, requests and delegations: somebody may give only what they have, for as long as they have it, where they have it. `Guarded` and `MayGive` are the only ways; no write goes around them. Two administrators at the same moment wait for each other (`BumpRevision`).

## Isolation

Each query names the organization, and row security refuses the rest. A query that forgot it would fail the source test first; with that test switched off, PostgreSQL answers with nothing. Keys of caches have the organization in them.

## Measured

The same questions before and after, on the machines of the pipeline: see the [assessment](FINAL-ENGINEERING-QUALITY-ASSESSMENT.md#measured). A decision got neither faster nor slower; a list with a delegation takes half the time or less.

## Left as it is

- AZ-4: a policy that asks for a record with each permit gets one from `check`, not from a list. A list says what could be opened; opening is a `check`.
- AZ-11: with a delegation, both the giver and the holder may need an approval. That can be more than somebody expects, never less.
- The same rules in SQL and in Go ([AR-1](ARCHITECTURE-REVIEW.md#what-costs)).
