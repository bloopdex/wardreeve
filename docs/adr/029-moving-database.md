# ADR-029: The server follows its database to another machine by itself

- Status: **Accepted.**
- Date: 2026-12-29

**Context.** With a standby, PostgreSQL can move to another machine. The first test of that showed that connections to a machine that had vanished without a word were used until callers gave up, and kept their place in the pool for 15 seconds more: 18 seconds without any answer with callers that wait 10.

**Requirements.** Back within seconds of the standby. No answer that is wrong, no confirmed change lost, nothing done twice.

**Alternatives.**

| Option | For | Against |
|---|---|---|
| Repeat whole requests after a lost connection | Callers notice nothing | After a lost `COMMIT` nobody knows whether it happened: things could be done twice |
| A short limit for every query | Simple | Refuses slow queries that are right; a limit that is good for a check is bad for an export |
| A circuit breaker | Callers get their 503 at once | The first request after it closes meets the same dead connections; more state to get wrong |
| A limit for the start of a transaction only, then another connection | Nothing has happened by then, so repeating is safe; starting is no work for a database that is there | What was in the middle of a transaction still waits for the network or the caller |

**Evaluation criteria.** Time until the first good answer; safety of repeating; lines of code.

**Evidence.** `TestFailover`: from 15 seconds to under 3 after the standby answers; no confirmed change lost of 2,000; no wrong decision ([figures](../reliability.md#measured)). `TestSlowDatabase` in every run.

**Decision.** A transaction must start within 3 seconds. If its connection breaks before that, it is taken out of the pool and another one tried, three times at most. Connecting takes 5 seconds at most for each address. TCP asks after 5 quiet seconds whether the other side is there; on Linux, data that nobody confirms for 10 seconds ends the connection. Several addresses with `target_session_attrs=read-write` work. An address that did not answer the last time gets 1 second, so that a machine that is gone does not hold up each new connection to the other one. A request waits 3 seconds at most for a free connection. Everything after the start of a transaction is never repeated by the server, except conflicts that PostgreSQL has rolled back.

**Consequences.** With more work than can be done, some requests get 503 soon, so that the others are answered while their callers still wait. The start and the name of the tenant travel in one message now, so each transaction needs one less. In a freeze of more than 3 seconds, a pool can have more connections than its limit for a moment; PostgreSQL refuses them if it has too many, and callers get 503.

**Compatibility.** Nobody has to change anything. `connect_timeout` in the address still wins.

**Security.** Without synchronous replication a standby can miss the last changes, among them a suspension. The guide says so, and that `wardreeve restored` ends all sessions then.

**Added on 2026-12-31.** Every new connection asks whether it has a primary. Before, only `target_session_attrs` did, if the operator knew it, and an address that led to a standby gave decisions as old as the standby.

**Reconsider when** a tool that promotes by itself shows other failures than the test does.
