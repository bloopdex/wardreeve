# Reliability

What happens when something breaks, how that was tested, how long it takes to be back, and what comes next. How to run it well is in
[operations](administration/operations.md).

**In one sentence:** if Wardreeve cannot know the answer, it says no or 503, and it goes on by itself when what was missing is back.

## When something breaks

| What | Decisions | Sign-in, changes | Afterwards | Tested by |
|---|---|---|---|---|
| One of several servers dies | The others answer | The same; nobody is signed out, since servers keep nothing | Start it again | `scripts/multi-service-test.sh` |
| A server is told to stop | It finishes what it has begun, 20 seconds at most, then ends | The same | | `TestRun` |
| PostgreSQL restarts, or a standby takes over | 503 meanwhile | 503; what was confirmed is kept | By itself, [in seconds](#measured) | `TestFailover` |
| There is more work than can be done | What gets no connection to PostgreSQL within 3 seconds gets 503; the rest is answered | The same. The client libraries try again | By itself | `TestTooMuchWork`, `TestLoad` |
| PostgreSQL is slow | Slow, and right | The same; after 45 seconds 503 | By itself | `TestSlowDatabase` |
| PostgreSQL falls silent | None within 3 to 10 seconds, then 503. `/readyz` says 503 after 2 | The same | By itself | `TestSlowDatabase` |
| The server is out of reach of an [agent](deployment/agent.md) | From its copy until the maximum age, then refused | Not possible | By itself | `TestAgent` |
| A policy cannot be evaluated, or a limit is reached | Refused, as `indeterminate` | | Correct the policy | `TestLimitsAndFailuresRefuse` |
| Mail, SMS or a webhook's receiver is away | Not affected | Work; the message waits, 12 tries over two days | By itself | `TestDeliverEmail`, `TestDeliverWebhook` |
| Another identity provider or directory is away | Not affected | Its people cannot sign in; nobody is taken for having left | By itself | `TestLDAP`, `TestFederation` |
| Two servers do background work at once | Not affected | One at a time, by a lock in the database | | `TestJobs` |
| Stored data was changed by hand | A bundle, key or token that does not verify is refused; a changed audit log is found | | [Restore](administration/operations.md#restoring) | `TestAgent`, `TestChain` |

Requests are limited in size, in time (45 seconds) and per address; password hashing is limited to what the processors can do, so that sign-ins queue
and checks do not suffer; connections to the database are limited, the rest waits 3 seconds at most and gets 503.

There is no circuit breaker: the only dependency of a decision is PostgreSQL, and an answer without it would be a guess.

## High availability

Wardreeve has no state of its own: run two or more behind a load balancer that asks `/readyz`. The database is the part to make available, with your provider or a
tool such as Patroni. Then tell Wardreeve where to look:

- **One address that moves** (a proxy, a virtual address, the name of a managed database): nothing else to do.
- **Several addresses:** `postgres://…@db1:5432,db2:5432/wardreeve?target_session_attrs=read-write`. The one that accepts changes is used.

Use **synchronous replication** (`synchronous_standby_names`). Without it, a standby can miss the last changes, and with them the suspension of somebody. If that happened,
run [`wardreeve restored`](administration/operations.md#restoring) as after a restore.

## Measured

`TestFailover` runs a primary with a synchronous standby under constant load, takes the primary away, and promotes the standby. It counts wrong
answers, lost changes, and time. Weekly, and before each release.

| How the primary goes | Service is back after the standby answers | Last failed request | Wrong answers | Confirmed changes lost |
|---|---|---|---|---|
| Its process dies, one address that moves | 0.1 s | None after | 0 | 0 of 2242 |
| Its process dies, two addresses | 0.1 s | None after | 0 | 0 of about 2000 |
| The connection falls silent, as when a machine loses power | 2.8 s | 4.7 s (callers that gave up after 10 s) | 0 | 0 of 2045 |
| The machine is gone from the network, on Linux | 2.7 s | 4.7 s | 0 | 0 of 1718 |

Windows 11, and Linux on a runner of GitHub, each all on one machine, 29 December 2026. **How long until the standby is promoted depends on your tool**, usually ten to thirty seconds, and
comes on top.

| Restoring from a file | |
|---|---|
| 100,000 people, 920,000 relationships, 500,000 sessions | Backup 5 s, 35 MiB; `wardreeve restore` until a server may start: 37 s; on a runner with two processors 23 s |

Add the time to notice, to decide and to make a new machine. What happened since the backup is lost; [archiving](administration/operations.md#backup) makes that
minutes or less.

## What the first failover test found

Before 1.0.0-beta.2, connections to a machine that had vanished were used until their callers gave up, and kept their place among the connections for another 15 seconds: with
callers that wait 10 seconds, 18 seconds without any answer, and longer the more patient they were. Now the start of a transaction must be answered within
3 seconds, or another connection is tried; nothing has happened by then, so that is safe. On Linux the system also gives up on a machine that has not
confirmed anything for 10 seconds.

## What comes next

| # | What | Done when |
|---|---|---|
| 1 | A tool that promotes by itself, such as Patroni, in the test | The total time is measured, not only our part |
| 2 | Recovery to a moment by archived WAL | A guide that was followed once, with its time |
| 3 | A week under constant load | Memory, connections and tables do not grow without reason |
| 4 | A full disk and a database in read-only mode | What happens is known, and written in the table above |
| 5 | A managed PostgreSQL with its own failover | An entry in [compatibility](compatibility.md) |

Each belongs to what the [plan](project/feature-roadmap.md) needs for 1.0.0, except the last, which needs an account.
