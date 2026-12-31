# Reliability

What happens when something breaks, how that was tested, how long it takes to be back, and what comes next. How to run it well is in
[operations](administration/operations.md).

**In one sentence:** if Wardreeve cannot know the answer, it says no or 503, and it goes on by itself when what was missing is back.

## When something breaks

| What | Decisions | Sign-in, changes | Afterwards | Tested by |
|---|---|---|---|---|
| One of several servers dies | The others answer | The same; nobody is signed out, since servers keep nothing | Start it again | `scripts/multi-service-test.sh` |
| A server is told to stop | It finishes what it has begun, 20 seconds at most, then ends | The same | | `TestRun` |
| PostgreSQL restarts, or a standby takes over | 503 meanwhile | 503; what was confirmed is kept | By itself, [in seconds](#measured) | `TestFailover`, `TestAllConnectionsAreGone` |
| There is more work than can be done | What gets no connection to PostgreSQL within 3 seconds gets 503; the rest is answered | The same. The client libraries try again | By itself | `TestTooMuchWork`, `TestLoad` |
| One tenant asks without end | The others are answered: a tenant holds seven of eight connections at most, and [can be limited](administration/operations.md#limits-of-a-tenant) | The same | By itself | `TestOneTenantLeavesRoom`, `TestNoisyTenant` |
| The address leads to a standby | 503: a standby can be behind and is never asked. `/readyz` says 503 | 503 | By itself, when the address leads to the primary | `TestFailover` |
| PostgreSQL accepts no changes, as hosters do when a disk is full | Answered, except where a policy wants the permit in the audit log | 503, and nothing is done by halves | By itself, when changes are accepted again | `TestReadOnlyDatabase` |
| PostgreSQL is slow | Slow, and right | The same; after 45 seconds 503 | By itself | `TestSlowDatabase` |
| PostgreSQL falls silent | None within 3 to 10 seconds, then 503. `/readyz` says 503 after 2 | The same | By itself | `TestSlowDatabase` |
| The server is out of reach of an [agent](deployment/agent.md) | From its copy until the maximum age, then refused | Not possible | By itself | `TestAgent` |
| A policy cannot be evaluated, or a limit is reached | Refused, as `indeterminate` | | Correct the policy | `TestLimitsAndFailuresRefuse` |
| Mail, SMS or a webhook's receiver is away | Not affected | Work; the message waits, 12 tries over two days | By itself | `TestDeliverEmail`, `TestDeliverWebhook` |
| A receiver or a directory takes its time | Not affected | Other mails, webhooks and organizations are not delayed: at most 4 webhooks of one are asked at once, and each only waits for itself | By itself | `TestSlowReceivers`, `TestSlowDirectory` |
| Another identity provider or directory is away | Not affected | Its people cannot sign in; nobody is taken for having left | By itself | `TestLDAP`, `TestFederation` |
| Two servers do background work at once | Not affected | One at a time, by a lock in the database | | `TestJobs` |
| Stored data was changed by hand | A bundle, key or token that does not verify is refused; a changed audit log is found | | [Restore](administration/operations.md#restoring) | `TestAgent`, `TestChain` |

Requests are limited in size, in time (45 seconds) and per address; password hashing is limited to what the processors can do, so that sign-ins queue
and checks do not suffer; connections to the database are limited, the rest waits 3 seconds at most and gets 503.

There is no circuit breaker: the only dependency of a decision is PostgreSQL, and an answer without it would be a guess.

## High availability

Wardreeve has no state of its own: run two or more behind a load balancer that asks `/readyz`. The database is the part to make available, with your provider or
[with Patroni, step by step](deployment/high-availability.md). Then tell Wardreeve where to look:

- **One address that moves** (a proxy, a virtual address, the name of a managed database): nothing else to do.
- **Several addresses:** `postgres://…@db1:5432,db2:5432/wardreeve`. The primary is used, never a standby.

Use **synchronous replication** (`synchronous_standby_names`). Without it, a standby can miss the last changes, and with them the suspension of somebody. If that happened,
run [`wardreeve restored`](administration/operations.md#restoring) as after a restore.

## Measured

`TestFailover` runs a primary with a synchronous standby under constant load, takes the primary away, and promotes the standby. `TestPatroni` leaves the promotion to
[Patroni](deployment/high-availability.md) with its default settings, and lets the old primary come back. Both count wrong answers, lost changes, changes that happened twice, and time.
Weekly, and before each release.

| How the primary goes | Service is back after the standby answers | Last failed request | Wrong answers | Confirmed changes lost |
|---|---|---|---|---|
| Its process dies, one address that moves | 0.1 s | None after | 0 | 0 of 2242 |
| Its process dies, two addresses | 0.1 s | None after | 0 | 0 of about 2000 |
| The connection falls silent, as when a machine loses power | 2.8 s | 4.7 s (callers that gave up after 10 s) | 0 | 0 of 2045 |
| The machine is gone from the network, on Linux | 2.7 s | 4.7 s | 0 | 0 of 1718 |
| **Its machine dies, and Patroni promotes the standby by itself** | 0.3 s | 0.2 s | 0 | 0 of 1829 |

Windows 11, and Linux on a runner of GitHub, each all on one machine, 29 and 30 December 2026.

**How long nobody gets an answer** is that plus the time until the standby is promoted. With Patroni and its default settings the standby was promoted **26.3 seconds** after the primary had
died, so service was back after less than 27 seconds, with nobody doing anything. All requests in between got an error, none a permit. The old primary followed as a synchronous standby 31 seconds after its
machine came back. A shorter `ttl` makes this faster, and a slow network more often a reason for a needless change.

Changes that were cut off in the middle, and repeated by the caller, happened once: as many people as were asked for, each with one entry in the audit log.

| Restoring from a file | |
|---|---|
| 100,000 people, 920,000 relationships, 500,000 sessions | Backup 5 s, 35 MiB; `wardreeve restore` until a server may start: 37 s; on a runner with two processors 23 s |

Add the time to notice, to decide and to make a new machine. What happened since the backup is lost; [archiving](administration/operations.md#to-a-moment) makes that a minute or
less. `TestPointInTime` destroys a table and brings the database back to the moment before, with what was done since the copy: about a second for a small one, more with the size of the copy and
of the changes since.

| | Loses at most | Back after |
|---|---|---|
| One server dies | Nothing | Nothing to do |
| The primary database dies, synchronous standby and Patroni | Nothing that was confirmed | Half a minute |
| Both databases, or a mistake that both have; with archiving | `archive_timeout`, a minute | The time to restore the copy and replay |
| The same with `wardreeve backup` once a day | A day | The time to restore, above |

These are what the tests showed on the machines named here, not a promise about yours.

## What the first failover test found

Before 1.0.0-beta.2, connections to a machine that had vanished were used until their callers gave up, and kept their place among the connections for another 15 seconds: with
callers that wait 10 seconds, 18 seconds without any answer, and longer the more patient they were. Now the start of a transaction must be answered within
3 seconds, or another connection is tried; nothing has happened by then, so that is safe. On Linux the system also gives up on a machine that has not
confirmed anything for 10 seconds.

## What comes next

| # | What | Done when |
|---|---|---|
| 1 | ~~A tool that promotes by itself in the test~~ | Done in 1.0.0-beta.3: Patroni, above |
| 2 | ~~Recovery to a moment by archived WAL~~ | Done in 1.0.0-beta.3: [guide](administration/operations.md#to-a-moment) and test |
| 3 | A week under constant load | Memory, connections and tables do not grow without reason |
| 4 | A full disk | Read-only mode is in the table above. If PostgreSQL itself has no room for its log it stops, which is the same as a restart; not tried with a real full disk |
| 5 | A managed PostgreSQL with its own failover | An entry in [compatibility](compatibility.md) |

Each belongs to what the [plan](project/feature-roadmap.md) needs for 1.0.0, except the last, which needs an account.
