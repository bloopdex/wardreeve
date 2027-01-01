# Database review

PostgreSQL holds everything ([ADR-004](../adr/004-postgresql-single-store.md)). Read: every statement in the product, all migrations, every lock, and what happens when two do the same.

## Migrations

| Question | Answer |
|---|---|
| Was a published one changed? | No. `git diff v1.0.0-beta.5 -- internal/db/migrations` shows only new files |
| New here | `021_indexes_for_few_of_many.sql`: two partial indexes. One has only roles among the relationships, the other only messages that could not be delivered |
| Is the update safe? | It adds indexes and nothing else. `TestUpgrade` goes from beta.1 to here with data, kills it in the middle, and runs old and new servers beside each other |
| What does it cost? | Writing relationships and messages waits while the indexes are built: about a second for each million rows. They are not built `CONCURRENTLY`, because all migrations are one transaction, and a half update would be worse. In the [upgrade guide](../deployment/upgrading.md) |
| Back? | The version before refuses to start on a newer schema. The way back is the copy from before, as in the guide |
| Found | The guide said that reading goes on during migrations 10 to 12 of beta.5. It does not, because 7 and 9 lock tables in the same transaction (DB-8). The guide is right now; the migrations stay |

## Statements

- **Without a limit:** none in a request. Lists have pages; the history of deliveries got them (CL-11).
- **Without an index:** DB-2 and DB-7. The plan is part of a test (`TestOwnersAreFoundAmongMany`), so a changed query that no longer uses the index fails.
- **One for each row of another:** the chains of delegations (AZ-10). Members over SCIM are read once for each step of a change: [known](../security-evolution/DEFERRED-SECURITY-FINDINGS.md).
- **Put together from text:** only from constants in the program. Values are always parameters.

## At the same time

| Pair | What keeps them apart | Result |
|---|---|---|
| Two changes of roles, groups or relationships | The row of the organization | In turn |
| Settings and logo | Nothing | DB-1: a logo took back settings. The row of the organization is locked before reading now |
| Two that remove the last two ways to sign in | Nothing | AU-8: the row of the person |
| Two that close one look back | Nothing | AZ-12: the change asks for the open state |
| One that redeems a code or token, and its end | Order of locks is the same everywhere | No token, no deadlock |
| A check of the audit log and a new seal | A snapshot in the command, none in the API | DB-13: a snapshot in both |
| Servers that do the same background work | Advisory locks, `SKIP LOCKED` | Once. What was sent is marked before the connection ends (DB-12) |

## Connections

One organization cannot take all: each has a share, an eighth stays free for the others and for the server's own questions. `/readyz` asks over a connection of its own when all are busy (DB-4).

## Not done

- A change of the schema without waiting writers: [D4](../project/technical-debt.md).
- A test with 100 million relationships. The largest in the pipeline has 100,000 people and a million relationships (`TestLargeTenant`, `TestLoad`).
