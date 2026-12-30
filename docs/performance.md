# Performance

The first tables are of 1.0.0-beta.1, on a machine that did nothing else; [below](#100-beta2-against-beta1) is how 1.0.0-beta.2 compares. Measured on 2026-12-29 by [`TestLoad`](../cmd/wardreeve/load_test.go), on one machine. They show the order of magnitude and catch what is badly wrong; they
do not promise anything about your machine. Measure on yours.

## Results

| Operation | Sent per second | Half within | 95 % within | 99 % within | Errors |
|---|---|---|---|---|---|
| A check | 1000 | 4.7 ms | 5.6 ms | 13.1 ms | 0 |
| Ten checks in one request | 100 | 23.6 ms | 27.5 ms | 29.1 ms | 0 |
| All objects that somebody may read (about 400) | 50 | 7.8 ms | 29.3 ms | 32.2 ms | 0 |
| Change of one relationship | 100 | 4.2 ms | 7.8 ms | 15.2 ms | 0 |
| Token for a program | 200 | 1.9 ms | 3.7 ms | 4.6 ms | 0 |
| Introspection | 500 | 1.3 ms | 2.1 ms | 2.7 ms | 0 |
| Own account by session cookie, 500,000 sessions stored | 500 | 1.5 ms | 2.4 ms | 3.1 ms | 0 |

| As much as possible | Per second |
|---|---|
| Checks, 64 at a time | 2950 |
| Sign-ins with a password, 32 at a time: page, form, new session | 86 |

Memory of each server at its peak: 24 MiB after the start, 359 MiB after everything above. Most of that is hashing passwords, 32 MiB each, at most
one per processor (`WARDREEVE_HASH_PARALLEL`).

An [agent](deployment/README.md#the-agent) beside the application answers without the network and the database; this table does not contain it.

## Against the targets

| Target | Wanted | Measured |
|---|---|---|
| NF-01 Password sign-in | 95 % under 500 ms | Five a second, 1.0.0-beta.2: 92 ms on the desktop below while a game ran on it. On a small runner 89, 289 and **555 ms** in three rounds, so not met every time with two processors that also do everything else; 78 ms with four |
| NF-02 Token | 95 % under 50 ms | 3.7 ms |
| NF-03 Introspection | 95 % under 20 ms | 2.1 ms |
| NF-04 Check | 5, 20 and 50 ms for 50, 95 and 99 % at 1000 per second | 4.7, 5.6 and 13.1 ms; the first with little to spare |
| NF-05 Compile 500 policies | Under 1 s | 34 ms (`BenchmarkCompile500Policies`) |
| NF-06 Depth 25, 10,000 nodes | Under 100 ms | Measured in phase 0 on a query of the same shape: a chain of 64 in 0.4 ms, 2,000 groups in 4.5 ms |
| NF-07 Checks | 1000 per second | 2950 |
| NF-08 Password sign-ins | 10 per second and processor | 10.8 |
| NF-09 500,000 sessions | No effect | None seen |
| NF-10 Withdrawal of access | Next request | By construction; tested, not timed |
| NF-13 Memory | Under 256 MiB idle, 1 GiB under load | 24 MiB, 359 MiB |

## How it was measured

- **Machine:** Intel Core i5-14400F (16 threads), 16 GB, Windows 11. The load generator, two servers with `GOMAXPROCS=4` each, and PostgreSQL 18.7
  with `fsync` and 1 GB of shared buffers, all on it. So there is no network between them, and they take processor time from each other.
- **Data:** 100,000 people, 2,000 groups of fifty, 200,000 documents in 20,000 folders four deep, 920,000 relationships, one tenant.
- **Questions:** a random document; half of the time one of its people, otherwise anybody, which is mostly refused after every way was looked at.
- **Constant rate:** requests go out on time whether or not earlier ones came back, and the clock starts when a request was due. A server that falls
  behind cannot hide it. 20 seconds each, after 50 to warm up.
- Decisions were recorded as in the default settings. The limit of requests per address was off.

```sh
WARDREEVE_TEST_LOAD=1 go test -count=1 ./cmd/wardreeve -run 'TestLoad$' -v -timeout 30m
```

## What this run found

- **Lists were far too slow.** 50 lists per second took 1.4 s at the median and 6.8 s for 95 %: each of about 400 candidates was looked up alone. Questions
  about one person now share their query.
- **Memory followed the machine, not the container.** The number of simultaneous password hashes came from all processors of the host. It now respects the
  limit of the container.
- Clients that hang up were logged and counted as failures of the server.
- With 500,000 sessions inserted at once, reads by session took seconds until PostgreSQL had new statistics. Run `ANALYZE` after a large import or a
  restore ([operations](administration/operations.md)).

## 1.0.0-beta.2 against beta.1

Both on the same runner of GitHub, in turns, three rounds of 10 seconds each: **2 processors** (AMD EPYC 9V45) for the load generator, both servers and
PostgreSQL together. The figures are for comparing the versions, not for planning.

| | beta.1 | beta.2 |
|---|---|---|
| Checks, as many as possible, per second | 330, 402, 321 | 433, 346, 326 |
| A check, 100 per second, 95 % within | 5.7, 5.3, 6.7 ms | 4.5, 4.6, 5.9 ms |
| Token for a program, 95 % within | 2.8, 2.6, 3.1 ms | 2.3, 2.7, 2.6 ms |
| Sign-ins with a password, 32 at a time, per second | 16, 16, 14 | 17, 16, 16 |
| Checks answered per second when twice as many are asked as possible | Not measured | 576, 454, 447 |

**No difference that can be told from chance:** the rounds of one version differ more than the versions do. With too many requests, beta.2 refuses some with 503 after
about 6 seconds and still answers as many as before; until then every request waited for as long as its caller did.

The pages of the console, one after the other with 100,000 people and 500,000 sessions, on such a runner, 95 % within: overview 0.6 s, sessions 0.6 s, analysis 0.5 s,
search for a person 14 ms, status 5 ms, audit log 6 ms.

## 1.0.0-beta.3

One run each on a runner of GitHub with **4 processors**, everything on it, before the release of beta.2 ([run](https://github.com/bloopdex/wardreeve/actions/runs/52590702668)) and of beta.3
([run](https://github.com/bloopdex/wardreeve/actions/runs/52660893786)):

| | beta.2 | beta.3 |
|---|---|---|
| Checks, as many as possible, per second | 1113 | 1294 |
| Checks answered per second when twice as many are asked as possible | 1220 | 1145 |
| Change of one relationship, 100 per second, 95 % within | 4.7 ms | 4.0 ms |
| Sign-in with a password, five a second, 95 % within | 78 ms | 66 ms |
| Most memory of one server, after everything | 516 MiB | 559 MiB |

**No difference that can be told from chance.** Before it was released, beta.3 gave one tenant three quarters of the connections instead of seven of eight. That run answered 957 checks per second and
had slow moments when writing (112 ms). One run does not prove the cause; the larger share costs the neighbours nothing in the tests, so it stayed.

## What costs what

A check is one transaction of indexed queries, about a dozen short messages between server and PostgreSQL; evaluating the policies takes microseconds. So the
distance to the database counts: each millisecond between them costs a check a dozen. Put them next to each other. More servers help until PostgreSQL is busy; then
a larger PostgreSQL, or an agent. Several questions about one person in one request are much cheaper than one request each.
Nothing is cached: see [ADR-009](adr/009-central-decisions-first.md).
