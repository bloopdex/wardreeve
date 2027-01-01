# Plan, and what became of it

Order of the work: wrong or unsafe first, then data that could be lost, rights and isolation, reliability, coupling, readability, speed with evidence, and looks last. Numbers are those of the [audit](CODE-QUALITY-AUDIT.md).

## Done

| Step | What | Findings |
|---|---|---|
| 1 | What is wrong or unsafe | AU-1 to AU-9, AZ-1 to AZ-3, DB-1, DB-16, CL-1 to CL-3 |
| 2 | Data and things at the same time | DB-10 to DB-15, DB-18, AZ-7, AZ-12 |
| 3 | Reliability, and seeing that something fails | DB-4, DB-5, DB-17, CL-4 to CL-8, AZ-9 |
| 4 | Speed, where it was measured | DB-2, DB-7, AZ-10 |
| 5 | The console | UX-1 to UX-17 |
| 6 | The pipeline and the tests themselves | DB-6, DB-9, CI-1 to CI-4, TQ-1 to TQ-7 |
| 7 | Six functions that did several things, dead code, comparisons of errors | CQ-1 to CQ-3, AR-3 |
| 8 | Everything again with the whole pipeline, and what it found | [log](IMPLEMENTATION-LOG.md#what-the-pipeline-found) |

## Rules for a division

A function was divided only where a part has a name of its own and can be read without the rest; the text of the parts was moved and not rewritten; the tests were not changed in the same step. Length alone was no reason.

## Deferred

| # | What | Why not now | What would change it |
|---|---|---|---|
| DB-19 | A mail that a server refuses for good is tried again for two days | Servers use the same codes for *never* and for *not today*. A mail that is given up by mistake is worse than one that is tried in vain | A list of codes that are certain |
| CL-18 | An unknown key during an outage is *invalid* for up to 30 seconds | Needs an outage at the moment of a new key, which is published long before it signs. Six libraries would change | Somebody who meets it |
| – | A virtual thread of Java 21 to 23 is held while a token is fetched | Java 24 solved it in the language | The same |
| AR-1, AR-2 | The same rule in SQL and Go, for the page and for the API | Compared by tests; joining costs more than it brings | The next change of one of these rules |
| DB-8 | Reading waits during the update from beta.4 | The migration is published | Never: documented |
| DB-13 | No test for a check that meets a new seal | Needs a hook in the product | – |
| – | Indexes without `CONCURRENTLY` | All migrations are one transaction, so that an update is whole or not at all | An installation for which a minute is too long ([D4](../project/technical-debt.md)) |

## Decided against

- **Interfaces** so that parts can be replaced in tests: the real parts are in the tests.
- **Dividing** `internal/api`, `internal/oauth`, `ui.tsx`, or the long lists of routes: the lines would move, and the history of each with them.
- **A generator** for the libraries ([ADR-050](../adr/050-languages-of-the-libraries.md)).
- **One more layer** between the API and the database. A change of behaviour would then touch one file more, and no defect of this review would have been prevented.
- **An analyser in the pipeline that reports 300 things**, of which none is a defect. Two rules of our own are tests instead.
