# Final assessment

What the review of 2027-01-01 found in Wardreeve's code, what it changed, and what is left. By the authors of the code and the same AI that wrote much of it: **no independent examination**, and no replacement for one. Wardreeve stays a beta ([ADR-025](../adr/025-beta-until-examined.md)).

## In short

- The structure holds: dependencies point one way, each right has one place, and nothing is built that nobody needs. **Nothing was rewritten.**
- The defects were not where analysers look. They were in what happens when something else fails (a database that goes away, a provider that stays signed in, a directory with one odd entry), and in limits that a list did not mention.
- Seven tests or kits hid something, or could fail by chance. One of them had passed for months because it looked at an answer and not at what was kept.

| Weight | Found | Corrected | Documented or kept | Deferred | Disproven |
|---|---:|---:|---:|---:|---:|
| Medium | 33 | 31 | 1 | 0 | 1 |
| Low | 40 | 37 | 1 | 2 | 0 |
| Without a weight (arguable; about the code itself) | 10 | 7 | 2 | 0 | 1 |

The [audit](CODE-QUALITY-AUDIT.md) has each. Two more lists are shorter: [tests](TEST-QUALITY-REVIEW.md) (7, all corrected) and [pipeline and operation](DEPENDENCY-AND-CI-REVIEW.md) (8, all corrected, of which four are also in the audit).
Findings of high or critical weight in published versions would not be in these documents, whether there are any or not: the [incident policy](../security/incident-response.md) says where they go.

## Measured

Before is `da78771` ([baseline](QUALITY-BASELINE.md)), after is `bf36abd`; only the counter of a test and the spelling of one variable came later.

| | Before | After | Means |
|---|---:|---:|---|
| Tests in Go, passed on the same machine | 340 | 355, and `TestDocuments` once these documents were there | 16 new ones, and many of the old ones ask more |
| Skipped there, run by the pipeline | 10 | 10 | `TestLargeTenant` now really is |
| TypeScript library | 137 | 142 | |
| Coverage | 86.2 % | 86.6 % | Says little: [why](TEST-QUALITY-REVIEW.md#coverage) |
| Functions | 1,339 | 1,382 | |
| Complexity over 15, 25, 40 | 132, 59, 24 | 138, 57, 18 | The divided ones became several of middle size |
| The highest | 89 | 74 | That one is a list of cases for the tests of the libraries |
| Functions over 50, 100, 200 lines | 118, 25, 11 | 118, 20, 9 | |
| Lines | 37,146 | 37,805 | 2 in 100 more |
| Lines over 200 characters | 269 | 275 | Not better, and not a goal (CQ-8) |
| Reports of thirty analysers | 379 | 341 | Almost all of it `==` between errors |
| Functions that nothing calls | 2 | 0 | |
| Known vulnerabilities, modules | 0, 58 | 0, 58 | Nothing added |

### Speed

Both states under the same load, in turns (before, after, after, before, before, after), on **one** machine of GitHub (AMD EPYC 7763, four processors for everything): [run 53186095780](https://github.com/bloopdex/wardreeve/actions/runs/53186095780). Three figures each, in the order of the run:

| Half within | Before | After |
|---|---:|---:|
| A check, 100 a second | 5.2, 5.4, 5.5 ms | 5.2, 5.3, 5.5 ms |
| Objects that somebody may read | 7.7, 8.2, 7.6 ms | 7.8, 7.9, 8.5 ms |
| A change of one relationship | 5.7, 5.8, 5.8 ms | 5.7, 5.7, 6.0 ms |
| A token for a program | 2.6, 2.6, 2.6 ms | 2.6, 2.6, 2.7 ms |
| A sign-in with a password | 83, 79, 87 ms | 81, 82, 89 ms |
| The console's overview | 622, 615, 614 ms | 634, 613, 635 ms |
| The console's analysis | 1604, 1566, 1701 ms | 1450, 1451, 1515 ms |
| As many checks as possible, a second | 615, 598, 598 | 623, 619, 580 |

**No difference** but for the analysis, which is a tenth faster. The single runs of the pipeline cannot be compared with each other: they met three kinds of processors, and the same code made 881 checks a second on one and 1,230 on another.

On one machine, before and after: who owns something among half a million relationships, 30 ms and 0.1 ms (DB-2); a list with a delegation takes half the time (AZ-10).

## Does it work?

| Checked | With | Result |
|---|---|---|
| Everything in Go | `go test -count=1 -p 2 -coverpkg=… ./...` | 355 passed, 10 skipped. `TestDocuments` failed in that run, because two of these documents were still missing; it passes since |
| Format, analysis | `gofmt -l .`, `go vet ./...`, `staticcheck ./...` | Clean |
| Console, TypeScript | `npm run check`, `npm test` in `console` and `sdk/typescript` | Clean; 17 and 142 passed |
| The other libraries | `go run ./sdk/contract sdk/X …` for Python, Java, C#, PHP, by the pipeline | Passed |
| Vulnerabilities | `govulncheck ./...`, `npm audit`, `go mod verify` | None |
| The first complete pipeline | [53178673984](https://github.com/bloopdex/wardreeve/actions/runs/53178673984) | **Failed in six places**; one was a mistake of this branch ([what they were](IMPLEMENTATION-LOG.md#what-the-pipeline-found)) |
| The second | [53181597876](https://github.com/bloopdex/wardreeve/actions/runs/53181597876) | All jobs passed but one: a race in the counter of a new test |
| The third, on all code as it is offered | [53183399619](https://github.com/bloopdex/wardreeve/actions/runs/53183399619) | **All 17 jobs passed**, with the race detector, the suite of the OpenID Foundation, Keycloak, Kubernetes, Patroni, Windows, macOS and the load |

**Not tested:** a real telephone, a hardware key, an account at a commercial provider, a day of fuzzing for the changed parsers (the pipeline does minutes), and an update of an installation that is not ours. `TestUpgrade` updates from each beta to here.

## Twelve ways of looking

The same author took each place in turn. This helps to ask other questions. **It is no independent validation**, however many there are.

| As | Looked at | Asked | Found | Left |
|---|---|---|---|---|
| Backend engineer | Each package, from the handler to the query | What is answered when the next line fails? | DB-16, CL-3, AZ-1, AZ-2 | Long functions that list one thing after another |
| Architect | Dependencies, the same rule in two places | What must be changed in two places at once? | AR-1, AR-2, AR-3 | AR-1, AR-2, held together by tests |
| Application security | What comes from outside, and its limits | What may an administrator of one organization do to the others? | AU-1 | A kind of mistake that only reading finds |
| Authentication | Sign-in, again and after long; what counts as an attempt | Is it still true that somebody was asked just now? | AU-2, AU-3, AU-8, AU-9 | Providers that do not say when |
| Authorization | Decisions, lists, previews, agents, delegations | Do all ways to the answer give the same? | AZ-2, AZ-5, AZ-6, AZ-9 | AZ-11, the stricter reading |
| Database and concurrency | Locks, what is read before it is written, plans with many rows | What if two do this at the same moment? | DB-1, DB-2, DB-7, DB-13, AZ-12 | D4 |
| Distributed systems | Messages, several servers, stopping, a clock that jumps | Sent once, twice, or never? | DB-10, DB-12, DB-15, AZ-9 | A message may arrive twice, and says so by its ID |
| API and libraries | Six libraries against one contract; what programs can read | What does the caller of the caller wait for? | CL-4 to CL-11, CL-17 | CL-18 |
| Interface | The console in an order that no test had; keyboard, languages | What was typed: is it still there? | UX-1 to UX-17 | No person with a screen reader has used it |
| Operation | Alerts, readiness, stopping, the release | Would somebody notice at three in the morning? | DB-4, DB-5, CI-1, CI-2 | D5, D6 |
| Tests | Each correction undone; waiting; what is skipped | Does this test fail if it is broken? | TQ-1 to TQ-7 | D8 |
| Maintainer in six months | Names, comments, documents, rules that only people know | Who tells me that I do it wrong? | CQ-1, CQ-3, CQ-7 | D11 |

## The last readings

After the last change that matters (`bf36abd`), everything that differs from `da78771` was read once more, in three parts:

1. **Who somebody is:** sign-in, OAuth, other providers, keys.
2. **What somebody may do:** decisions, lists, agents, requests, reviews, findings.
3. **Everything around it:** API, server, background work, database, commands, six libraries, console, pipeline; and what others rely on. In `docs/openapi.json` nothing of 1.0.0-beta.5 is gone but the former wording of two descriptions. No setting and no command was removed. Migration 021 only adds two indexes.

They found nothing that this branch broke, and nothing that had to be changed before it is offered. The pipeline then found the race in a test, which no reading had.

## What is left

| What | Kind |
|---|---|
| Whether and when this becomes a version, and its notes | The owner decides |
| To merge this branch | The owner decides |
| An examination by others; the first application that depends on it ([readiness](../project/security-readiness.md)) | Needs somebody from outside |
| Telephones, hardware keys, commercial providers | Needs accounts and devices |
| DB-19, CL-18, AR-1, AR-2, indexes without waiting | Deferred, with the reason and what would change it, in the [plan](REFACTORING-PLAN.md#deferred) |
| AZ-4, AZ-11, CQ-8, AR-4 to AR-7 | Meant to be so |
| D2 to D12 | Work for later, each with its moment, in [technical debt](../project/technical-debt.md) |

## Judgement

The code was in good order before, and it had thirty-one defects that gave somebody a wrong answer, lost work or hid a failure. They are corrected, and most kinds of them are now noticed by a test. That so many were found in a day by reading is also a sign that more are there.
What would help most now is not another reading by the same hands. It is somebody else's.
