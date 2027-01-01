# Security test evidence

What was run on the branch `security-authorization-evolution`, against what, and what came out, as of 2027-01-01. How each way works: [strategy](SECURITY-TEST-STRATEGY.md); how to run it: [testing](../testing.md). All of it was run by the authors. **A passed test is no examination by others.**

## On the final code

| Kind | What | Against | Result |
|---|---|---|---|
| Unit, integration | `go test -p 2 ./...` on Windows | A real PostgreSQL 18 | All but one passed on `5ade2cf`. `TestChangesAtTheSameTime` failed, and [for a reason](#what-failed-on-the-way). With the correction all packages that it touches passed, and that test 15 times in a row |
| Pipeline | `ci`, all parts: Linux with the race detector, Windows, macOS, container and Kubernetes, interoperability, recovery, load, fuzzing, CodeQL | GitHub's machines | Passed on `18f0f62` ([run](https://github.com/bloopdex/wardreeve/actions/runs/53144953593)). The pull request shows the runs of what came after |
| Libraries | The shared cases, a false server for each, and a real one: Go, TypeScript (137 tests), Python (16), Java, C# (148), PHP (152) | This server | Passed |
| Console | Types, 17 tests of its rules; every page in every language with axe-core | Chromium | Passed |
| Update | `TestUpgrade`: from beta.1 to beta.5, old and new servers side by side, also killed in the middle | The published programs | Passed |
| Analysis | `go vet`, `staticcheck`, `govulncheck`, `npm audit`, PHPStan, mypy | – | Nothing found |

## Authorization

| What | Result |
|---|---|
| Random worlds, each question put to the engine, to the database and to a naive twin | They agree |
| Random policies: every list against every single question, also for somebody else and for what is denied | They agree, after what [the register](AUTHORIZATION-GAP-REGISTER.md) says about lists was corrected |
| Random lives of requests and approvals against a model, with a database that dies before every query | No permit that the model does not give |
| The agent against the server, over changes, gaps and another life of the tenant | They agree, or the agent refuses |
| One life of a tenant against the next: same file imported again, same number of a version | Nothing from before decides |

## Authentication and sessions

| What | Result |
|---|---|
| Random lives of sign-ins, codes and tokens against a model | No token outlives what it came from, except where the standard says so |
| Six events that end access against four things that last | [Each ends what it should](SECURITY-IMPLEMENTATION-LOG.md#passes) |
| A request that waits while its session, token, grant or account is taken away | 401, and nothing stays behind |
| Keys, answers and descriptions without end, from devices, directories and providers | Refused in less than a second |
| Six libraries against servers that redirect, lie about their name, and hand out cookies | By a [reader](SECURITY-IMPLEMENTATION-LOG.md#passes). What went elsewhere no longer does, and is a test in each |

## Speed

The load test in the [pipeline](https://github.com/bloopdex/wardreeve/actions/runs/53144953593), on four shared processors that do everything: 100 checks a second take 4.1 ms, 99 % of them less than 5.8 ms; at most 940 checks a second; no errors. That is within what the code of 1.0.0-beta.5 reached on such machines (651 and 917 a second).
Two figures are worse. *Risk & activity* in the console takes 1.1 to 1.5 seconds with 100,000 people instead of 0.3 to 0.5, because it looks for more. And 5 % of the changes of relationships took longer than 88 ms. An earlier run of this branch had 6 ms, and the code of beta.5 had 6 and 13 ms, so it looks like the disk of that machine, **but the two versions were not measured in turns on one machine.**

## Guards switched off

Each new condition in the code for decisions, requests, sign-in, clients, providers and sessions was switched off in turn: about 130 in all. In some 30 cases no test noticed. We looked at each. Most only make something faster, or only change which of two refusals is given, or hold a lock that matters for a millionth of a second;
where one mattered, it has a test now.

## What is proven by stand-ins only

| What | Stand-in | Missing |
|---|---|---|
| Entra ID, Okta, Google and GitHub as providers, among them what they say about addresses | Servers of our own that speak as their documents say; Keycloak 26.8.4 | Accounts |
| Passkeys | Chromium's virtual authenticator, and one of our own for keys that no device makes | Phones, hardware keys |
| LDAP and SCIM | UnboundID's server; a server of ours that misbehaves; requests as Entra and Okta document them | Active Directory, real directories |
| Organizations that attack each other on one server | Tests with a handful of each, and limits that were calculated | Weeks with many |
| The proxy of a company | A proxy in the test | A real one |

## Not tested

- How long a recovery takes for a name that exists and for one that does not. It is the same path up to the mail, but it was not measured.
- Rollback of a migration: there is none. Going back means the backup.
- A full disk, a clock that jumps, weeks of operation.
- SAML signatures were not attacked by us. The library that checks them was not read.
- An examination by others.

## What failed on the way

- **Our own corrections had faults**, and readers without our assumptions found them: a migration that saw no rows, an order of locks that let servers wait for each other, a check of containers that made lists forget groups, a request of an administrator who was deleted in that moment. None was ever published. They are in the
  [passes](SECURITY-IMPLEMENTATION-LOG.md#passes) 18 and 26.
- **`TestChangesAtTheSameTime` failed once**, in the last complete run: what one request had changed was overwritten by another. It had passed in every run before. The cause is real and was in 1.0.0-beta.5 as well: whether something had changed was told by a time, and transactions begin in the same microsecond more often than one would think.
  `TestChangesOfOneMoment` shows it every time.
- `TestConsoleTrouble` failed after invitations began to end with a suspension. That was intended, and the test asks for a new link now.
- Complete runs were interrupted four times, by a restart and by changes underneath. What counts is the last one, on the final code.
- The pipeline was red on `03aa559` in every job that checks documents, because they link to this page, which was not written yet, and in the analysis of the PHP library, which was corrected.
