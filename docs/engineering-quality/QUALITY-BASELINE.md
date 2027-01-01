# Baseline

The state before anything was changed: commit `da78771`, `main` after 1.0.0-beta.5, measured on 2027-01-01 with Go 1.27.5 on Windows 11 and, where it says so, on the machines of GitHub. What it became: [assessment](FINAL-ENGINEERING-QUALITY-ASSESSMENT.md#measured).

## Does it build, and do the tests pass?

| Checked | With | Result |
|---|---|---|
| The program, the bridge, the library | `go build ./...`, `go vet ./...` | Clean |
| Format | `gofmt -l .` | Clean |
| Analysis | `staticcheck ./...` v0.8.2, as the pipeline runs it | Clean |
| Tests in Go | `go test -count=1 -p 2 ./...` with PostgreSQL 18 and a browser | 340 passed, 0 failed, 10 skipped; 80 parts passed, 2 skipped. 625 seconds added up |
| Coverage | the same, `-coverpkg` over `cmd`, `client`, `internal` | 86.2 % of statements |
| Console | `npm run check`, `npm test` | Clean, 17 passed |
| TypeScript library | `npm run check`, `npm test` | Clean, 137 passed |
| Known vulnerabilities | `govulncheck ./...`, `npm audit` | None |
| The whole pipeline | [Run 53146846535](https://github.com/bloopdex/wardreeve/actions/runs/53146846535), on the branch that became `main` | Passed |

**Skipped on this machine, run by the pipeline:** `TestConformance`, `TestFailover`, `TestPatroni`, `TestPointInTime`, `TestSignInProxy`, `TestMCPClient`, `TestGitHubActions`, `TestLoad`, `TestLargeHousekeeping`. They need containers, another operating system, or hours. `TestLargeTenant` ran nowhere, which is finding CI-3.
Two things cannot be done here: tests with the race detector, which needs a C compiler, and anything with containers. The pipeline does both.

## Size

| | |
|---|---:|
| Functions in `client`, `cmd`, `internal`, without tests | 1,339 |
| Lines of a function: middle, 90 of 100, 99 of 100 | 11, 47, 134 |
| Functions over 50, 100, 200 lines | 118, 25, 11 |
| Cyclomatic complexity over 15, 25, 40 | 132, 59, 24 |
| The highest | 89 (`oauth.Settings.check`) |
| Doubled blocks (`dupl`, from 120 tokens) | 0 |
| Lines over 140 and up to 200 characters, over 200 | 925, 269 |
| Modules, all of them | 58, of which 16 direct |
| Functions that nothing calls | 2, and some that only tests call |

## Speed

On a machine of GitHub with four processors for everything (AMD EPYC 9V74), 920,002 relationships:

| | Middle | 99 of 100 |
|---|---:|---:|
| A check, 100 a second | 3.6 ms | 5.5 ms |
| Objects that somebody may read | 5.4 ms | 32.9 ms |
| A change of one relationship | 4.0 ms | 23.4 ms |
| A token for a program | 1.9 ms | 2.7 ms |
| A sign-in with a password | 63.3 ms | 93.1 ms |
| The console's overview | 494.5 ms | – |
| The console's analysis | 1,109 ms | – |

As many checks as possible: 881 a second.

## What the analysers say

Besides what the pipeline runs, `golangci-lint` with some thirty analysers was used once, to find places worth reading. Eighteen of them reported 379 places. A report is no defect; each kind was looked at:

| Analyser | Reports | What they are | Done |
|---|---:|---|---|
| `errcheck` | 127 | Closing what was only read, writing an answer to somebody who may have gone, output of a command | Kept |
| `gosec` | 59 | Files and addresses that the administrator names, numbers that are bounded before | Kept |
| `errorlint` | 42 | Errors compared with `==` | **Changed** (CQ-1). 3 reports are left, at errors that are their own type |
| `contextcheck` | 34 | Work that must go on when the request ends | Kept: it is meant, and said there |
| `staticcheck`, suggestions | 24 | Another way to write the same condition | Kept |
| `forcetypeassert` | 18 | JSON that the same file has just made | Kept |
| `musttag` | 15 | Structures whose names go over the wire as they are | Kept |
| `nestif` | 12 | Conditions in conditions | One less by the divisions |
| `usestdlibvars`, `gocritic`, `prealloc`, `unparam`, `noctx`, `wastedassign`, `exhaustive` | 39 | Style | Kept |
| `nilerr` | 7 | An error that becomes an answer | Each read: they are refusals with a reason. The places where that was wrong (DB-16) this analyser did **not** find |
| `containedctx`, `fatcontext` | 2 | The call of the API carries its context | Kept |

No defect in the [audit](CODE-QUALITY-AUDIT.md) came from an analyser. They came from reading, and from tests that take something away.
