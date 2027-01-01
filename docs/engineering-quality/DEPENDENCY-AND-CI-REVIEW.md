# Dependencies, pipeline, operation

## Dependencies

| | Direct | Why each | Known vulnerabilities |
|---|---:|---|---|
| The product (Go) | 16 | [maintenance](../maintenance.md) names each; the documents said fourteen | None (`govulncheck`) |
| Console | React; to build it the compiler, one bundler, types and two fonts | [ADR-028](../adr/028-react-console.md) | None (`npm audit`) |
| Libraries | One or two each, for signatures | [sdk](../../sdk/README.md) | None |

Nothing was added and nothing updated: no update was waiting that corrects something. Every action and image of the pipeline is fixed by its hash. `go mod verify` and `go mod tidy -diff` are clean.

**Risk that stays:** `crewjam/saml` has few maintainers ([D9](../project/technical-debt.md)). It is in a program of its own.

## Pipeline

| # | Finding | Now |
|---|---|---|
| CI-1 | The job that can publish a release started an image without a fixed version, with all rights on the machine, to build for arm64 | Gone. Go builds for other processors without an emulator |
| CI-2 | The check of tokens from GitHub Actions was left out for a release | It runs |
| CI-3 | `TestLargeTenant` ran nowhere | In the complete run |
| CI-4 | The monthly fuzzing forgot what it had found | It keeps it |

What can write is small: a pull request gets a token that reads. Values from outside reach a shell only through its environment.

## Operation

| # | Finding | Now |
|---|---|---|
| OP-1 | The alert for background work never came (DB-5) | The time of the last success stands still when something fails, and there is a count of failures |
| OP-2 | A busy server was taken out of service (DB-4) | It stays |
| OP-3 | A server that stops hung up on agents and lost a second of the decision log (DB-10) | Agents get an answer at once, then the log is written, then it ends |
| OP-4 | Mails were given up too early (DB-15) | Three days without a mail server; two days of tries for each message |

Containers run without root, without rights, and with a file system that cannot be written to. Logs and metrics have no names of people, no tokens and no labels without end.

## Left as it is

- D5, D6 and D8 in [technical debt](../project/technical-debt.md).
- No pipeline measures speed for each pull request. The load test runs on demand, and machines of the pipeline differ by more than a quarter. Whoever wants to compare two states runs both on one machine, in turns, as the [assessment](FINAL-ENGINEERING-QUALITY-ASSESSMENT.md#speed) did.
