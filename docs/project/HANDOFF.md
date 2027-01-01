# Handoff

For whoever continues: where the project stands, what is proven and by what, what is not, and where to begin.

## State

| | |
|---|---|
| Version | 1.0.0-beta.5: many corrections in security, languages, libraries for C# and PHP, lifecycle of accounts and tenants. What two searches came to: [first](../product-completion/COMPLETION-ASSESSMENT.md), [second](../product-evolution/COMPLETION-ASSESSMENT.md). **After it, not published:** [a cycle about security and authorization](../security-evolution/COMPLETION-ASSESSMENT.md) |
| Class | **Beta, for evaluation.** Complete against its requirements; nobody outside the project has examined it |
| Repository | [`bloopdex/wardreeve`](https://github.com/bloopdex/wardreeve), public. Until 1.0.0-beta.1 it was `bloopdex/aegis`, private |
| Releases | [Record](#release-record) |
| Size | 37,800 lines of Go and 27,400 of tests; 4,200 lines of console; twenty-one migrations on `main` after beta.5. [How good the code is](../engineering-quality/FINAL-ENGINEERING-QUALITY-ASSESSMENT.md) |

What became of the limitations of beta.2: [report](limitation-resolution-report.md). What was found before beta.2: [assessment](evolution-assessment.md). It is not 4.0.0, which the first mandate allowed "if the architecture and evolution justify it". The capabilities of all four groups are built, but a version
number states maturity towards users, and there are none yet ([ADR-025](../adr/025-beta-until-examined.md), [roadmap](roadmap.md)).

## What there is

| Question of the mandate | Answer |
|---|---|
| Capabilities | [README](../../README.md), [changelog](../../CHANGELOG.md); each requirement with its state in [requirements](../requirements.md#state) |
| Standards, providers, engines, integrations | [Compatibility matrix](../compatibility.md): what is supported, on what evidence |
| Authorization models | RBAC, ReBAC, ABAC, PBAC, ACL, contextual, delegation, time-bound; one [decision procedure](../authorization/README.md) |
| Policy engines | Cedar only, and why: [ADR-005](../adr/005-cedar-policy-engine.md), [ADR-024](../adr/024-one-engine-open-edges.md) |
| Ways to run it | Binary, container, Compose, Kubernetes, several servers, agents: [deployment](../deployment/README.md) |
| Libraries | Go, TypeScript, Python, Java, C#, PHP: [sdk](../../sdk/README.md) |
| Security | [Architecture](../security/README.md), [threat model](../security/threat-model.md), each threat with its test |
| Conformance | [240 of the OpenID Foundation's tests passed, none failed; Keycloak in four roles](../security/conformance.md) |
| Tests | [Testing](../testing.md): what runs, against what, what is not covered |
| Performance | [Measured](../performance.md): 1000 checks per second, 95 % within 6 ms, on one machine |
| Reliability | [What happens when something breaks](../reliability.md), with measured times |
| Decisions | [52 records](../adr/INDEX.md) |
| Promises between versions | [Extending](../extending.md), [ADR-026](../adr/026-exact-schema-version.md), [upgrading](../deployment/upgrading.md). `TestUpgrade` starts from each published version |
| How the console looks, and where things are | [Design system](../design/README.md), [information architecture](../design/information-architecture.md), [components](../design/components.md) |
| Limits and risks | [Limitations](../limitations.md), [risk register](risk-register.md), [technical debt](technical-debt.md), [security readiness](security-readiness.md) |
| What comes next | [Plan](feature-roadmap.md) |
| A whole application to look at | [Fieldnote](../testing/local-full-stack-environment.md), in a private repository of its own: `bloopdex/fieldnote` |
| What an operator must do | [Operations](../administration/operations.md): checklist, backup, alarms, keys |

## What blocks 1.0.0

Only the owner can remove these.

1. **An examination of security by somebody else.** None has taken place. It costs money or needs a volunteer. [Where to begin](security-readiness.md#where-an-examiner-should-begin).
2. **A first application** that depends on it for a month.
3. Accounts and devices to try Entra ID, Okta, Google, GitHub, Active Directory, hardware keys and phones.
4. An account at npm for the TypeScript library, and a lawyer's look at the name, which was [searched and not cleared](renaming-decision.md). Python and Java are at
   PyPI and Maven Central.

## Where to begin

1. [Architecture](../architecture.md), then the package comments of `internal/authz`, `internal/oauth`, `internal/authn`, `internal/db`.
2. [Contributing](../../CONTRIBUTING.md) for the tools; `go test ./...` with a PostgreSQL 18 address in `WARDREEVE_TEST_DATABASE_URL`.
3. Rules that must not be broken: [contributing](../../CONTRIBUTING.md) and the principles in [security](../security/README.md#principles).
4. `git grep "shortcut:"` for what was left simple on purpose.

## What other projects can reuse

| Part | For |
|---|---|
| `internal/safehttp` | Outgoing requests to addresses that users give: no private networks, no redirects into them |
| `internal/secret`, `internal/keys` | Sealed values bound to their place; signing keys that change by themselves |
| `internal/testkit` and `internal/db` | A real database per test in milliseconds; row-level security as second barrier |
| `cmd/wardreeve/docs_test.go` | Documentation that cannot name a missing test, file or option |
| `.github/workflows/release.yml`, `scripts/` | A release that downloads and tries what it published |

They are `internal` on purpose: copy them, or move them to a module of their own when a second project needs them.

## Release record

| Version | Date | What | Checked |
|---|---|---|---|
| 1.0.0-beta.5 | 2027-01-01 | Corrections in security with [thirteen advisories](https://github.com/bloopdex/wardreeve/security/advisories?state=published), published the same hour ([list](../product-completion/SECURITY-GAP-REGISTER.md#advisories)); languages, libraries for C# and PHP, lifecycle of accounts and tenants ([changelog](../../CHANGELOG.md#100-beta5---2027-01-01)) | All tests on Linux, Windows and macOS, Keycloak, recovery, load, short fuzzing; then downloaded and tried on four systems, and the image: [run 53073674797](https://github.com/bloopdex/wardreeve/actions/runs/53073674797). Checksums and origin of the files compared once more by hand. [Fieldnote](../testing/local-full-stack-environment.md) with the downloaded program on Windows, 48 of 48 tests, and updated from beta.4 with its data; with the image in containers: its own run |
| Python library 1.0.0b5, Java library 1.0.0-beta.5 | 2027-01-01 | [PyPI](https://pypi.org/project/wardreeve-client/1.0.0b5/) and [Maven Central](https://central.sonatype.com/artifact/io.github.bloopdex/wardreeve-client/1.0.0-beta.5): the files of the release, compared | Installed from both on a new machine: [run 53076359050](https://github.com/bloopdex/wardreeve/actions/runs/53076359050). The libraries for TypeScript, C# and PHP are files of the release only: there are no accounts at npm, NuGet and Packagist |
| 1.0.0-beta.4 | 2026-12-31 | [Sign-in on applications' own pages](application-owned-auth-report.md) and [the console designed anew](redesign-report.md); one [advisory](https://github.com/bloopdex/wardreeve/security/advisories/GHSA-mm6h-pgjx-qqxp) published with it | All tests on Linux, Windows and macOS, Keycloak, recovery, load, short fuzzing; then downloaded and tried on four systems, and the image: [run 52864171360](https://github.com/bloopdex/wardreeve/actions/runs/52864171360). [Fieldnote](../testing/local-full-stack-environment.md) with the downloaded program on Windows: 48 of 48 tests |
| Python library 1.0.0b4, Java library 1.0.0-beta.4 | 2026-12-31 | [PyPI](https://pypi.org/project/wardreeve-client/1.0.0b4/) and [Maven Central](https://central.sonatype.com/artifact/io.github.bloopdex/wardreeve-client/1.0.0-beta.4): the files of the release | Installed from both on a new machine: [run 52865968832](https://github.com/bloopdex/wardreeve/actions/runs/52865968832) |
| 1.0.0-beta.3 | 2026-12-30 | [Limitations worked through](limitation-resolution-report.md); one [advisory](https://github.com/bloopdex/wardreeve/security/advisories/GHSA-r9vr-5f3g-hjmf) published with it | The same as 1.0.0-beta.2 (conformance suite 240 passed, 16 for review, 12 skipped, 4 warnings), and Patroni, recovery to a moment, updates from both earlier versions, killed in the middle; then downloaded and tried on four systems, and the image: [run 52665791561](https://github.com/bloopdex/wardreeve/actions/runs/52665791561). [Fieldnote](../testing/local-full-stack-environment.md) with the downloaded program on Windows: 42 of 42 tests. **A day of fuzzing per parser** was still going on at the release: [run 52658670046](https://github.com/bloopdex/wardreeve/actions/runs/52658670046) |
| Python library 1.0.0b3 | 2026-12-30 | [PyPI](https://pypi.org/project/wardreeve-client/1.0.0b3/), by trusted publishing: the files of the release | Installed from PyPI on a new machine: [run 52667598615](https://github.com/bloopdex/wardreeve/actions/runs/52667598615) |
| Java library 1.0.0-beta.3 | 2026-12-30 | [Maven Central](https://central.sonatype.com/artifact/io.github.bloopdex/wardreeve-client/1.0.0-beta.3): the file of the release, signed with the key `A1640D473390B94289A87834A9A1E40A08856C68` | Installed from Maven Central on a new machine: [run 52668978898](https://github.com/bloopdex/wardreeve/actions/runs/52668978898); signature and checksum compared with the release |
| 1.0.0-beta.2 | 2026-12-29 | New name, new console, more on the command line, faster return after a lost database; the first on the public repository | The same as 1.0.0-beta.1 (conformance suite 240 passed, 16 for review, 12 skipped, 4 warnings), and failover to a standby, load, every example for Docker and a code scan; then downloaded and tried on four systems, and the image: [run 52590702668](https://github.com/bloopdex/wardreeve/actions/runs/52590702668). The origin of the files can be checked with `gh attestation verify` |
| 1.0.0-beta.1 | 2026-12-29 | First release, on the private repository | All tests on Linux, Windows and macOS, Keycloak, the conformance suite (240 passed, 16 for review, 12 skipped, 4 warnings), Compose and Kubernetes; then downloaded and tried on four systems, and the image: [run 52538162080](https://github.com/bloopdex/wardreeve/actions/runs/52538162080) |
