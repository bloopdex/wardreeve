# Handoff

For whoever continues: where the project stands, what is proven and by what, what is not, and where to begin.

## State

| | |
|---|---|
| Version | 1.0.0-beta.1 |
| Class | **Beta, for evaluation.** Complete against its requirements; nobody outside the project has examined it |
| Repository | `github.com/bloopdex/wardreeve`, private until a name is cleared |
| Releases | [Record](#release-record) |
| Size | 26,000 lines of Go and 13,000 of tests; 3,000 lines of console and client libraries; one migration |

It is not 4.0.0, which the mandate allowed "if the architecture and evolution justify it". The capabilities of all four groups are built, but a version
number states maturity towards users, and there are none yet ([ADR-025](../adr/025-beta-until-examined.md), [roadmap](roadmap.md)).

## What there is

| Question of the mandate | Answer |
|---|---|
| Capabilities | [README](../../README.md), [changelog](../../CHANGELOG.md); each requirement with its state in [requirements](../requirements.md#state) |
| Standards, providers, engines, integrations | [Compatibility matrix](../compatibility.md): what is supported, on what evidence |
| Authorization models | RBAC, ReBAC, ABAC, PBAC, ACL, contextual, delegation, time-bound; one [decision procedure](../authorization-model.md) |
| Policy engines | Cedar only, and why: [ADR-005](../adr/005-cedar-policy-engine.md), [ADR-024](../adr/024-one-engine-open-edges.md) |
| Ways to run it | Binary, container, Compose, Kubernetes, several servers, agents: [deployment](../deployment.md) |
| Libraries | Go, TypeScript, Python, Java: [sdk](../../sdk/README.md) |
| Security | [Architecture](../security.md), [threat model](../threat-model.md), each threat with its test |
| Conformance | [240 of the OpenID Foundation's tests passed, none failed; Keycloak in four roles](../conformance.md) |
| Tests | [Testing](../testing.md): what runs, against what, what is not covered |
| Performance | [Measured](../performance.md): 1000 checks per second, 95 % within 6 ms, on one machine |
| Decisions | [26 records](../adr/INDEX.md) |
| Promises between versions | [Extending](../extending.md), [ADR-026](../adr/026-exact-schema-version.md). There is no earlier version to migrate from |
| Limits and risks | [Limitations](../limitations.md), [risk register](risk-register.md) |
| What an operator must do | [Operations](../operations.md): checklist, backup, alarms, keys |

## What blocks a public 1.0.0

Only the owner can remove these. Everything that could be done without them has been.

1. **A name.** "Wardreeve" is used by many products in security. Until one is cleared, the repository stays private and the libraries stay out of npm,
   PyPI, Maven Central and the public Go proxy.
2. **An examination of security by somebody else.** None has taken place. It costs money or needs a volunteer. Scope: sign-in, OAuth endpoints, tenant
   isolation, the decision procedure, the agent's signed copies, the SAML bridge.
3. **A first application** that depends on it for a month.
4. Accounts and devices to try Entra ID, Okta, Google, GitHub, Active Directory, hardware keys and phones.

## Where to begin

1. [Architecture](../architecture.md), then the package comments of `internal/authz`, `internal/oauth`, `internal/authn`, `internal/db`.
2. [Contributing](../../CONTRIBUTING.md) for the tools; `go test ./...` with a PostgreSQL 18 address in `WARDREEVE_TEST_DATABASE_URL`.
3. Rules that must not be broken: [contributing](../../CONTRIBUTING.md) and the principles in [security](../security.md#principles).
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
| 1.0.0-beta.1 | 2026-12-29 | First release, on the private repository | All tests on Linux, Windows and macOS, Keycloak, the conformance suite (240 passed, 16 for review, 12 skipped, 4 warnings), Compose and Kubernetes; then downloaded and tried on four systems, and the image: [run 52538162080](https://github.com/bloopdex/wardreeve/actions/runs/52538162080) |
