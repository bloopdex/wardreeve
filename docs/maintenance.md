# Maintenance

| When | What |
|---|---|
| Every change | The pipeline: format, `vet`, `staticcheck`, `govulncheck`, all tests with the race detector, libraries, Compose |
| Weekly | The rest of the pipeline; dependency updates by Dependabot |
| Before each release | A release candidate: *Actions*, *release*, *Run workflow* with the version. It does everything except publish |
| Each year | The standards in [compatibility](compatibility.md): new revisions, new advice, withdrawn algorithms. The list of common passwords |

## Dependencies

Fourteen direct Go modules, three only for tests; the libraries for TypeScript, Python and Java have one or two each; no npm packages in the
product. Before taking a new one: does the standard library do it; who maintains it; what may it reach? Look first at `go-jose`, `go-webauthn`,
`cedar-go`, `crewjam/saml`, `go-ldap` and `pgx`: a defect there is a defect here. After an update of `cedar-go`, `FuzzCompile` runs longer and the
comparison with the naive evaluator decides.

## Releasing

1. Choose the version by [semantic versioning](https://semver.org/) ([ADR-025](adr/025-beta-until-examined.md)).
2. Change it in `sdk/typescript/package.json`, `sdk/python/pyproject.toml`, `sdk/java/pom.xml`, `deploy/*.yaml`, and give the changelog a section.
   `scripts/check-version.sh VERSION` finds what is missing.
3. Run a release candidate. Then tag: `git tag -s vVERSION && git push origin vVERSION`.
4. The pipeline checks again, builds for six systems, writes checksums, an SBOM and a statement of origin, publishes, downloads what it published and
   tries it on three systems.
5. Write a record in [`docs/project`](project/HANDOFF.md).

A published version is never changed. A bad one gets a successor and a note.

## A reported defect in security

1. Answer within 7 days. Reproduce it in a test on a private branch.
2. Look for the same mistake elsewhere: other routes, the agent, the libraries, the bridge.
3. Fix, release, publish an advisory with what was affected, since when, and what to do. Name who found it, if they want.
4. Update the [threat model](security/threat-model.md) with the test.

## Changing stored data

Migrations are in `internal/db/migrations`, numbered, never changed after a release, and only add within a major version. `TestTenantInEveryKey`,
`TestRowSecurity` and `TestEveryTableIsAccountedFor` check new tables. `TestUpgrade` updates a database of every
earlier release: after a release, add its version to `.github/setup-test-tools.sh`.
