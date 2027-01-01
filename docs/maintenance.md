# Maintenance

| When | What |
|---|---|
| Every change | The pipeline: format, `vet`, `staticcheck`, `govulncheck`, all tests with the race detector, libraries, Compose |
| Weekly | The rest of the pipeline; dependency updates by Dependabot |
| Before each release | A release candidate: *Actions*, *release*, *Run workflow* with the version. It does everything except publish |
| Monthly | A day of fuzzing for each parser (`fuzz.yml`) |
| Each year | The standards in [compatibility](compatibility.md): new revisions, new advice, withdrawn algorithms. The list of common passwords |

## Dependencies

Fourteen direct Go modules, three only for tests; the libraries for other languages have one or two each, and more for their tests; no npm packages in the
product. Before taking a new one: does the standard library do it; who maintains it; what may it reach? Look first at `go-jose`, `go-webauthn`,
`cedar-go`, `crewjam/saml`, `go-ldap` and `pgx`: a defect there is a defect here. After an update of `cedar-go`, `FuzzCompile` runs longer and the
comparison with the naive evaluator decides.

## Releasing

1. Choose the version by [semantic versioning](https://semver.org/) ([ADR-025](adr/025-beta-until-examined.md)).
2. Change it in `sdk/typescript/package.json`, `sdk/python/pyproject.toml`, `sdk/java/pom.xml`, `sdk/dotnet/Directory.Build.props`, `sdk/php/composer.json`, `deploy/*.yaml`, and give the changelog a section.
   Build the console anew (`npm run build` in `console/`), because its guides name the version, and run `composer update --lock` in `sdk/php`. `scripts/check-version.sh VERSION` finds what is missing.
3. Run a release candidate. Then tag: `git tag -s vVERSION && git push origin vVERSION`.
4. The pipeline checks again, builds for six systems, writes checksums, an SBOM and a statement of origin, publishes, downloads what it published and
   tries it on three systems.
5. The libraries: *Actions*, *publish*, *Run workflow* with the version ([how it is guarded](adr/036-libraries-in-registries.md)). It takes the files of the release, sends them to PyPI and
   Maven Central, and installs them from there on a new machine. It needs the environments `pypi` (a trusted publisher at PyPI: this repository, `publish.yml`, environment `pypi`) and
   `maven-central` with the secrets `CENTRAL_USERNAME`, `CENTRAL_PASSWORD` (a user token from central.sonatype.com), `GPG_KEY` and `GPG_PASSPHRASE`. The key
   ends on 2029-12-29; the owner has it, and its public half is at keyserver.ubuntu.com.
6. Write a record in [`docs/project`](project/HANDOFF.md).

A published version is never changed. A bad one gets a successor and a note.

## A reported defect in security

Seven steps with their times, and what a rehearsal showed: [incident response](security/incident-response.md).

## Changing stored data

Migrations are in `internal/db/migrations`, numbered, never changed after a release, and only add within a major version. `TestTenantInEveryKey`,
`TestRowSecurity` and `TestEveryTableIsAccountedFor` check new tables. `TestUpgrade` updates a database of every
earlier release: after a release, add its version to `.github/setup-test-tools.sh`.
