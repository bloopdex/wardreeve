# Testing

```sh
WARDREEVE_TEST_DATABASE_URL='postgres://postgres:secret@localhost:5432/postgres?sslmode=disable' go test ./...
```

The user of that address must be a superuser, because each test gets a database of its own. No database: the tests that need one are
skipped, unless `WARDREEVE_TEST_REQUIRE_POSTGRES` is set, as in the pipeline.

| Variable | Adds |
|---|---|
| `WARDREEVE_TEST_BROWSER` | A path to Chrome or Edge, for `TestConsole`. Found by itself where possible |
| `WARDREEVE_TEST_AXE`, `WARDREEVE_TEST_LDAP_JAR` | Files that `.github/setup-test-tools.sh` fetches: the accessibility checker, and the LDAP server |
| `WARDREEVE_TEST_NODE`, `WARDREEVE_TEST_PYTHON`, `WARDREEVE_TEST_JAVA` | The examples in these languages, for `TestExamples` |
| `WARDREEVE_TEST_REQUIRE_LDAP`, `_BROWSER`, `_SDKS` | Fail instead of skip |
| `WARDREEVE_TEST_KEYCLOAK` | A directory with Keycloak, for `TestKeycloak` |
| `WARDREEVE_TEST_CONFORMANCE` | The address of the OpenID conformance suite, for `TestConformance` ([how](conformance.md)) |
| `WARDREEVE_TEST_LOAD` | `TestLoad`, about ten minutes ([performance](performance.md)) |

## What is tested how

| Kind | How | Examples |
|---|---|---|
| Whole product | The server on a real port with a real database, used through the command line, pages, a browser and other people's clients | `TestCommandLine`, `TestSignInPages`, `TestConsole`, `TestExamples` |
| Against others | Conformance suite; Keycloak in both directions; token libraries of three languages; a foreign LDAP server | `TestConformance`, `TestKeycloak`, `TestLDAP` |
| Everything against a second tenant | Each route is called with the rights and the IDs of another tenant; a route without this fails the build | `TestTwoTenants`, `TestEveryRouteHasAPermission` |
| Against a naive twin | Random worlds, decided by the engine and by a simple evaluator written separately; the same for lists and agents | `TestEngineAgreesWithReference`, `TestDatabaseAgreesWithReference`, `TestReplicaFollows` |
| At the same time | Every one-time credential is used in parallel; guesses, approvals, owners and duties race | `TestParallelRedemption`, `TestLinksWorkOnceInParallel`, `TestSeparationOfDutiesUnderConcurrency` |
| When something breaks | Broken policies, limits, lost database, agent without server, damaged bundles, restore | `TestLimitsAndFailuresRefuse`, `TestAgent`, `TestRestored` |
| Foreign input | Fuzzing of policies, notation, agents' bundles, addresses, password hashes | `FuzzCompile`, `FuzzReplica`, `FuzzCheckURL` |
| The source itself | Every query names the tenant; every table has it in its keys; every table is in the export or named as left out | `TestEveryQueryNamesTheTenant`, `TestTenantInEveryKey`, `TestEveryTableIsAccountedFor` |
| The logs | The log of each test with a server is searched for passwords, tokens and codes | `TestSignInPages` |
| Deployment | Compose from nothing with backup and restore; Kubernetes with two servers | `scripts/compose-test.sh`, `scripts/kubernetes-test.sh` |
| Documents | The references are made from the program; named tests, files and headings must exist; the example must work | `TestDocuments` |

Tests with a race detector run on Linux for every change; Windows, macOS, conformance, Keycloak, Kubernetes and longer fuzzing weekly and before each
release.

## Do the tests notice?

Before the beta, guards in the code were switched off one at a time (comparisons turned around, conditions made constant, refusals removed) and the
tests run. Where nothing failed, a test was added, or the reason written down why the change makes no difference. This found missing tests for
rules about callers, applications, SCIM and requests, and led to `TestCallerRules`, `TestApplicationRules`, `TestSCIMRules`, `TestRequestRules`,
`TestReviewRules` and `TestFindings`. It covered `authz`, `authn`, `oauth`, `api`, `governance`, `ops`, `server`, `web` and `keys`.

## Rules

- No test is weakened to make a build pass. One that fails sometimes has a reason, and the reason is found.
- A defect gets a test that fails without the fix.
- PostgreSQL, LDAP, browsers and token libraries are the real ones. Stand-ins are used only for companies' services, and are written from the standard.
- What was not tested is said in the [limitations](limitations.md).
