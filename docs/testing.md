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
| `WARDREEVE_TEST_REQUIRE_LDAP`, `_BROWSER`, `_SDKS`, `_PG_DUMP` | Fail instead of skip. `pg_dump` and `pg_restore` of PostgreSQL 18 in the `PATH` are for `TestBackupAndRestore` |
| `WARDREEVE_TEST_SHOTS` | A directory for a picture of every page that `TestConsole` checks, light and dark |
| `WARDREEVE_TEST_KEYCLOAK` | A directory with Keycloak, for `TestKeycloak` |
| `WARDREEVE_TEST_MCP` | A directory where the npm package `@modelcontextprotocol/client` is installed, for `TestMCPClient` |
| `WARDREEVE_TEST_OAUTH2_PROXY` | The program [oauth2-proxy](https://github.com/oauth2-proxy/oauth2-proxy), for `TestSignInProxy` |
| `WARDREEVE_TEST_CONFORMANCE` | The address of the OpenID conformance suite, for `TestConformance` ([how](security/conformance.md)) |
| `WARDREEVE_TEST_STRANGE` | How many rounds `TestStrangeInput` makes, with other values each time. 6 unless set, always the same |
| `WARDREEVE_TEST_LOAD` | `TestLoad`, about ten minutes ([performance](performance.md)). `WARDREEVE_TEST_LOAD_CHECKS` is how many checks a second, 1000 unless set |
| `WARDREEVE_TEST_FAILOVER` | `TestFailover`, about three minutes ([reliability](reliability.md)). Needs the programs of a PostgreSQL 18 server in the `PATH`, and for one of its cases Linux with `sudo iptables`. Also `TestPointInTime`: a table is destroyed and the database brought back to the moment before |
| `WARDREEVE_TEST_PATRONI` | `TestPatroni`: a directory with the programs `patroni` and `etcd` ([how the pipeline gets them](../.github/workflows/ci.yml)) |

## What is tested how

| Kind | How | Examples |
|---|---|---|
| Whole product | The server on a real port with a real database, used through the command line, pages, a browser and other people's clients | `TestCommandLine`, `TestSignInPages`, `TestConsole`, `TestExamples` |
| Against others | Conformance suite; Keycloak in both directions; the official client of MCP; token libraries of three languages; a foreign LDAP server | `TestConformance`, `TestKeycloak`, `TestMCPClient`, `TestLDAP` |
| Everything against a second tenant | Each route is called with the rights and the IDs of another tenant; a route without this fails the build | `TestTwoTenants`, `TestEveryRouteHasAPermission` |
| Random policies | The same questions to a list, an agent and a check; none may say something else | `TestListsKeepToPolicies` |
| Against a naive twin | Random worlds, decided by the engine and by a simple evaluator written separately; the same for lists and agents | `TestEngineAgreesWithReference`, `TestDatabaseAgreesWithReference`, `TestReplicaFollows` |
| At the same time | Every one-time credential is used in parallel; guesses, approvals, owners and duties race | `TestParallelRedemption`, `TestLinksWorkOnceInParallel`, `TestSeparationOfDutiesUnderConcurrency` |
| When something breaks | Broken policies, limits, agent without server, damaged bundles, restore; a database that is lost, slow, silent, or replaced by its standby; an update killed in the middle | `TestLimitsAndFailuresRefuse`, `TestAgent`, `TestRestored`, `TestSlowDatabase`, `TestFailover`, `TestPatroni`, `TestUpgrade` |
| The database dies at the worst moment | The connection is closed before every single query of a decision, a list, a change, a sign-in and a request for tokens, one after the other. Whoever gets an answer gets the right one; nobody is further than they were told; no guess stays uncounted; what failed can be done again | `TestEveryQueryMayBeTheLast`, `TestEveryQueryOfASignInMayBeTheLast`, `TestEveryQueryForTokensMayBeTheLast` |
| Long random lives | Requests for access are asked for, approved, used and ended in random order while people are suspended and lose rights; after each of 1200 steps every state, role and decision is compared with a simple model kept beside it | `TestRequestsFollowTheRules` |
| Long random sign-ins | People sign in, applications get codes and tokens, use them twice, refresh, exchange and give them back, people sign out, are suspended and come back, clients are switched off; after each of 750 steps every token that was ever given is asked about and compared with a simple model | `TestTokensFollowTheRules` |
| When nothing was said | Everything that can be missing from a question is left out once: the answer must be no. The policy that every new application starts with is tried with strangers | `TestWhatIsMissingRefuses`, `TestStarterLetsNoStrangerIn` |
| Too much of one tenant | One tenant asks without end while another works | `TestNoisyTenant`, `TestOneTenantLeavesRoom` |
| Whatever a caller can send | Every route of the OpenAPI document is called with values that nobody expects; each answer has to say what is wrong | `TestStrangeInput` |
| Foreign input | Fuzzing of policies, notation, agents' bundles, addresses, password hashes, SCIM, backups | `FuzzCompile`, `FuzzReplica`, `FuzzCheckURL`, `FuzzSCIM`, `FuzzOpenFile` |
| The source itself | Every query names the tenant; every table has it in its keys; every table is in the export or named as left out | `TestEveryQueryNamesTheTenant`, `TestTenantInEveryKey`, `TestEveryTableIsAccountedFor` |
| The console | A real browser goes through the main tasks and through what goes wrong: slow and failing answers, ended sessions, missing rights, two people at once. axe-core checks every page for WCAG 2.2 AA in light and dark, and many also on a phone and a tablet. `TestConsoleWizards` makes a role, a provider and a webhook step by step, and every page is searched for internal IDs. Its types are made from `openapi.json`, and its built files must equal the source | `TestConsole`, `TestConsoleTrouble`, `npm run check` in `console` |
| The command line | Used as in a script, with its exit codes and JSON; wrong use of every command; completion in real shells | `TestManageFromScripts`, `TestWrongUse`, `TestCompletion` |
| The logs | The log of each test with a server is searched for passwords, tokens and codes | `TestSignInPages` |
| Deployment | Each Compose file from nothing: development, one server with backup and restore, several services with an agent; Kubernetes with two servers; a scan of the image for known vulnerabilities | `scripts/development-test.sh`, `scripts/compose-test.sh`, `scripts/multi-service-test.sh`, `scripts/kubernetes-test.sh` |
| Documents | The references are made from the program; named tests, files, headings and commands with their options must exist; quoted code must be in the file it names, which is compiled and run elsewhere; the example must work | `TestDocuments` |

Tests with a race detector run on Linux for every change; Windows, macOS, conformance, Keycloak, Kubernetes, failover, load and longer fuzzing weekly and before each
release.

## Fuzzing

In three sizes: the known inputs in every run; three minutes per parser before a release, and half an hour weekly; and a
**day per parser** on the first of each month and by hand ([workflow](../.github/workflows/fuzz.yml)). A day is five machines for almost five hours each, because a job may last six hours at
most. What they find interesting is kept for the next time. A crash fails the run, and its input becomes a test in the repository.

## A real application

[Fieldnote](testing/local-full-stack-environment.md) uses Wardreeve only as others would: through published files, the TypeScript library and a browser. Its own tests sign in, register, use passkeys
of a virtual authenticator, and compare what nine accounts can do with what the policy says. Every page about accounts is Fieldnote's own, and its last browser test fails if anybody was led away from it.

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
