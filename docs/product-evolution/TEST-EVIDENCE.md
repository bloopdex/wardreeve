# Test evidence

What was run on the branch `product-evolution`, against what, and what came out, as of 2027-01-01. How to run each: [testing](../testing.md). All of it was run by the authors. **A passed test is no examination by others.**

## On the final code

Commit `1ef75b1`; after it only one test and documents changed. Another commit is named where it was used.

| Kind | What | Against | Result |
|---|---|---|---|
| Unit, integration | `go test -p 1 ./...` on Windows | A real PostgreSQL 18 | Passed |
| Pipeline | `ci`, all parts: Linux with the race detector, Windows, macOS, container and Kubernetes, interoperability, recovery, load, fuzzing, CodeQL | GitHub's machines | Passed: [run](https://github.com/bloopdex/wardreeve/actions/runs/53060768006) but for one test, [explained below](#what-failed-on-the-way) |
| Libraries | The shared cases, and a real server: Go, TypeScript (108), Python (12), Java, C# (118), PHP (121 tests) | This server | Passed on `a0e1544`, and again in the pipeline |
| Frameworks | One small application each: Express, Fastify, Hono, NestJS, Next.js, FastAPI, Flask, Django, Starlette, Spring Boot, ASP.NET Core, Laravel, Symfony | The framework itself | Passed |
| Console | Types, 15 tests of its rules; every page in every language, two widths, with axe-core; the long dialogs also in Arabic and German | Chromium | Passed |
| Application | Fieldnote, unchanged, in a browser: 48 cases | This server, `a0e1544` | 48 of 48 |
| Update | `TestUpgrade`: from beta.1, beta.2, beta.3 and beta.4, old and new servers side by side, also killed in the middle | The published programs | Passed |
| API | Compared with beta.4: nothing removed, nothing newly required | `docs/openapi.json` of both | Passed |
| Analysis | `go vet`, `staticcheck`, `govulncheck`, `npm audit` | – | Nothing found |

## Security, and things that go wrong

| What | Result |
|---|---|
| 26,000 strange requests to every address of the API and the sign-in API, `TestStrangeInput` | No answer of 500 |
| Fuzzing of seven readers of outside input, in the pipeline | Nothing found |
| Each corrected gap has a test that was seen to fail without the correction | [Register](SECURITY-AND-RELIABILITY-REGISTER.md) |
| Failover, restore to a moment, a lost database | Passed, in the pipeline |
| GitHub Actions signs in without a secret | With GitHub itself: refused without the IDs in the subject, accepted with them |

## Amounts

On the pipeline's machine, with 50,000 people, 100,000 API tokens: reminders 28 ms, unused accounts 0.9 s, hourly cleaning 1.5 s. Before migration 15 the first two did not finish within 30 s. Checks: 1,329 a second. The rest is in [performance](../performance.md).

## What is proven by stand-ins only

| What | Stand-in | Missing |
|---|---|---|
| Entra ID, Okta, Google and GitHub as providers | Servers of our own that speak as their documents say; OpenID Connect and key instead of secret also with Keycloak 26.8.4 | Accounts |
| GitLab CI, Kubernetes and SPIFFE as proof of a program | Tokens made by the test | An instance of each |
| Passkeys | Chromium's own virtual authenticator | Phones, hardware keys |
| Mail, text messages | A server in the test | A provider |
| LDAP, SCIM | UnboundID's server; requests as the documents of Entra and Okta show them | Active Directory, real directories |

## Not tested

- The translations: no person who speaks one of the six languages has read them, and no screen reader has read Arabic aloud.
- NuGet, Packagist and npm: nothing of this was installed from there, because nothing was published there.
- Weeks of real operation, a full disk, an examination by others.

## What failed on the way

Kept here so that nobody thinks it was smooth. The pipeline was red on `062875c` and `a0e1544` in the three jobs that run all tests, each time only because documents linked to this page, which was not written yet.
The sample application failed at first when it ran from a folder whose name begins with a dot, which its web framework does not serve; from another folder it passed. Hourly work never finished with 50,000 people, which no earlier test had tried.
On `1ef75b1` one console test failed in the pipeline, once: it searched for "ad", and the random ID of a service account contained these letters. The test was at fault, and now searches for letters that no ID has.
