# Libraries and integrations

What exists is in [client libraries](../../sdk/README.md) (which call does what in which language) and [frameworks](../integrations/frameworks.md). This page says what was weighed, and what comes next. The decision is [ADR-050](../adr/050-languages-of-the-libraries.md).

## Languages

Use: share of developers in the [survey of Stack Overflow, 2026](https://survey.stackoverflow.co/2026/technology/data/languages.md); frameworks from [the same](https://survey.stackoverflow.co/2026/technology/data/web-framework.md). "Tested" means: the shared cases, and an example application against a real server.

| Language | Use | Frameworks | Standard libraries for sign-in | Can be tested here | Registry | Outcome |
|---|---|---|---|---|---|---|
| Go, TypeScript, Python, Java | 16 to 62 % | Express, FastAPI, Spring Boot … | Good | Yes | npm needs an account of the owner | There since beta.2 |
| **C#** | 27.1 % | ASP.NET Core 19.9 % | Very good; nothing for decisions | Yes, Windows and Linux | NuGet: account of the owner | **Built**, not published |
| **PHP** | 17.7 % | Laravel 7.6 %, Symfony | Mixed: many people write token checks by hand | Yes | Packagist: account of the owner, and a repository of its own, because Packagist reads one library per repository | **Built**, not published |
| Kotlin | 10.8 % | Ktor, Spring Boot | Those of Java | Yes | Maven Central | The Java library; `Map` and records read naturally. A library of its own would only rename things |
| Rust | 18.0 % | Axum 3.6 % | `openidconnect` | Needs a toolchain that is not installed | crates.io | **Next, if somebody asks.** Much use, little of it in applications with sign-in; those can use `openidconnect` and one HTTP call |
| Swift, Dart | 5.9 % (Swift) | iOS, Flutter | AppAuth, and the system's own passkeys | No: needs Apple hardware, phones | – | Not now. A mobile application is a public client: it needs sign-in, which standards cover, and must not decide itself |
| Ruby | 5.8 % | Rails, Sinatra | `openid_connect`, OmniAuth | Possible | RubyGems | Not now: a small share, and work for good |
| Elixir | 2.6 % | Phoenix | `oidcc`, certified | Possible | Hex | Not now, for the same reason |

What would change the order: a person who runs Wardreeve and writes in one of these languages. Nobody runs it yet, so demand is a guess from surveys.

## Frameworks

| | State |
|---|---|
| `net/http`, Express, Connect, FastAPI | Before this work |
| Fastify, Hono, NestJS, Flask, Django, Starlette, Spring Boot, ASP.NET Core (minimal APIs, controllers), Laravel, Symfony | **New.** The same small API and the same requests in each, inside the framework |
| Next.js | **New**, as a function. Next.js itself does not run in the tests: it wants a build of a whole application |
| Chi, Gin, Echo | Take or wrap `net/http` middleware; described, not tried. An adapter would be a dependency for three lines |
| Fiber | Not on `net/http`; `Verify` and `Check` in a handler of its own. Not tried |
| Quarkus, Micronaut, Ktor, Remix, SvelteKit, Blazor | One general call (`Bearer`, `admit`, `ToPrincipal`); described, not tried |
| Rails, Sinatra | No library |

## The mandate's list of capabilities

| Capability | In all six | How |
|---|---|---|
| Setting up, with checks of what is wrong | Yes | Addresses without `https`, half a client and the like are errors at the start |
| Sign-in, sign-out, renewing, exchange | Yes | Contract cases for state, nonce, issuer, algorithm and time |
| Own pages, passkeys, second factors, account | Yes | `SignIn`, `Account` |
| Decisions, lists, relationships, explanations | Yes | `reason`, `message`, `required`, `obligations` of a decision. The full explanation (`explain`) through the general call, because it names other people's access |
| Users, groups, roles, sessions, providers | By the general call, untyped | They are administration: an application should rarely hold such rights. [OpenAPI](../openapi.json) generates types for those who want them |
| Checking tokens; asking the server about one | `verify`; introspection only by HTTP | `check` with the token asks the server anyway |
| Errors, tries, timeouts, giving up | Yes | An error is never a permit, an answer without a verdict is an error |
| Pages of lists, conditional changes | By hand | `cursor`; `If-Match` over plain HTTP |
| Checking webhooks | Yes, **new** | 17 shared cases |
| Watching | Yes | One hook per request, with everything a trace needs; no dependency on OpenTelemetry |
| Test helpers | No | A stand-in that says yes would reach production one day. `wardreeve` itself starts in a second with a database; `sdk/contract` serves the library's own tests |

## Distribution

| | Go | Python | Java | TypeScript | C# | PHP |
|---|---|---|---|---|---|---|
| Where | module proxy | PyPI | Maven Central | file of the release | file of the release, from the next one | file of the release, from the next one |
| Origin can be checked | checksum database | Trusted Publishing, GitHub's attestation | signature, attestation | attestation | attestation | attestation |
| Same bytes when built again | Yes | Yes | Yes | Yes | No: same content, other times in the archive | Yes |
| Known vulnerabilities, updates | `govulncheck`, Dependabot | Dependabot | Dependabot | `npm audit`, Dependabot | NuGet's audit fails the build, Dependabot | `composer audit`, Dependabot |
| Reads its code for mistakes | CodeQL, `staticcheck` | CodeQL (new), `mypy` | CodeQL (new) | CodeQL | CodeQL (new), analyzers | `phpstan` |

A version is never replaced, only followed. Within 1.x a newer server answers an older library.

## Waiting for the owner

1. An account at NuGet, with trusted publishing for `publish.yml`.
2. For Packagist: a repository `wardreeve-php` that gets a copy of `sdk/php` with each release, and an account.
3. An account at npm.
