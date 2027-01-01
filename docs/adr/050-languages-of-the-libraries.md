# ADR-050: Six languages, written by hand, held together by one set of tests

- Status: **Accepted.**
- Date: 2026-12-31

**Context.** There were libraries for Go, TypeScript, Python and Java, and adapters for three web frameworks. The rest of the world was told to use plain HTTP. What goes wrong there is always the same: an error that becomes a permit, a token of the wrong kind that is accepted, a refusal that could have been a step-up.

**Requirements.** The same security in each language. Few dependencies. One person must be able to keep all of them correct.

**Alternatives.**

| Option | For | Against |
|---|---|---|
| Generate every library from the OpenAPI description | Many languages at once, every operation typed | Generators know nothing of token types, key rotation, refusals and retries, which is the part that people get wrong |
| Write by hand where many people are, test with the same cases | Small, and reads like the language | Each language is work for good |
| Only standards, no libraries | No work | Sign-in works with standard libraries; decisions, step-up and pages of one's own do not |

**Evaluation criteria.** How many developers use the language and its frameworks; whether standard OpenID Connect libraries leave a gap; whether it can be tested here, without containers; how releases reach people.

**Evidence.** [Stack Overflow 2026](https://survey.stackoverflow.co/2026/technology/data/languages.md): C# 27.1 %, PHP 17.7 %, Rust 18.0 %, Kotlin 10.8 % (served by Java), Swift 5.9 %, Ruby 5.8 %, Elixir 2.6 %. ASP.NET Core is the third web framework (19.9 %), Laravel has 7.6 %, Axum for Rust 3.6 %. The [evaluation of each](../product-evolution/SDK-AND-INTEGRATION-ROADMAP.md).

**Decision.** C# and PHP join. A language is supported when it passes the [shared cases](../../internal/contract/contract.go), its example runs against a real server in every run of the pipeline, and its frameworks answer the [same requests in the same way](../integrations/frameworks.md#what-all-of-them-answer). An adapter exists where a framework
has a place of its own for it (a policy in ASP.NET Core, a voter in Symfony, a dependency in FastAPI); elsewhere the library has one call that returns who it is or throws the answer, and the guide shows the few lines around it.

**Consequences.** A new capability has to be written six times; it is written into the shared cases first. Everything else in the API is reached by one general call without types.

**Compatibility.** Nothing changes in the four libraries that exist. .NET 10 and PHP 8.3 are the oldest versions.

**Security.** Tokens are checked by the maintained library of each language (`Microsoft.IdentityModel.JsonWebTokens`, `firebase/php-jwt`), never by code of our own. PHP keeps keys in a cache that others may be able to write to; its page says so.

**Reconsider when** somebody who uses Ruby or Rust asks, or when keeping six in step delays a security correction.
