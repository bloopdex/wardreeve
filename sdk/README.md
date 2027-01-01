# Client libraries

| Language | Where | Needs | Status |
|---|---|---|---|
| Go | [`client/`](../client) | Go 1.27 | Beta |
| TypeScript, JavaScript | [`sdk/typescript`](typescript) | Node.js 22, or another runtime with `fetch` and Web Crypto | Beta |
| Python | [`sdk/python`](python) | Python 3.10 | Beta |
| Java, Kotlin | [`sdk/java`](java) | Java 17 | Beta |
| C# | [`sdk/dotnet`](dotnet) | .NET 10 | Beta, new in 1.0.0-beta.5 |
| PHP | [`sdk/php`](php) | PHP 8.3 | Beta, new in 1.0.0-beta.5 |

## Installing

```sh
go get github.com/bloopdex/wardreeve/client@v1.0.0-beta.5             # Go
pip install wardreeve-client==1.0.0b5                                 # Python, from PyPI; with FastAPI: "wardreeve-client[fastapi]==1.0.0b5"
npm install https://github.com/bloopdex/wardreeve/releases/download/v1.0.0-beta.5/wardreeve-client-1.0.0-beta.5.tgz   # TypeScript, JavaScript: not in npm yet
```

Java and Kotlin, from Maven Central:

```xml
<dependency>
  <groupId>io.github.bloopdex</groupId>
  <artifactId>wardreeve-client</artifactId>
  <version>1.0.0-beta.5</version>
</dependency>
```

C# and PHP are in no registry yet. They are files of the [release](https://github.com/bloopdex/wardreeve/releases): [C#](dotnet/README.md), [PHP](php/README.md).

Python writes `1.0.0b5` for `1.0.0-beta.5`. The files of the other libraries are also attached to the [release](https://github.com/bloopdex/wardreeve/releases), with checksums and a signed statement of origin; the
registries got the same files ([how](../docs/adr/036-libraries-in-registries.md)). For machines without the registries: `pip install FILE.whl`, and
`mvn install:install-file -Dfile=wardreeve-client-1.0.0-beta.5.jar`.

Take the version of your server. Each version of the libraries is tested with the server of the same version; within 1.x a newer server answers an older
library ([what may change](../docs/api/README.md#compatibility)). During the beta, read the [changelog](../CHANGELOG.md) before you update.

In other languages use an OpenID Connect library for sign-in, and [plain HTTP](../docs/integrations/README.md#without-a-library) for decisions.

## First question

[Getting started](../docs/getting-started/README.md#ask-the-first-question) shows a whole program in each language, and
[integrations](../docs/integrations/README.md) what belongs into an application.

## What they do

| Task | Go | TypeScript | Python | Java | C# | PHP |
|---|---|---|---|---|---|---|
| Decide one question | `Check` | `check` | `check` | `check` | `CheckAsync` | `check` |
| Decide several from one state | `CheckAll` | `checkAll` | `check_all` | `checkAll` | `CheckAllAsync` | `checkAll` |
| Which objects may somebody act on? | `ListObjects` | `listObjects` | `list_objects` | `listObjects` | `ListObjectsAsync` | `listObjects` |
| Is this object among them? | `Objects.Allows` | `allows` | `Objects.allows` | `Objects.allows` | `Objects.Allows` | `Objects::allows` |
| Change relationships | `Write`, `Forget` | `write`, `forget` | `write`, `forget` | `write`, `forget` | `WriteAsync`, `ForgetAsync` | `write`, `forget` |
| Say what objects are called | `Name` | `name` | `name` | `name` | `NameAsync` | `name` |
| Any other request, such as users, roles, providers and sessions | `Do` | `do` | `do` | `call` | `CallAsync` | `call` |
| Check an access token | `Verify` | `verify` | `verify` | `verify` | `VerifyAsync` | `verify` |
| Check a message of a [webhook](../docs/api/webhooks.md#check-the-signature) | `Webhook` | `webhook` | `webhook` | `Webhook.read` | `WebhookEvent.Read` | `Webhook::read` |
| Sign a person in | `Begin`, `Finish` | `begin`, `finish` | `begin`, `finish` | `begin`, `finish` | `Begin`, `FinishAsync` | `begin`, `finish` |
| Renew, exchange and get tokens | `Grant` | `grant` | `grant` | `grant` | `GrantAsync` | `grant` |
| Sign out | `SignOutURL`, `SignedOut` | `signOutURL`, `signedOut` | `sign_out_url`, `signed_out` | `signOutUrl`, `signedOut` | `SignOutUrl`, `SignedOutAsync` | `signOutUrl`, `signedOut` |
| Sign a person in on [your own pages](../docs/authentication/own-pages.md), with every factor | `SignIn` | `signIn` | `sign_in` | `signIn` | `SignIn` | `signIn` |
| Your own account pages: passkeys, factors, sessions | `Account` | `account` | `account` | `account` | `Account` | `account` |
| Passkeys in the browser | – | `wardreeve-client/browser`, for pages of any language | – | – | – | – |
| The hosted account page | `AccountURL` | `accountURL` | `account_url` | `accountUrl` | `AccountUrl` | `accountUrl` |
| Say where to sign in, for [assistants and other clients](../docs/integrations/mcp.md) | `Describe` | `describe` | `describe` | `describe` | `Describe` | `describe` |
| [In a web framework](../docs/integrations/frameworks.md) | `net/http` | Express, Connect, `node:http`; `admit` for others | FastAPI, Flask, Django; `bearer` for others | `Bearer`, for any | ASP.NET Core | Laravel, Symfony |

What is not in a library, and why: `Do` answers with the page that you ask for (`limit`, `cursor`) and does not collect all of them; conditional changes with [`If-Match`](../docs/api/README.md) go by plain HTTP.

## What you can rely on

- **An error is never a permit.** If the server cannot be reached, answers nonsense or answers too few
  questions, you get an error. Treat it as a refusal.
- **Retries.** Requests that are safe to repeat are tried three times when the server is busy or away,
  with growing, random pauses. `POST` and `PATCH` through `Do` are never repeated.
- **Tokens.** The library fetches, keeps and renews its own access token, and tries once more if the
  server says that it has ended early. `verify` accepts only signed tokens of type `at+jwt` from your
  issuer for your audience; it cannot know about a session that ended in the last minutes, but
  `check` can.
- **Obligations.** Name the kinds that you carry out in `supports`. A permit with an obligation that you
  did not name is turned into a refusal by the server.
- **An agent** beside the application answers `check` faster and bridges short outages: set `agent`. Its answers can be older than the
  server's ([what it guarantees](../docs/deployment/agent.md#what-it-can-and-cannot-guarantee)).
- **When renewing fails.** Only the error `invalid_grant` means that the session is over. With any other, such as `server_error` or no answer, keep the refresh token and try
  again later: signing people out because the server restarted is a mistake that is easily made.
- Addresses must use `https`, except on the same machine.

## Options

| | Go | TypeScript | Python | Java | C# | PHP |
|---|---|---|---|---|---|---|
| Longest time for one request, 10 s | `HTTP` | `timeout` | `timeout` | `withTimeout` | `Timeout` | `timeout` |
| Tries for what is safe to repeat, 3 | `Attempts` | `attempts` | `attempts` | `withAttempts` | `Attempts` | `attempts` |
| Giving up earlier | `context.Context` | an `AbortSignal` as last parameter | – (the timeout) | interrupt the thread | a `CancellationToken` | – (the timeout) |
| ID of the request you are answering, for the server's log | `RequestID` | `requestID` | `request_id` | `withRequestId` | `RequestId` | `requestId` |
| Hearing of every request, for logs, metrics and traces | `Observe` | `observe` | `observe` | `withObserver` | `Observe` | `observe` |
| Agent beside the application | `Agent` | `agent` | `agent` | `withAgent` | `Agent` | `agent` |
| What outlives a request: keys and the library's own token | in memory | in memory | in memory | in memory | in memory | `cache`, [needed](php/README.md) |

Errors carry the server's request ID. What an observer hears holds no token and no body.

## The example applications

Each `example` directory holds the same small application: sign-in, sign-out from both sides, documents that belong to people, a filtered list, and an
API for programs. It expects an application `docs` whose model has a type `document` with the relation `owner` and the action `read`, as
`wardreeve init docs` makes it. The examples read:

| Variable | |
|---|---|
| `WARDREEVE_ISSUER` | Address of the tenant, such as `https://id.example.com/t/acme` |
| `WARDREEVE_CLIENT_ID`, `WARDREEVE_CLIENT_SECRET` | The client |
| `WARDREEVE_AUDIENCE` | The audience of the application, as in its settings |
| `APP_ADDRESS` | Where the example listens, such as `http://localhost:8081`. Register `/callback` as redirect address, `/` as address after signing out, and `/signed-out` for back-channel logout |

## Tests

[`internal/contract`](../internal/contract/contract.go) is a stand-in for the server with 96 cases:
forged, expired and misused tokens, sign-ins that do not fit together, busy and broken servers, false webhooks. Every
library must pass all of them:

```sh
go test ./client
go run ./sdk/contract sdk/typescript npm test
go run ./sdk/contract sdk/python python -m unittest discover tests
go run ./sdk/contract sdk/java mvn test
go run ./sdk/contract sdk/dotnet dotnet run --project test
go run ./sdk/contract sdk/php php vendor/bin/phpunit
```

`go test ./cmd/wardreeve -run TestExamples` runs the examples against a real server. Name the programs with
`WARDREEVE_TEST_NODE`, `WARDREEVE_TEST_PYTHON`, `WARDREEVE_TEST_JAVA`, `WARDREEVE_TEST_DOTNET` and `WARDREEVE_TEST_PHP`; what is not named is skipped.
