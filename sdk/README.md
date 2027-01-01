# Client libraries

| Language | Where | Needs | Status |
|---|---|---|---|
| Go | [`client/`](../client) | Go 1.27 | Beta |
| TypeScript, JavaScript | [`sdk/typescript`](typescript) | Node.js 22, or another runtime with `fetch` and Web Crypto | Beta |
| Python | [`sdk/python`](python) | Python 3.10 | Beta |
| Java, Kotlin | [`sdk/java`](java) | Java 17 | Beta |

## Installing

```sh
go get github.com/bloopdex/wardreeve/client@v1.0.0-beta.4             # Go
pip install wardreeve-client==1.0.0b4                                 # Python, from PyPI; with FastAPI: "wardreeve-client[fastapi]==1.0.0b4"
npm install https://github.com/bloopdex/wardreeve/releases/download/v1.0.0-beta.4/wardreeve-client-1.0.0-beta.4.tgz   # TypeScript, JavaScript: not in npm yet
```

Java and Kotlin, from Maven Central:

```xml
<dependency>
  <groupId>io.github.bloopdex</groupId>
  <artifactId>wardreeve-client</artifactId>
  <version>1.0.0-beta.4</version>
</dependency>
```

Python writes `1.0.0b4` for `1.0.0-beta.4`. Every file is also attached to the [release](https://github.com/bloopdex/wardreeve/releases), with checksums and a signed statement of origin; the
registries got the same files ([how](../docs/adr/036-libraries-in-registries.md)). For machines without the registries: `pip install FILE.whl`, and
`mvn install:install-file -Dfile=wardreeve-client-1.0.0-beta.4.jar`.

Take the version of your server. Each version of the libraries is tested with the server of the same version; within 1.x a newer server answers an older
library ([what may change](../docs/api/README.md#compatibility)). During the beta, read the [changelog](../CHANGELOG.md) before you update.

In other languages use an OpenID Connect library for sign-in, and [plain HTTP](../docs/integrations/README.md#without-a-library) for decisions.

## First question

[Getting started](../docs/getting-started/README.md#ask-the-first-question) shows a whole program in each language, and
[integrations](../docs/integrations/README.md) what belongs into an application.

## What they do

| Task | Go | TypeScript | Python | Java |
|---|---|---|---|---|
| Decide one question | `Check` | `check` | `check` | `check` |
| Decide several from one state | `CheckAll` | `checkAll` | `check_all` | `checkAll` |
| Which objects may somebody act on? | `ListObjects` | `listObjects` | `list_objects` | `listObjects` |
| Change relationships | `Write`, `Forget` | `write`, `forget` | `write`, `forget` | `write`, `forget` |
| Say what objects are called | `Name` | `name` | `name` | `name` |
| Any other request | `Do` | `do` | `do` | `call` |
| Check an access token | `Verify` | `verify` | `verify` | `verify` |
| Sign a person in | `Begin`, `Finish` | `begin`, `finish` | `begin`, `finish` | `begin`, `finish` |
| Sign out | `SignOutURL`, `SignedOut` | `signOutURL`, `signedOut` | `sign_out_url`, `signed_out` | `signOutUrl`, `signedOut` |
| Sign a person in on [your own pages](../docs/authentication/own-pages.md) | `SignIn` | `signIn` | `sign_in` | `signIn` |
| Your own account pages | `Account` | `account` | `account` | `account` |
| Passkeys in the browser | – | `wardreeve-client/browser` | – | – |
| The hosted account page | `AccountURL` | `accountURL` | `account_url` | `accountUrl` |
| Say where to sign in, for [assistants and other clients](../docs/integrations/mcp.md) | `Describe` | `describe` | `describe` | `describe` |
| In a web framework | `Authenticate`, `Authorize` for `net/http` | the same for Express, Connect and `node:http` | `wardreeve_client.fastapi` | – |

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

| | Go | TypeScript | Python | Java |
|---|---|---|---|---|
| Longest time for one request, 10 s | `HTTP` | `timeout` | `timeout` | `withTimeout` |
| Tries for what is safe to repeat, 3 | `Attempts` | `attempts` | `attempts` | `withAttempts` |
| Giving up earlier | `context.Context` | an `AbortSignal` as last parameter | – (the timeout) | interrupt the thread |
| ID of the request you are answering, for the server's log | `RequestID` | `requestID` | `request_id` | `withRequestId` |
| Hearing of every request, for logs, metrics and traces | `Observe` | `observe` | `observe` | `withObserver` |
| Agent beside the application | `Agent` | `agent` | `agent` | `withAgent` |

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

[`internal/contract`](../internal/contract/contract.go) is a stand-in for the server with about 80 cases:
forged, expired and misused tokens, sign-ins that do not fit together, busy and broken servers. Every
library must pass all of them:

```sh
go test ./client
go run ./sdk/contract sdk/typescript npm test
go run ./sdk/contract sdk/python python -m unittest discover tests
go run ./sdk/contract sdk/java mvn test
```

`go test ./cmd/wardreeve -run TestExamples` runs the examples against a real server. Name the programs with
`WARDREEVE_TEST_NODE`, `WARDREEVE_TEST_PYTHON` and `WARDREEVE_TEST_JAVA`; what is not named is skipped.
