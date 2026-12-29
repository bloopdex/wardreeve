# Client libraries

| Language | Where | Needs | Status |
|---|---|---|---|
| Go | [`client/`](../client) | Go 1.27 | Beta |
| TypeScript, JavaScript | [`sdk/typescript`](typescript) | Node.js 22, or another runtime with `fetch` and Web Crypto | Beta |
| Python | [`sdk/python`](python) | Python 3.10 | Beta |
| Java, Kotlin | [`sdk/java`](java) | Java 17 | Beta |

They are not in any package registry yet, because the product has no cleared name. Until then use
them from this repository. For other languages, use a certified OpenID Connect library for sign-in and
the [OpenAPI document](../docs/openapi.json) or [AuthZEN](https://openid.net/specs/authorization-api-1_0.html)
for decisions.

All of them do the same:

| Task | Go | TypeScript | Python | Java |
|---|---|---|---|---|
| Decide one question | `Check` | `check` | `check` | `check` |
| Decide several from one state | `CheckAll` | `checkAll` | `check_all` | `checkAll` |
| Which objects may somebody act on? | `ListObjects` | `listObjects` | `list_objects` | `listObjects` |
| Change relationships | `Write`, `Forget` | `write`, `forget` | `write`, `forget` | `write`, `forget` |
| Any other request | `Do` | `do` | `do` | `call` |
| Check an access token | `Verify` | `verify` | `verify` | `verify` |
| Sign a person in | `Begin`, `Finish` | `begin`, `finish` | `begin`, `finish` | `begin`, `finish` |
| Sign out | `SignOutURL`, `SignedOut` | `signOutURL`, `signedOut` | `sign_out_url`, `signed_out` | `signOutUrl`, `signedOut` |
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
- **An agent** beside the application answers `check` faster and bridges outages: set `agent`. See
  [deployment](../docs/deployment.md).
- Addresses must use `https`, except on the same machine.

## Settings

Create a client in the console under your application, with the grant types `client_credentials` and, to
sign people in, `authorization_code`. The examples read:

| Variable | |
|---|---|
| `WARDREEVE_ISSUER` | Address of the tenant, such as `https://id.example.com/t/acme` |
| `WARDREEVE_CLIENT_ID`, `WARDREEVE_CLIENT_SECRET` | The client |
| `WARDREEVE_AUDIENCE` | The audience of the application, as in its settings |
| `APP_ADDRESS` | Where the example listens, such as `http://localhost:8081`. Register `/callback` as redirect address, `/` as address after signing out, and `/signed-out` for back-channel logout |

Each `example` directory holds the same small application: sign-in, sign-out from both sides, documents
that belong to people, a filtered list, and an API for programs. It expects an application `docs` whose
model has a type `document` with the relation `owner` and the action `read`.

## Tests

[`internal/contract`](../internal/contract/contract.go) is a stand-in for the server with about 70 cases:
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
