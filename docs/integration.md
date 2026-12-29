# Connecting an application

Two independent steps: letting people sign in, and asking what they may do. You can use only one of them. Wardreeve never
touches your database. A complete small application in each language:
[Go](../client/example/main.go), [TypeScript](../sdk/typescript/example/app.ts), [Python](../sdk/python/example/app.py),
[Java](../sdk/java/example/App.java); `TestExamples` runs all four against a real server.

## 1. Register

In the console, *Applications*, *New application*: a short name such as `docs`, and an audience such as
`https://docs.example.com`. Then a client in it:

| Your application | Client authentication | Grants |
|---|---|---|
| Web application with a server | `client_secret_basic`, or `private_key_jwt` | `authorization_code`, `refresh_token`, `client_credentials` |
| Only in the browser, mobile, desktop | `none` | `authorization_code`, `refresh_token` |
| Command line, television | `none` | `device_code` |
| Job, service | `private_key_jwt`, a certificate, or a workload's own token | `client_credentials` |
| Old, behind a proxy | A proxy that speaks OpenID Connect | `authorization_code` |
| Only SAML | [The bridge](deployment.md#the-saml-bridge) | `authorization_code` |

Register redirect addresses exactly. Mark your own applications as `trusted`, so that people are not asked for consent.

## 2. Sign-in

Use any certified OpenID Connect library with the issuer `https://id.example.com/t/acme`: code flow, PKCE with `S256`. Or the
[client libraries](../sdk/README.md):

```ts
const { url, login } = await wardreeve.begin({ redirect: 'https://docs.example.com/callback' }); // keep login on your server, go to url
const { identity, tokens } = await wardreeve.finish(login, query);                               // checks everything
```

- Keep the tokens on your server and give the browser a session cookie of your own.
- The person's lasting ID is `sub`. Never use the email address to find an account.
- End your session when Wardreeve ends its own: register a back-channel logout address.
- Ask for a stronger sign-in with `acr_values=aal2`, for a fresh one with `max_age`.

## 3. Say what there is

Write a [model](authorization-model.md#the-model): the types of your objects, relations, actions. Start small: one type, `owner` and
`viewer`, `read` and `write`. Keep `model.json`, `policies.cedar` and `scenarios.json` beside your code:

```sh
wardreeve policy test docs ./policy                 # in your pipeline
wardreeve policy push docs ./policy --activate      # when you deploy
```

## 4. Tell Wardreeve about relationships

When something is created, shared, moved or deleted:

```ts
await wardreeve.write('docs', { add: [{ object: { type: 'docs.document', id: '1' }, relation: 'owner', subject: { type: 'user', id: sub } }] });
await wardreeve.forget('docs', 'document', '1');    // deleted
```

Your database and Wardreeve are two systems. Write to Wardreeve first when access is given, and last when an object is deleted, so that an
interrupted step leaves too little access and not too much; or put the change into an outbox table in your own transaction and send
it from there. Writing the same thing twice is harmless. If you would rather not store relationships, send `attributes` (such as the
owner's ID) or `parents` with each question, and decide by policy.

## 5. Ask

```ts
const d = await wardreeve.check({ token, action: 'write', resource: { type: 'docs.document', id: '1' } });
if (!d.allowed) return refuse(d.reason, d.required);
```

- Ask on the server, at the place where the action happens; hiding a button is not protection.
- **No answer is a no.** The libraries throw on errors; do not catch them into a permit.
- `step_up_required` and `reauthentication_required` are not the end: send the person to sign in again with the `required` level.
- For lists, `list-objects` returns a filter for your own query. Do not check a thousand rows one by one.
- Carry out the obligations you named in `supports`.

## 6. Test it

- With Wardreeve stopped, your application must refuse.
- With a second person, objects of the first must be refused.
- Take away access and try again at once.

Use a separate tenant for tests and one for production. They share nothing.

## Frameworks

| | |
|---|---|
| Go `net/http` | `Authenticate`, `Authorize` in [`client`](../client) |
| Express, Connect, `node:http` | the same in [`sdk/typescript`](../sdk/typescript) |
| FastAPI | `wardreeve_client.fastapi` in [`sdk/python`](../sdk/python) |
| Next.js, NestJS, Django, Spring Boot | No adapter. Use the framework's own OpenID Connect support for sign-in, and the client library for decisions |

## Infrastructure

Anything that speaks OpenID Connect or accepts JWTs: a gateway checks the access token with `/oauth/jwks` and the audience, or asks
`/oauth/introspect`. A gateway or service mesh that speaks AuthZEN can ask `/access/v1/evaluation`. Workloads can sign in without a secret,
with a token of their platform (Kubernetes, SPIFFE, GitHub Actions), by `workloads` in the client's settings.
