# Integrations

How your application, in any language, lets people sign in and asks what they may do. These are two independent steps: you can use only one.
Wardreeve never touches your database. New here? Do [getting started](../getting-started/README.md) first.

| You have | Use |
|---|---|
| Go, TypeScript or JavaScript, Python, Java or Kotlin, C#, PHP | A [client library](../../sdk/README.md) |
| Another language | An OpenID Connect library for sign-in, and [plain HTTP](#without-a-library) for decisions |
| A program that you cannot change | [A proxy](proxy.md) in front of it; [the SAML bridge](../deployment/README.md#the-saml-bridge) if it speaks only SAML |
| A job, a pipeline, a service in a cluster | [Programs without a secret](workloads.md) |
| An MCP server, or another API for assistants and programs that you do not know | [Clients that nobody registers](mcp.md) |
| A gateway or service mesh | [Infrastructure](#infrastructure) |

## 1. Register

```sh
wardreeve app create docs
wardreeve client create docs "Website" --return-to https://docs.example.com/callback
```

or in the console under *Applications*. `wardreeve init` does it for a new project, with a first policy.
[Which kind of client](../authentication/README.md#let-people-sign-in-to-your-application) your program is. Return addresses are compared exactly.

## 2. Sign-in

With the [hosted pages](../authentication/README.md), or on [pages of your own](../authentication/own-pages.md). For the hosted ones, in short: `begin` gives an address to send the browser to, `finish` checks the answer; keep
the tokens on your server, and give the browser a session cookie of your own. The person's lasting ID is `sub`. End your session when Wardreeve ends
its own: register a back-channel logout address.

## 3. Say what there is

Write a [model](../authorization/README.md#the-model): the types of your objects, relations, actions. Start small: one type, `owner` and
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
await wardreeve.name('docs', 'document', { 1: 'Budget 2027' });    // what people call it
```

The name is optional. With it, whoever manages access finds and recognizes the object in the console; without it they see "Document 1". It is stored at Wardreeve, so leave out what must not be known there.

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
- For lists, `list-objects` returns a filter for your own query. Do not check a thousand rows one by one. **Mind `except`**: `all` is true for somebody who may read everything but one document ([how to read the answer](../authorization/README.md#lists)).
- Carry out the obligations you named in `supports`.

## 6. Test it

- With Wardreeve stopped, your application must refuse.
- With a second person, objects of the first must be refused.
- Take away access and try again at once.

Use a separate tenant for tests and one for production. They share nothing.

## 7. See what happens

- *Developers*, *ID lookup* in the console says what an ID from a log belongs to, and shows IDs beside the names while you develop.
- [Webhooks](../api/webhooks.md) tell your systems what changes.
- Pass the ID of the request that you are answering (`requestID`): it appears as `callers_id` in the server's log.
- `observe` tells you method, path, duration, status and attempt of every request, for your metrics and traces. It never sees tokens or bodies.
- Log the `X-Request-Id` of errors, which the error objects carry: with it an administrator finds the cause
  ([troubleshooting](../troubleshooting/README.md#first)).

## Frameworks

[Frameworks](frameworks.md) shows tested code for Express, Fastify, Hono, Next.js, NestJS, FastAPI, Flask, Django, Starlette, Spring Boot, ASP.NET Core, Laravel, Symfony and Go's `net/http`.

A complete small application in each language: [Go](../../client/example/main.go), [TypeScript](../../sdk/typescript/example/app.ts),
[Python](../../sdk/python/example/app.py), [Java](../../sdk/java/example/App.java), [C#](../../sdk/dotnet/example/app.cs), [PHP](../../sdk/php/example/app.php). `TestExamples` runs them all against a real server.

## Without a library

Get a token for your application, and ask:

```sh
token=$(curl -s -u "$WARDREEVE_CLIENT_ID:$WARDREEVE_CLIENT_SECRET" "$WARDREEVE_ISSUER/oauth/token" \
  -d grant_type=client_credentials -d scope=authz.check | sed 's/.*"access_token":"\([^"]*\).*/\1/')
curl -s "$WARDREEVE_ISSUER/api/v1/check" -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
  -d '{"requests":[{"principal":"'"$WARDREEVE_PERSON"'","action":"read","resource":{"type":"docs.document","id":"1"}}]}'
```

Keep the token until shortly before it expires. Anything but status 200 with `"allowed": true` is a refusal. The [API](../api/README.md) and its
[OpenAPI description](../openapi.json) name the rest; if you prefer a standard, [AuthZEN](../security/conformance.md) asks the same engine.

## Infrastructure

A gateway checks access tokens with `/oauth/jwks` and the audience, or asks `/oauth/introspect`. One that speaks AuthZEN can ask
`/access/v1/evaluation`. Programs can sign in [without a secret](workloads.md), with a token of their platform (Kubernetes, SPIFFE, GitHub Actions). An [agent](../deployment/agent.md) beside the application answers faster, from data that can be older.
