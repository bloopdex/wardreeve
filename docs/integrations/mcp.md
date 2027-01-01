# Assistants and other clients that nobody registers

An assistant that uses your MCP server, or any other program that knows only the address of your API, has to find out by itself where people sign in, and it has no client here. Wardreeve lets such programs in if an
application says from where, following the [authorization of MCP](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization). It is off until then.

The program describes itself in a document on the web, a [Client ID Metadata Document](https://www.ietf.org/archive/id/draft-ietf-oauth-client-id-metadata-document-03.txt). The address of the document is its client ID. **That standard is
still a draft**, so this part may change with it.

## 1. The application

Its audience must be the address of the API, exactly as people enter it into the assistant. Then say who may come, and what they may ask people for:

```sh
wardreeve api PATCH /api/v1/applications/tools '{
  "audience": "https://tools.example.com/mcp",
  "settings": { "published_clients": { "hosts": ["assistant.example"], "scopes": ["openid", "tools.use", "offline_access"] } }
}'
```

or in the console: the application, *Settings*, *Clients that nobody registers*.

| Hosts | Lets in |
|---|---|
| `assistant.example` | Programs whose document is on this host |
| `*.example.com` | On every host below it, not on `example.com` itself |
| `*` | Any program of anybody. People then decide alone |

Scopes that reach Wardreeve itself (`admin`, `account`, `login`, `authz.*`) and those that tell about the organization (`groups`, `roles`) cannot be given this way.

## 2. The API says where to sign in

It answers requests without a token with 401 and the address of a small description ([RFC 9728](https://www.rfc-editor.org/info/rfc9728)). The [libraries](../../sdk/README.md) make both. In Go:

```go
c, _ := client.New("https://id.example.com/t/acme", client.Options{ClientID: id, ClientSecret: secret, Audience: "https://tools.example.com/mcp", Described: true})
_, description, err := c.Describe("tools.use")
mux.HandleFunc("GET /.well-known/oauth-protected-resource/mcp", func(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(description)
})
mux.Handle("/mcp", c.Authenticate(server))
```

TypeScript: `described: true`, `describe(['tools.use'])` and `authenticate()`. Python with FastAPI: `Bearer(client, described=True)` and `client.describe(["tools.use"])`. Java: `describe("tools.use")`, and set the header yourself.

`Authenticate` checks signature, issuer, audience and end of the token. A token for another application is refused.

## 3. Decide what the program may do

A scope is what a person allowed the program; it is not a right. Ask `check` with the token for each tool: the answer is about the person, and a policy can also look at the
client (`context.sys.client`), for example to keep assistants away from what deletes something.

## What people see

A page that says who the program claims to be, on which host it is described, what it wants, and that nobody here has checked it. **They are asked every time**, also if they agreed before. On their account page
under *Applications* they end it. Administrators find the client under the application that let it in first, and can disable it; removing its host ends it at the next renewal of its tokens.

## What is checked

- The document: `https`, no redirect, at most 5 KB of JSON, naming exactly its own address, without secrets. Private addresses are never called.
- Return addresses: only on the host of the document, on the person's own device (any port of `localhost`), or with a scheme that is the host turned around, such as `com.example.app:`. Others in the document are ignored.
- How it proves itself: with its key if it has one (`private_key_jwt`), else as a public client with PKCE. Shared secrets are refused.
- It is read again after the time it asks for, at least 5 minutes and at most a day. If it cannot be read, what is known still counts; if it is about somebody else, everything the client held ends.

**What this cannot do**: prove that a program is honest. The host is certain, the name is not. A program on the person's device can use the document of another one, because everything on the same machine can
listen on `localhost`; this is so for every public client ([RFC 8252, section 8.6](https://www.rfc-editor.org/rfc/rfc8252#section-8.6)).

The official TypeScript client of MCP (`@modelcontextprotocol/client` 2.6.0) signs in and renews its token this way in our tests (`TestMCPClient`). No assistant of a vendor was tried.

Programs that only know dynamic registration (RFC 7591) need a token for registration (`POST /api/v1/applications/{app}/register`), or a client that you register. Open registration is
[left out on purpose](../adr/035-what-was-examined-and-left-out.md).
