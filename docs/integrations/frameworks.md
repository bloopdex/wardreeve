# Frameworks

How an API built with your framework accepts access tokens and asks before it answers. For [signing people in](README.md#2-sign-in) and your own session, the calls `begin` and `finish` are the same everywhere; an
[example application](../../sdk/README.md#the-example-applications) for each language shows them.

| Language | Built in, and tested in the framework | With a few lines, tested | Same way, not tried |
|---|---|---|---|
| [Go](#go) | `net/http`, and routers that take its middleware, such as Chi | | Gin, Echo, Fiber |
| [TypeScript, JavaScript](#typescript-and-javascript) | Express, Connect, `node:http` | Fastify, Hono, NestJS; Next.js as a function, without Next.js around it | Remix, SvelteKit, Nuxt, Astro, Bun, Deno, workers at the edge |
| [Python](#python) | FastAPI, Flask, Django | Starlette | Django REST framework, Litestar, aiohttp |
| [Java, Kotlin](#java-and-kotlin) | | Spring Boot 4 | Quarkus, Micronaut, Ktor, Jakarta REST |
| [C#](#c) | ASP.NET Core: minimal APIs and controllers | | Blazor on the server |
| [PHP](#php) | Laravel, Symfony | | Slim, and others with PSR-15 |

There is nothing for Ruby, Rust, Swift, Dart or Elixir ([why](../product-evolution/SDK-AND-INTEGRATION-ROADMAP.md)): use an OpenID Connect library of theirs, and [plain HTTP](README.md#without-a-library) for decisions.
C#, PHP and everything but `net/http`, Express, Connect and FastAPI came after 1.0.0-beta.4.

## What all of them answer

The tests ask the same questions in every framework, and expect the same answers:

| Request | Answer |
|---|---|
| No token | 401, `WWW-Authenticate: Bearer` |
| A token that is forged, expired, or for another application | 401 with `error="invalid_token"`; nobody is asked for a decision |
| A refusal | 403, with the message of the policy if it has one |
| A refusal that a stronger or newer sign-in would change | 401 with `error="insufficient_user_authentication"` and `acr_values` or `max_age` ([RFC 9470](https://www.rfc-editor.org/rfc/rfc9470)) |
| Wardreeve cannot be reached | 503. Never a permit |

Three things are yours. Name in `supports` only obligations that you carry out. Check on the server, where the action happens: a hidden button and a check in the browser protect nothing. And ask again in work that runs later, such as a
queue, with the ID of the person instead of the token, which has expired by then.

## Go

```go client/example/main.go
http.Handle("GET /api/documents/{id}", a.Authenticate(a.Authorize("read", func(r *http.Request) (client.Resource, error) { return resource(r.PathValue("id")), nil }, http.HandlerFunc(a.show))))
```

`Authenticate` and `Authorize` take and return an `http.Handler`. Chi takes `Authenticate` with `Use`; Gin (`gin.WrapH`) and Echo (`echo.WrapMiddleware`) wrap it. Fiber is not built on `net/http`: call `Verify` and `Check` in a handler of its own.

## TypeScript and JavaScript

Outside Express, `admit` does the whole of it: it takes a request with headers, returns who it is and the permit, or throws a `Refusal` that knows the answer. The `wardreeve` below is one `new Client(…)` for the whole application.

### Express

```ts sdk/typescript/test/frameworks.test.ts
app.get('/documents/:id', wardreeve.authenticate(), wardreeve.authorize('read', (req: Authenticated & express.Request) => documentOf(String(req.params['id'])), ['mask']), (req: Authenticated & express.Request, res) => {
  res.json({ id: req.params['id'], sub: req.wardreeve!.claims.sub, must: req.wardreeve!.decision!.obligations });
});
```

### Fastify

```ts sdk/typescript/test/frameworks.test.ts
const access = new WeakMap<FastifyRequest, Access>();
const may = (action: string, type: string, supports: string[] = []) => async (req: FastifyRequest<{ Params: { id: string } }>) => {
  access.set(req, await wardreeve.admit(req, { action, resource: { type, id: req.params.id }, supports }));
};
app.setErrorHandler((e, _req, reply) => e instanceof Refusal ? reply.code(e.status).headers(e.headers).send(JSON.stringify(e.problem)) : reply.send(e));
app.get<{ Params: { id: string } }>('/documents/:id', { preHandler: may('read', 'docs.document', ['mask']) }, async req => {
  const { claims, decision } = access.get(req)!;
  return { id: req.params.id, sub: claims.sub, must: decision!.obligations };
});
```

### Hono

```ts sdk/typescript/test/frameworks.test.ts
app.onError((e, c) => e instanceof Refusal ? e.response() : c.text('Internal Server Error', 500));
app.get('/documents/:id', async c => {
  const id = c.req.param('id');
  const { claims, decision } = await wardreeve.admit(c.req.raw, { action: 'read', resource: { type: 'docs.document', id }, supports: ['mask'] });
  return c.json({ id, sub: claims.sub, must: decision!.obligations });
});
```

### Next.js

A route handler of the App Router, `app/documents/[id]/route.ts`:

```ts sdk/typescript/test/frameworks.test.ts
async function GET(request: Request, { params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  try {
    const { claims, decision } = await wardreeve.admit(request, { action: 'read', resource: { type: 'docs.document', id }, supports: ['mask'] });
    return Response.json({ id, sub: claims.sub, must: decision!.obligations });
  } catch (e) {
    if (e instanceof Refusal) return e.response();
    throw e;
  }
}
```

In a server component or a server action there is no request with a token, but your own session: call `wardreeve.check` with the token or the ID of the person that you keep there. Do it in each of them, or in the function that reads the data. A check in
`middleware.ts` alone is not enough: it has been possible to go around it ([CVE-2025-29927](https://github.com/vercel/next.js/security/advisories/GHSA-f82v-jwr5-mffw)).

### NestJS

```ts sdk/typescript/test/frameworks.test.ts
class MayRead implements CanActivate {
  async canActivate(context: ExecutionContext) {
    const http = context.switchToHttp(), req = http.getRequest();
    try {
      req.wardreeve = await wardreeve.admit(req, { action: 'read', resource: { type: 'docs.document', id: req.params.id }, supports: ['mask'] });
      return true;
    } catch (e) {
      if (!(e instanceof Refusal)) throw e;
      http.getResponse().set(e.headers);
      throw new HttpException(e.problem, e.status);
    }
  }
}
```

## Python

`requires` is a decorator for Flask and Django. Elsewhere `wardreeve_client.bearer.admit` returns who it is and the permit, or raises a `Refusal`. The client waits for its answers, so call it in a thread where everything else is asynchronous, as shown for Starlette; the adapters for FastAPI and
Django do that themselves.

### FastAPI

```python sdk/python/tests/test_frameworks.py
from wardreeve_client.fastapi import Access, Authorize, Bearer

app = FastAPI()
may_read = Authorize(Bearer(wardreeve), "read", lambda r: document(r.path_params["id"]), supports=["mask"])

@app.get("/documents/{id}")
def read(id: str, access: Annotated[Access, Depends(may_read)]) -> dict[str, Any]:
    return {"id": id, "sub": access.claims["sub"], "must": [o.kind for o in access.decision.obligations]}
```

### Flask

```python sdk/python/tests/test_frameworks.py
from wardreeve_client.flask import requires

app = flask.Flask(__name__)

@app.get("/documents/<id>")
@requires(wardreeve, "read", lambda id: document(id), supports=["mask"])
def read(id: str) -> dict[str, Any]:
    who = flask.g.wardreeve
    return {"id": id, "sub": who.claims["sub"], "must": [o.kind for o in who.decision.obligations]}
```

### Django

```python sdk/python/tests/test_frameworks.py
from wardreeve_client.django import requires

@requires(wardreeve, "read", lambda request, id: document(id), supports=["mask"])
def read(request: HttpRequest, id: str) -> JsonResponse:
    who = request.wardreeve
    return JsonResponse({"id": id, "sub": who.claims["sub"], "must": [o.kind for o in who.decision.obligations]})
```

Views that are coroutines work too.

### Starlette

```python sdk/python/tests/test_frameworks.py
def read(request: Request) -> Response:  # not a coroutine: Starlette runs it in a thread
    id = request.path_params["id"]
    who = admit(wardreeve, request.headers.get("Authorization"), "read", document(id), supports=["mask"])
    return JSONResponse({"id": id, "sub": who.claims["sub"], "must": [o.kind for o in who.decision.obligations]})

def refused(_: Request, e: Exception) -> Response:
    assert isinstance(e, Refusal)
    return Response(e.body, e.status, e.headers, "application/problem+json")

app = Starlette(routes=[Route("/documents/{id}", read)], exception_handlers={Refusal: refused})
```

## Java and Kotlin

`Bearer` does the whole of it, in any framework: `authenticate` and `authorize` take the header `Authorization` and return who it is, or throw a `Refusal` that knows the answer. With Spring Boot:

```java sdk/java/src/test/java/io/github/bloopdex/wardreeve/SpringTest.java
@Configuration
static class Wardreeves {
	@Bean Bearer bearer() { return new Bearer(new Wardreeve(issuer, Wardreeve.Options.client("my-client", null).withAudience("https://api.test").withAgent(agent, "").withAttempts(1))); }
}

@RestController
static class Documents {
	private final Bearer bearer;

	Documents(Bearer bearer) { this.bearer = bearer; }

	@GetMapping("/documents/{id}")
	Map<String, Object> read(@PathVariable("id") String id, @RequestHeader(name = "Authorization", required = false) String authorization) {
		var who = bearer.authorize(authorization, "read", new Resource("docs.document", id), "mask");
		return Map.of("id", id, "sub", who.subject(), "must", who.decision().obligations().get(0).kind());
	}
}

@RestControllerAdvice
static class Refusals {
	@ExceptionHandler ResponseEntity<ProblemDetail> refused(Refusal e) {
		var problem = ProblemDetail.forStatus(e.status());
		problem.setDetail(e.getMessage());
		problem.setProperty("code", e.code());
		var answer = ResponseEntity.status(e.status());
		if (e.challenge() != null) answer.header(HttpHeaders.WWW_AUTHENTICATE, e.challenge());
		return answer.body(problem);
	}
}
```

Leave out `withAgent` if there is no [agent](../deployment/agent.md), and `withAttempts` to try three times. Wardreeve is also an ordinary issuer for Spring Security (`spring.security.oauth2.resourceserver.jwt.issuer-uri` and `audiences`), if you want its filters to check the token; the decision is `check` in any case. That
combination was not tried.

## C#

```csharp sdk/dotnet/test/Web.cs
app.MapGet("/d/{id}", (HttpContext c, string id) => id + " " + string.Join(',', c.GetDecision()!.Obligations.Select(o => o.Kind))).RequireAccess("read", "docs.document", supports: "mask");
app.MapGet("/me", (ClaimsPrincipal u, WardreeveClient w) => u.GetSubject(w)).RequireAuthorization();
```

and in a controller:

```csharp sdk/dotnet/test/Web.cs
[HttpGet("{thing}"), RequireAccess("read", "docs.document", "thing")]
```

after `builder.Services.AddWardreeve(…)`. The [package's page](../../sdk/dotnet/README.md) shows the settings, and how people with a cookie pass the same checks.

## PHP

Laravel, after setting the four variables `WARDREEVE_…`:

```php sdk/php/tests/LaravelTest.php
$router->get('/me', static fn (Request $r) => Authorize::access($r)->who->subject)->middleware('wardreeve');
$router->get('/documents/{id}', static fn (Request $r, string $id) => $id . Authorize::access($r)->decision?->obligations[0]->kind)->middleware('wardreeve:read,docs.document,id,mask');
```

Symfony, with the token handler and the voter in its [configuration](../../sdk/php/README.md#symfony):

```php sdk/php/tests/SymfonyTest.php
if (!$this->security->isGranted('read', new Resource('docs.document', $id))) throw new AccessDeniedHttpException();
```

Symfony's own rules differ from the table in one place: a refusal that a stronger sign-in would change is an ordinary 403.

## Your framework is not here

With a library for your language: `verify` for the token, `check` for the decision, and the table above for the answers. Take the token only from the header `Authorization`, never from the address, where it ends up in logs.
