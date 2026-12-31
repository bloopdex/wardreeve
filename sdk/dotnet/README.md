# Wardreeve.Client for .NET

Sign people in and ask who may do what, with [Wardreeve](https://github.com/bloopdex/wardreeve). Beta, for evaluation: nobody outside the project has examined it. .NET 10.

| Package | |
|---|---|
| `Wardreeve.Client` | Tokens, decisions, relationships, sign-in, account pages. For any program |
| `Wardreeve.Client.AspNetCore` | Access tokens as an authentication scheme, decisions as authorization of endpoints and controllers |

New after 1.0.0-beta.4, and not in NuGet. Each release from then on has both as files: put them into a directory, such as `packages`, and

```sh
dotnet nuget add source "$PWD/packages" --name wardreeve
dotnet add package Wardreeve.Client.AspNetCore --version VERSION
```

```csharp sdk/dotnet/example/quickstart.cs
using var wardreeve = new WardreeveClient(new() { Issuer = Env("WARDREEVE_ISSUER"), ClientId = Env("WARDREEVE_CLIENT_ID"), ClientSecret = Env("WARDREEVE_CLIENT_SECRET") });
var decision = await wardreeve.CheckAsync(new("read", new("docs.document", "1")) { Principal = person }); // or Token
```

Make one client and keep it: it holds connections, keys and its token, and any number of threads can use it. In ASP.NET Core:

```csharp
builder.Services.AddWardreeve(o => builder.Configuration.Bind("Wardreeve", o));

app.MapGet("/documents/{id}", (string id) => …).RequireAccess("read", "docs.document");

[HttpGet("{id}"), RequireAccess("read", "docs.document")]        // in a controller
public Document Get(string id) => …
```

For people who sign in with a cookie, `(await wardreeve.FinishAsync(…)).ToPrincipal(wardreeve)` makes the principal, and `RequireAccess` asks about them. Blazor pages on the server can use the same principal and call `CheckAsync`; Blazor in the browser must not hold a client secret and has to ask your server.

See [all libraries](https://github.com/bloopdex/wardreeve/tree/main/sdk), [frameworks](https://github.com/bloopdex/wardreeve/blob/main/docs/integrations/frameworks.md) and `example/app.cs`, a whole application.
