#!/usr/bin/env dotnet
#:sdk Microsoft.NET.Sdk.Web
#:project ../src/Wardreeve.Client.AspNetCore
#:property PublishAot=false
// A small application: people sign in with Wardreeve, and Wardreeve decides who may see which document. Its
// settings come from the environment; see ../../README.md. Run: dotnet run example/app.cs
using System.Collections.Concurrent;
using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Mvc;
using Wardreeve;
using Wardreeve.AspNetCore;

const string Cookies = CookieAuthenticationDefaults.AuthenticationScheme;
static string Env(string name) => Environment.GetEnvironmentVariable(name) ?? throw new InvalidOperationException(name + " is not set");
var address = Env("APP_ADDRESS"); // http://localhost:8081
var secure = address.StartsWith("https:", StringComparison.Ordinal);

var builder = WebApplication.CreateBuilder(args);
builder.Logging.SetMinimumLevel(LogLevel.Warning);
builder.WebHost.UseUrls(address);
builder.Services.AddWardreeve(o => (o.Issuer, o.ClientId, o.ClientSecret, o.Audience) = (Env("WARDREEVE_ISSUER"), Env("WARDREEVE_CLIENT_ID"), Env("WARDREEVE_CLIENT_SECRET"), Env("WARDREEVE_AUDIENCE")));
var sessions = new Sessions();
builder.Services.AddAuthentication(Cookies).AddCookie(Cookies, o =>
{
    o.SessionStore = sessions;
    o.Cookie.SecurePolicy = secure ? CookieSecurePolicy.Always : CookieSecurePolicy.SameAsRequest;
    o.Events.OnRedirectToLogin = c => { c.Response.StatusCode = 401; return Task.CompletedTask; }; // or lead them to /login
    o.Events.OnRedirectToAccessDenied = c => { c.Response.StatusCode = 403; return Task.CompletedTask; };
});
var app = builder.Build();
var wardreeve = app.Services.GetRequiredService<WardreeveClient>();
var logins = app.Services.GetRequiredService<IDataProtectionProvider>().CreateProtector("login").ToTimeLimitedDataProtector();
ConcurrentDictionary<string, Document> documents = []; // keep them in your database

app.MapGet("/", (ClaimsPrincipal user) => "Hello " + (user.FindFirst("preferred_username")?.Value ?? "stranger"));

app.MapGet("/login", (HttpContext http) =>
{
    var (url, login) = wardreeve.Begin(new(address + "/callback"));
    http.Response.Cookies.Append("login", logins.Protect(JsonSerializer.Serialize(login), TimeSpan.FromHours(1)), new() { HttpOnly = true, Secure = secure, SameSite = SameSiteMode.Lax });
    return Results.Redirect(url);
});

app.MapGet("/callback", async (HttpContext http, CancellationToken cancel) =>
{
    Login login;
    try { login = JsonSerializer.Deserialize<Login>(logins.Unprotect(http.Request.Cookies["login"] ?? ""))!; }
    catch (System.Security.Cryptography.CryptographicException) { return Results.Text("Please start again.", statusCode: 400); }
    http.Response.Cookies.Delete("login");
    try { await http.SignInAsync(Cookies, (await wardreeve.FinishAsync(login, http.Request.QueryString.Value, cancel)).ToPrincipal(wardreeve)); }
    catch (WardreeveException e)
    {
        app.Logger.LogWarning(e, "A sign-in failed");
        return Results.Text("You are not signed in.", statusCode: 403);
    }
    return Results.Redirect("/");
});

app.MapGet("/logout", async (HttpContext http) =>
{
    await http.SignOutAsync(Cookies);
    return Results.Redirect(wardreeve.SignOutUrl(address + "/"));
});

// Wardreeve says when a session ended elsewhere.
app.MapPost("/signed-out", async (HttpContext http, [FromForm(Name = "logout_token")] string token, CancellationToken cancel) =>
{
    try { sessions.End(await wardreeve.SignedOutAsync(token, cancel)); }
    catch (TokenException) { return Results.BadRequest(); }
    http.Response.Headers.CacheControl = "no-store";
    return Results.Ok();
}).DisableAntiforgery(); // the token says who sends it

app.MapGet("/documents", async (ClaimsPrincipal user, CancellationToken cancel) =>
{
    var may = await wardreeve.ListObjectsAsync(new("read", new("docs.document", "*")) { Principal = user.GetSubject(wardreeve) }, cancel);
    return documents.Where(d => may.Allows(new("docs.document", d.Key)) == true).Select(d => d.Value); // where policies need attributes, check those that are null
}).RequireAuthorization();

app.MapPost("/documents", async (ClaimsPrincipal user, [FromForm] string title, CancellationToken cancel) =>
{
    var id = Guid.NewGuid().ToString();
    await wardreeve.WriteAsync("docs", add: [new(new("docs.document", id), "owner", new("user", user.GetSubject(wardreeve)!))], cancel: cancel);
    documents[id] = new(title);
    return Results.Json(new { id }, statusCode: 201);
}).RequireAuthorization().DisableAntiforgery(); // the cookie is SameSite=Lax; give forms of your own an antiforgery token

app.MapGet("/documents/{id}", (string id) => documents.GetValueOrDefault(id)).RequireAccess("read", "docs.document");

// The same for programs that bring an access token.
app.MapGet("/api/documents/{id}", (string id) => documents.GetValueOrDefault(id))
    .RequireAuthorization(new RequireAccessAttribute("read", "docs.document") { AuthenticationSchemes = WardreeveExtensions.Scheme });

app.Run();

sealed record Document(string Title);

/// <summary>Who is signed in, on the server, so that a session can be ended from outside. In memory here; keep them in your database.</summary>
sealed class Sessions : ITicketStore
{
    readonly ConcurrentDictionary<string, AuthenticationTicket> all = [];

    public Task<string> StoreAsync(AuthenticationTicket ticket)
    {
        var key = Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));
        all[key] = ticket;
        return Task.FromResult(key);
    }

    public Task RenewAsync(string key, AuthenticationTicket ticket)
    {
        if (all.TryGetValue(key, out var old)) all.TryUpdate(key, ticket, old);
        return Task.CompletedTask;
    }

    public Task<AuthenticationTicket?> RetrieveAsync(string key) => Task.FromResult(all.GetValueOrDefault(key));

    public Task RemoveAsync(string key) => Task.FromResult(all.TryRemove(key, out _));

    public void End(SignedOut who)
    {
        foreach (var (key, t) in all)
            if (who.Session is { } s ? t.Principal.HasClaim("sid", s) : t.Principal.HasClaim("sub", who.Subject!)) all.TryRemove(key, out _);
    }
}
