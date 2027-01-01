using System.Net;
using System.Net.Http.Headers;
using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Wardreeve;
using Wardreeve.AspNetCore;
using Xunit;

namespace Tests;

[ApiController, Route("controller")]
public class ThingsController : ControllerBase
{
    [HttpGet("{thing}"), RequireAccess("read", "docs.document", "thing")]
    public string Get(string thing) => thing + " " + User.Identity!.Name;
}

public class Web
{
    static CancellationToken Stop => TestContext.Current.CancellationToken;

    static async Task<(WebApplication, HttpClient)> StartAsync(Server s)
    {
        var b = WebApplication.CreateBuilder();
        b.Logging.ClearProviders();
        b.WebHost.UseUrls("http://127.0.0.1:0");
        b.Services.AddWardreeve(o => { (o.Issuer, o.ClientId, o.ClientSecret, o.Audience, o.Attempts) = (s.Issuer, "c", "s", "https://api.test", 1); }, o => o.Described = true).AddCookie("Cookies");
        b.Services.AddControllers().AddApplicationPart(typeof(ThingsController).Assembly);
        var app = b.Build();
        app.MapControllers();
        app.MapWardreeveDescription("docs.read");
        app.MapGet("/d/{id}", (HttpContext c, string id) => id + " " + string.Join(',', c.GetDecision()!.Obligations.Select(o => o.Kind))).RequireAccess("read", "docs.document", supports: "mask");
        app.MapGet("/two/{id}/{other}", () => "both").RequireAccess("read", "docs.document").RequireAccess("write", "docs.document", "other");
        app.MapGet("/forgotten", () => "never").RequireAccess("read", "docs.document");
        app.MapGet("/me", (ClaimsPrincipal u, WardreeveClient w) => u.GetSubject(w)).RequireAuthorization();
        app.MapGet("/scoped", () => "yes").RequireAuthorization(p => p.RequireClaim("scope", "zzz"));
        app.MapGet("/in", async (HttpContext c, WardreeveClient w, string issuer) =>
        {
            var who = new Identity("ulf", "sid", "ulf", "Ulf", "", false, ["staff"], ["editor"], default, new Tokens { AccessToken = "x" });
            var p = issuer == "" ? who.ToPrincipal(w) : new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", "ulf", null, issuer)], "Cookies"));
            await c.SignInAsync("Cookies", p);
        });
        app.MapGet("/page/{id}", (ClaimsPrincipal u) => u.Identity!.Name + u.IsInRole("editor")).RequireAuthorization(new RequireAccessAttribute("read", "docs.document") { AuthenticationSchemes = "Cookies" });
        app.MapGet("/either/{id}", () => "ok").RequireAuthorization(new RequireAccessAttribute("read", "docs.document") { AuthenticationSchemes = "Cookies," + WardreeveExtensions.Scheme });
        await app.StartAsync();
        return (app, new HttpClient(new HttpClientHandler { AllowAutoRedirect = false }) { BaseAddress = new(app.Urls.First()) });
    }

    static async Task<(int, string, string)> GetAsync(HttpClient http, string path, string? token)
    {
        using var r = new HttpRequestMessage(HttpMethod.Get, path);
        if (token is not null) r.Headers.Authorization = new("Bearer", token);
        using var a = await http.SendAsync(r, Stop);
        return ((int)a.StatusCode, await a.Content.ReadAsStringAsync(Stop), a.Headers.WwwAuthenticate.ToString());
    }

    [Fact]
    public async Task Requests()
    {
        await using var s = await Server.StartAsync();
        var (app, http) = await StartAsync(s);
        await using var _ = app;
        var described = $"resource_metadata=\"https://api.test/.well-known/oauth-protected-resource\"";

        // Without a good token
        foreach (var path in new[] { "/d/1", "/controller/1", "/me", "/two/1/2" })
        {
            var (status, body, how) = await GetAsync(http, path, null);
            Assert.Equal((401, "Bearer " + described), (status, how));
            Assert.Equal("invalid_token", JsonElement.Parse(body).GetProperty("code").GetString());
        }
        Assert.Equal((401, "Bearer error=\"invalid_token\", " + described), await GetAsync(http, "/d/1", s.Token("https://other.test")) is var x ? (x.Item1, x.Item3) : default);
        Assert.Equal(0, s.Count("/api/v1/check"));

        // With one
        s.Answer = new { allowed = true, obligations = new[] { new { kind = "mask", args = new[] { "salary" } } } };
        Assert.Equal((200, "1 mask", ""), await GetAsync(http, "/d/1", s.Token()));
        var asked = JsonElement.Parse(s.Heard.Last().Body).GetProperty("requests")[0];
        Assert.Equal(("mask", "1", false, true), (asked.GetProperty("supports")[0].GetString(), asked.GetProperty("resource").GetProperty("id").GetString(), asked.TryGetProperty("principal", out var _), asked.TryGetProperty("token", out var _)));
        Assert.Equal((200, "7 ulf", ""), await GetAsync(http, "/controller/7", s.Token()));
        Assert.Equal((200, "ulf", ""), await GetAsync(http, "/me", s.Token()));
        Assert.Equal(403, (await GetAsync(http, "/scoped", s.Token())).Item1);

        // Several requirements ask several questions
        var before = s.Count("/api/v1/check");
        Assert.Equal((200, "both", ""), await GetAsync(http, "/two/1/2", s.Token()));
        Assert.Equal(before + 2, s.Count("/api/v1/check"));

        // A refusal
        s.Answer = new { allowed = false, reason = "no_permission", message = "Ask Olga." };
        var refused = await GetAsync(http, "/d/1", s.Token());
        Assert.Equal((403, ""), (refused.Item1, refused.Item3));
        Assert.Equal(("no_permission", "Ask Olga."), JsonElement.Parse(refused.Item2) is var p ? (p.GetProperty("code").GetString(), p.GetProperty("detail").GetString()) : default);

        // One that a new sign-in would change
        foreach (var (kind, arg, how) in new[] { ("require_aal", "2", "acr_values=\"aal2\""), ("reauthenticate", "300", "max_age=\"300\"") })
        {
            s.Answer = new { allowed = false, required = new[] { new { kind, args = new[] { arg } } } };
            Assert.Equal((401, "Bearer error=\"insufficient_user_authentication\", " + how), await GetAsync(http, "/d/1", s.Token()) is var y ? (y.Item1, y.Item3) : default);
        }
        s.Answer = new { allowed = false, required = new[] { new { kind = "reauthenticate", args = new[] { "1\", x=\"" } } } };
        Assert.Equal(403, (await GetAsync(http, "/d/1", s.Token())).Item1);

        // No answer is not a permit, and neither is a mistake of the application
        s.Before = c => { if (c.Request.Path == "/api/v1/check") c.Response.StatusCode = 503; return Task.CompletedTask; };
        Assert.Equal(503, (await GetAsync(http, "/d/1", s.Token())).Item1);
        Assert.Equal(503, (await GetAsync(http, "/two/1/2", s.Token())).Item1);
        Assert.Equal(500, (await GetAsync(http, "/forgotten", s.Token())).Item1);

        Assert.Contains("docs.read", (await GetAsync(http, "/.well-known/oauth-protected-resource", null)).Item2, StringComparison.Ordinal);
    }

    [Fact]
    public async Task WithoutKeysNobodyIsSentToSignIn()
    {
        await using var s = await Server.StartAsync();
        s.Before = c => { c.Response.StatusCode = 503; return Task.CompletedTask; };
        var (app, http) = await StartAsync(s);
        await using var _ = app;
        Assert.Equal((503, ""), await GetAsync(http, "/d/1", s.Token()) is var x ? (x.Item1, x.Item3) : default);
    }

    [Fact]
    public async Task PeopleWithACookie()
    {
        await using var s = await Server.StartAsync();
        var (app, http) = await StartAsync(s);
        await using var _ = app;
        Assert.Equal(302, (await GetAsync(http, "/page/1", null)).Item1); // to the page where they sign in
        await http.GetAsync(new Uri("/in?issuer=", UriKind.Relative), Stop);
        Assert.Equal((200, "UlfTrue", ""), await GetAsync(http, "/page/1", null));
        Assert.Contains("\"principal\":\"ulf\"", s.Heard.Last().Body, StringComparison.Ordinal);
        s.Answer = new { allowed = false };
        Assert.Equal(302, (await GetAsync(http, "/page/1", null)).Item1); // to the page that says no
        s.Answer = new { allowed = true };
        Assert.Equal(401, (await GetAsync(http, "/d/1", null)).Item1); // a cookie is not an access token

        // Somebody whom another system calls by the same name
        await http.GetAsync(new Uri("/in?issuer=https://elsewhere.test", UriKind.Relative), Stop);
        var before = s.Count("/api/v1/check");
        Assert.Equal(302, (await GetAsync(http, "/page/1", null)).Item1);
        Assert.Equal(before, s.Count("/api/v1/check"));

        // With both ways open, the token is what is asked with
        Assert.Equal(200, (await GetAsync(http, "/either/1", s.Token())).Item1);
        Assert.Contains("\"token\":", s.Heard.Last().Body, StringComparison.Ordinal);
    }
}
