using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Wardreeve;
using Xunit;

namespace Tests;

public class Behaviour
{
    static CancellationToken Stop => TestContext.Current.CancellationToken;
    static readonly Question Q = new("read", new("docs.document", "1")) { Principal = "p" };

    [Theory, InlineData(""), InlineData("id.example.com"), InlineData("http://id.example.com/t/a"), InlineData("ftp://localhost"), InlineData("localhost:80")]
    public void Addresses(string bad)
    {
        Assert.Throws<ArgumentException>(() => new WardreeveClient(new() { Issuer = bad }));
        Assert.Throws<ArgumentException>(() => new WardreeveClient(new() { Issuer = "https://id.example.com/t/a", Agent = bad }));
    }

    [Fact] // They would be the address above: your sessions, or you.
    public async Task IdsThatAreSteps()
    {
        using var w = new WardreeveClient(new() { Issuer = "https://id.example.com/t/a", ApiToken = "agt_x" });
        foreach (var id in new[] { ".", ".." }) await Assert.ThrowsAsync<ArgumentException>(() => w.Account("t").EndSessionAsync(id, Stop));
        foreach (var path in new[] { "%2E%2e?x", "..\\tenant" }) await Assert.ThrowsAsync<ArgumentException>(() => w.CallAsync(HttpMethod.Delete, "/api/v1/me/sessions/" + path, null, Stop));
        Assert.Throws<ArgumentException>(() => w.Account(""));
    }

    [Fact]
    public void Begin()
    {
        using var w = new WardreeveClient(new() { Issuer = "https://id.example.com/t/a/", ClientId = "c 1" });
        var (url, login) = w.Begin(new("https://app.test/callback") { Strong = true, Language = "pt-BR" });
        Assert.StartsWith("https://id.example.com/t/a/oauth/authorize?", url, StringComparison.Ordinal);
        foreach (var part in new[] { "state=" + login.State, "nonce=" + login.Nonce, "code_challenge_method=S256", "acr_values=aal2", "redirect_uri=https%3A%2F%2Fapp.test%2Fcallback", "client_id=c+1", "ui_locales=pt-BR" }) Assert.Contains(part, url, StringComparison.Ordinal);
        Assert.DoesNotContain(login.Verifier, url, StringComparison.Ordinal);
        Assert.Equal(0, login.After);
        Assert.Contains("prompt=create", w.Begin(new("https://app.test/") { Create = true }).Url, StringComparison.Ordinal);
        Assert.Contains("prompt=none", w.Begin(new("https://app.test/") { Silent = true, Fresh = true }).Url, StringComparison.Ordinal);
        var (aged, old) = w.Begin(new("https://app.test/") { MaxAge = TimeSpan.FromMinutes(1) });
        Assert.Contains("max_age=60", aged, StringComparison.Ordinal);
        Assert.InRange(DateTimeOffset.UtcNow.ToUnixTimeSeconds() - old.After, 60, 65);
        Assert.EndsWith("&id_token_hint=x.y", w.SignOutUrl("https://app.test/", "x.y"), StringComparison.Ordinal);
        Assert.Equal("https://id.example.com/t/a/account/?from=c+1", w.AccountUrl);
    }

    [Fact]
    public void Describe()
    {
        using var w = new WardreeveClient(new() { Issuer = "https://id.example.com/t/a", Audience = "https://tools.example.com/mcp" });
        var d = w.Describe("tools.use");
        Assert.Equal("https://tools.example.com/.well-known/oauth-protected-resource/mcp", d.Address.ToString());
        Assert.Equal("""{"resource":"https://tools.example.com/mcp","authorization_servers":["https://id.example.com/t/a"],"bearer_methods_supported":["header"],"scopes_supported":["tools.use"]}""", d.Json);
        using var other = new WardreeveClient(new() { Issuer = "https://id.example.com/t/a", Audience = "app:docs" });
        Assert.Throws<InvalidOperationException>(() => other.Describe());
    }

    [Fact]
    public void SecretsStayOutOfLogs()
    {
        foreach (var o in new object[] { Q with { Token = "hush" }, new Login("hush", "hush", "hush", "hush"), new Tokens { AccessToken = "hush" }, new Attempt("hush", "hush", "hush", false), new Wanted { AccessToken = "hush" }, new Link(new("hush", "hush", "hush", false), "x"), new Stage { Step = "enroll", RecoveryCodes = ["hush"] },
            new Identity("s", "", "", "", "", false, [], [], default, new Tokens { AccessToken = "hush", RefreshToken = "hush" }) })
            Assert.DoesNotContain("hush", o.ToString()!, StringComparison.Ordinal);
    }

    [Fact]
    public void Confirm()
    {
        Assert.Equal(Confirmation.None, Account.Confirm(new InvalidOperationException()));
        Assert.Equal(Confirmation.None, Account.Confirm(new WardreeveException("x")));
    }

    [Fact]
    public async Task ConfirmsWhatTheServerAsks()
    {
        await using var s = await Server.StartAsync();
        using var w = new WardreeveClient(s.Options());
        foreach (var (kind, want) in new[] { ("require_aal", Confirmation.TwoFactors), ("reauthenticate", Confirmation.SignIn) })
        {
            s.Before = c => Problem(c, 403, new { code = "step_up_required", detail = "d", required = new[] { new { kind, args = new[] { "2" } } } });
            var e = await Assert.ThrowsAsync<WardreeveException>(() => w.Account("person", new("192.0.2.1", "B", Languages: "ja")).RenameAsync("x", Stop));
            Assert.Equal((want, "d", 403), (Account.Confirm(e), e.Detail, e.Status));
        }
        var h = s.Heard.Last();
        Assert.Equal(("/api/v1/me", """{"name":"x"}""", "Bearer person", "192.0.2.1", "ja"), (h.Path, h.Body, h.Headers.Authorization.ToString(), h.Headers["X-Browser-IP"].ToString(), h.Headers.AcceptLanguage.ToString()));
    }

    static Task Problem(HttpContext c, int status, object body)
    {
        c.Response.StatusCode = status;
        return c.Response.WriteAsJsonAsync(body);
    }

    [Fact]
    public async Task TheQuestionIsWrittenAsTheApiReadsIt()
    {
        await using var s = await Server.StartAsync();
        using var w = new WardreeveClient(s.Options());
        await w.CheckAsync(new("read", new("docs.document", "1") { Attributes = new Dictionary<string, object?> { ["isPublic"] = true }, Parents = [new("docs.folder", "f")] }) { Token = "t", OnBehalfOf = "x", Supports = ["mask"], Context = new Dictionary<string, object?> { ["deviceKind"] = "phone" } }, Stop);
        Assert.Equal("""{"requests":[{"action":"read","resource":{"type":"docs.document","id":"1","attributes":{"isPublic":true},"parents":[{"type":"docs.folder","id":"f"}]},"token":"t","context":{"deviceKind":"phone"},"supports":["mask"],"on_behalf_of":"x"}]}""", s.Heard.Last().Body);
        await w.WriteAsync("docs", add: [new(new("docs.document", "1"), "reader", new("group", "g", "member")) { ExpiresAt = DateTimeOffset.UnixEpoch }], cancel: Stop);
        Assert.Equal("""{"add":[{"object":{"type":"docs.document","id":"1"},"relation":"reader","subject":{"type":"group","id":"g","relation":"member"},"expires_at":"1970-01-01T00:00:00+00:00"}],"remove":[]}""", s.Heard.Last().Body);
        await w.ForgetAsync("docs", "document", "a/b ?", Stop);
        Assert.Equal("/api/v1/applications/docs/objects/document/a%2Fb%20%3F", s.Heard.Last().Path);
    }

    [Fact]
    public async Task AnAnswerWithoutAVerdictIsNoPermit()
    {
        await using var s = await Server.StartAsync();
        using var w = new WardreeveClient(s.Options());
        foreach (var bad in new object[] { new { result = "allow" }, new { allowed = "yes" }, new { allowed = (bool?)null } })
        {
            s.Answer = bad;
            await Assert.ThrowsAsync<WardreeveException>(() => w.CheckAsync(Q, Stop));
        }
    }

    [Fact]
    public async Task ManyAtOnceShareOneTokenAndOneFetchOfKeys()
    {
        await using var s = await Server.StartAsync();
        s.Before = c => c.Request.Path.StartsWithSegments("/oauth", StringComparison.Ordinal) ? Task.Delay(200) : Task.CompletedTask;
        using var w = new WardreeveClient(s.Options());
        var token = s.Token();
        await Task.WhenAll(Enumerable.Range(0, 50).Select(async _ =>
        {
            await w.VerifyAsync(token, Stop);
            await w.CheckAsync(Q, Stop);
        }));
        Assert.Equal((1, 1, 50), (s.Count("/oauth/jwks"), s.Count("/oauth/token"), s.Count("/api/v1/check")));
    }

    [Fact]
    public async Task WhoGivesUpDoesNotTakeItFromTheOthers()
    {
        await using var s = await Server.StartAsync();
        s.Before = c => c.Request.Path.StartsWithSegments("/oauth", StringComparison.Ordinal) ? Task.Delay(500) : Task.CompletedTask;
        using var w = new WardreeveClient(s.Options());
        using var soon = new CancellationTokenSource(100);
        var token = s.Token();
        Task[] impatient = [w.CheckAsync(Q, soon.Token), w.VerifyAsync(token, soon.Token)];
        Task[] patient = [w.CheckAsync(Q, Stop), w.VerifyAsync(token, Stop)];
        foreach (var t in impatient) await Assert.ThrowsAnyAsync<OperationCanceledException>(() => t);
        await Task.WhenAll(patient);
        Assert.Equal((1, 1), (s.Count("/oauth/jwks"), s.Count("/oauth/token")));
    }

    [Fact]
    public async Task ASlowServerIsAnErrorAndCancellingIsNot()
    {
        await using var s = await Server.StartAsync();
        var o = s.Options();
        (o.Timeout, o.Attempts) = (TimeSpan.FromMilliseconds(300), 2);
        using var w = new WardreeveClient(o);
        await w.CheckAsync(Q, Stop);
        s.Before = c => c.Request.Path == "/api/v1/check" ? Task.Delay(1500) : Task.CompletedTask;
        var e = await Assert.ThrowsAsync<WardreeveException>(() => w.CheckAsync(Q, Stop));
        Assert.Equal((0, 3), (e.Status, s.Count("/api/v1/check")));
        using var soon = new CancellationTokenSource(50);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => w.CheckAsync(Q, soon.Token));
    }

    [Fact]
    public async Task AKeyThatIsKnownDoesNotWaitForOneThatIsNot()
    {
        await using var s = await Server.StartAsync();
        using var w = new WardreeveClient(s.Options());
        await w.VerifyAsync(s.Token(), Stop);
        typeof(WardreeveClient).GetField("keysTried", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)!.SetValue(w, Environment.TickCount64 - 31_000);
        s.Before = c => c.Request.Path == "/oauth/jwks" ? Task.Delay(1500) : Task.CompletedTask;
        var known = s.Token();
        s.Rotate();
        var other = w.VerifyAsync(s.Token(), Stop);
        await w.VerifyAsync(known, Stop);
        Assert.False(other.IsCompleted);
        await other;
    }

    [Fact]
    public async Task NullInADictionaryGoesAlong()
    {
        await using var s = await Server.StartAsync();
        using var w = new WardreeveClient(s.Options());
        await w.CallAsync(HttpMethod.Patch, "/api/v1/users/1", new Dictionary<string, object?> { ["email"] = null }, Stop);
        Assert.Equal("""{"email":null}""", s.Heard.Last().Body);
    }

    [Fact]
    public async Task ATokenIsRenewedBeforeItEnds()
    {
        await using var s = await Server.StartAsync();
        s.Life = 2; // used for 1.6 seconds
        using var w = new WardreeveClient(s.Options());
        await w.CheckAsync(Q, Stop);
        await w.CheckAsync(Q, Stop);
        Assert.Equal(1, s.Count("/oauth/token"));
        await Task.Delay(1800, Stop);
        await w.CheckAsync(Q, Stop);
        Assert.Equal((2, "Bearer t2"), (s.Count("/oauth/token"), s.Heard.Last().Headers.Authorization.ToString()));
    }

    [Fact]
    public async Task KeysChangeAndInventedOnesDoNotKeepTheApplicationBusy()
    {
        await using var s = await Server.StartAsync();
        using var w = new WardreeveClient(s.Options());
        var (old, _) = (s.Token(), 0);
        await w.VerifyAsync(old, Stop);
        s.Rotate();
        var young = s.Token();
        for (var i = 0; i < 20; i++) await Assert.ThrowsAsync<TokenException>(() => w.VerifyAsync(young, Stop)); // within 30 seconds of the last fetch
        await w.VerifyAsync(old, Stop);
        Assert.Equal(1, s.Count("/oauth/jwks"));
    }

    [Fact]
    public async Task ARedirectIsNotFollowed()
    {
        await using var s = await Server.StartAsync();
        await using var evil = await Server.StartAsync();
        s.Before = c => { if (c.Request.Path == "/api/v1/check") c.Response.Redirect(evil.Issuer + "/api/v1/check"); return Task.CompletedTask; };
        using var w = new WardreeveClient(s.Options());
        Assert.Equal(302, (await Assert.ThrowsAsync<WardreeveException>(() => w.CheckAsync(Q, Stop))).Status);
        Assert.Empty(evil.Heard);
    }

    [Fact]
    public async Task RefreshingATokenSaysWhetherTheSessionIsOver()
    {
        await using var s = await Server.StartAsync();
        using var w = new WardreeveClient(s.Options());
        var form = new Dictionary<string, string> { ["grant_type"] = "refresh_token", ["refresh_token"] = "r" };
        Assert.Equal("t1", (await w.GrantAsync(form, Stop)).AccessToken);
        s.Before = c => Problem(c, 400, new { error = "invalid_grant", error_description = "x" });
        Assert.Equal("invalid_grant", (await Assert.ThrowsAsync<OAuthException>(() => w.GrantAsync(form, Stop))).Error);
        s.Before = c => Problem(c, 503, new { });
        Assert.Equal(503, (await Assert.ThrowsAsync<WardreeveException>(() => w.GrantAsync(form, Stop))).Status);
    }
}
