using System.Collections.Concurrent;
using System.Text.Json;
using Wardreeve;
using Xunit;

namespace Tests;

/// <summary>The cases that every client library must pass. Run: go run ./sdk/contract sdk/dotnet dotnet run --project test</summary>
public class Contract
{
    static readonly HttpClient Http = new();
    static readonly JsonElement Cases = JsonElement.Parse(Http.GetStringAsync(new Uri((Environment.GetEnvironmentVariable("WARDREEVE_CONTRACT") ?? throw new InvalidOperationException("WARDREEVE_CONTRACT is not set; see this class")) + "/cases")).GetAwaiter().GetResult());
    static CancellationToken Stop => TestContext.Current.CancellationToken;

    static string S(JsonElement x, string name) => x.GetProperty(name).GetString()!;
    static bool Ok(JsonElement x) => x.GetProperty("ok").GetBoolean();
    static JsonElement Case(string kind, string name) => Cases.GetProperty(kind).EnumerateArray().Single(x => S(x, "name") == name);

    public static TheoryData<string> Verify => Names("verify");
    public static TheoryData<string> SignedOut => Names("signed_out");
    public static TheoryData<string> Finish => Names("finish");
    public static TheoryData<string> Own => Names("own");
    public static TheoryData<string> Calls => Names("calls");
    public static TheoryData<string> Webhooks => Names("webhooks");
    public static TheoryData<string> Views => Names("visible");
    public static TheoryData<string> Lists => Names("lists");
    static readonly JsonSerializerOptions Snake = new(JsonSerializerOptions.Web) { PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower };
    static TheoryData<string> Names(string kind) => [.. Cases.GetProperty(kind).EnumerateArray().Select(x => S(x, "name"))];

    static WardreeveClient Connect(JsonElement x, Action<Exchange>? observe = null) => new(new()
    {
        Issuer = S(x, "issuer"), ClientId = S(Cases, "client_id"), ClientSecret = S(Cases, "client_secret"), Audience = S(Cases, "audience"), RequestId = () => "caller-1", Observe = observe,
        Agent = x.TryGetProperty("agent", out var a) && a.GetString() is { Length: > 0 } agent ? agent : null, AgentToken = "agent-token",
    });

    [Theory, MemberData(nameof(Verify))]
    public async Task VerifyAsync(string name)
    {
        var x = Case("verify", name);
        using var w = Connect(x);
        if (Ok(x))
        {
            var a = await w.VerifyAsync(S(x, "token"), Stop);
            Assert.Equal(S(x, "subject"), a.Subject);
            Assert.Equal(["openid", "profile"], a.Scopes);
            return;
        }
        var e = await Assert.ThrowsAnyAsync<WardreeveException>(() => w.VerifyAsync(S(x, "token"), Stop));
        Assert.Equal(!x.GetProperty("unavailable").GetBoolean(), e is TokenException);
    }

    [Theory, MemberData(nameof(SignedOut))]
    public async Task SignedOutAsync(string name)
    {
        var x = Case("signed_out", name);
        using var w = Connect(x);
        if (Ok(x)) Assert.Equal((S(x, "session"), S(x, "subject")), await w.SignedOutAsync(S(x, "token"), Stop) is var s ? (s.Session ?? "", s.Subject) : default);
        else await Assert.ThrowsAsync<TokenException>(() => w.SignedOutAsync(S(x, "token"), Stop));
    }

    [Theory, MemberData(nameof(Finish))]
    public async Task FinishAsync(string name)
    {
        var x = Case("finish", name);
        var l = x.GetProperty("login");
        var login = new Login(S(l, "state"), S(l, "nonce"), S(l, "verifier"), S(l, "redirect"), l.GetProperty("strong").GetBoolean(), l.GetProperty("after").GetInt64());
        using var w = Connect(x);
        if (Ok(x))
        {
            var who = await w.FinishAsync(login, S(x, "query"), Stop);
            Assert.Equal(("ulf", "Ulf Ü", "staff", true), (who.Username, who.Name, Assert.Single(who.Groups), who.EmailVerified));
            return;
        }
        var e = await Assert.ThrowsAnyAsync<WardreeveException>(() => w.FinishAsync(login, S(x, "query"), Stop));
        Assert.Equal(S(x, "code"), (e as OAuthException)?.Error ?? "");
    }

    [Theory, MemberData(nameof(Webhooks))]
    public void Webhook(string name)
    {
        var x = Case("webhooks", name);
        WebhookEvent Read() => WebhookEvent.Read(S(x, "secret"), h => x.GetProperty("headers").TryGetProperty(h, out var v) ? v.GetString() : null, System.Text.Encoding.UTF8.GetBytes(S(x, "body")));
        if (Ok(x)) Assert.Equal(("e1", "user.created", "Ulf Ü 日本"), Read() is var e ? (e.Id, e.Type, S(e.Data, "name")) : default);
        else if (S(x, "secret") == "whsec_") Assert.Throws<ArgumentException>(Read);
        else Assert.Throws<WebhookException>(Read);
    }

    [Theory, MemberData(nameof(Views))]
    public void Visible(string name)
    {
        var x = Case("visible", name);
        var d = x.GetProperty("decision").Deserialize<Decision>(JsonSerializerOptions.Web)!;
        var record = x.GetProperty("record").Deserialize<Dictionary<string, object?>>()!;
        if (Ok(x)) Assert.Equal(JsonSerializer.Serialize(new SortedDictionary<string, JsonElement>(x.GetProperty("want").Deserialize<Dictionary<string, JsonElement>>()!)), JsonSerializer.Serialize(new SortedDictionary<string, object?>(d.Visible(record))));
        else Assert.Throws<InvalidOperationException>(() => d.Visible(record));
    }

    [Theory, MemberData(nameof(Lists))]
    public void List(string name)
    {
        var x = Case("lists", name);
        var web = JsonSerializerOptions.Web;
        var list = x.GetProperty("list").Deserialize<Objects>(Snake)!;
        var yes = list.Allows(x.GetProperty("object").Deserialize<Ref>(web)!, x.GetProperty("inside").Deserialize<Ref[]>(web) ?? []);
        Assert.Equal(S(x, "want"), yes switch { true => "yes", false => "no", null => "ask" });
    }

    [Theory, MemberData(nameof(Own))]
    public async Task OwnAsync(string name)
    {
        var x = Case("own", name);
        using var w = Connect(x);
        var s = w.SignIn(new("198.51.100.7", "Test Browser", Languages: "ja"));
        var at = await s.BeginAsync(new("openid") { Strong = x.GetProperty("strong").GetBoolean() }, Stop);
        Assert.Equal(("identify", "password provider", "okta"), (at.Step, string.Join(' ', at.Methods), at.Providers[0].Kind));
        Assert.Null(at.Person);
        var answer = s.AnswerAsync(at.Attempt!, Reply.Password("ulf", S(x, "password")), Stop);
        if (!Ok(x))
        {
            Assert.Equal(S(x, "code"), (await Assert.ThrowsAnyAsync<WardreeveException>(() => answer)).Code);
            return;
        }
        var done = await answer;
        Assert.Equal(("done", "Ulf Ü"), (done.Step, done.Person!.Name));
        Assert.Null(done.Attempt);
        var me = await w.Account(done.Person.Tokens.AccessToken, new("198.51.100.7", "Test Browser", Languages: "ja")).GetAsync(Stop);
        Assert.Equal("ulf", S(me.GetProperty("user"), "username"));
    }

    [Theory, MemberData(nameof(Calls))]
    public async Task CallsAsync(string name)
    {
        var x = Case("calls", name);
        ConcurrentQueue<Exchange> heard = [];
        using var w = Connect(x, heard.Enqueue);
        var q = new Question("read", new("docs.document", "1")) { Principal = "p" };
        async Task Run()
        {
            switch (S(x, "do"))
            {
                case "check": Assert.All(await w.CheckAllAsync([q, q], cancel: Stop), d => Assert.True(d.Allowed)); break;
                case "post": await w.CallAsync(HttpMethod.Post, "/api/v1/things", new { }, Stop); break;
                case "name": await w.NameAsync("docs", "document", new Dictionary<string, string> { ["1"] = "Budget" }, Stop); break;
                default: await w.CallAsync(HttpMethod.Delete, "/api/v1/things/1", cancel: Stop); break;
            }
        }
        if (Ok(x)) await Run();
        else
        {
            var e = await Assert.ThrowsAnyAsync<WardreeveException>(Run);
            Assert.Equal(x.GetProperty("status").GetInt32(), e.Status);
            if (S(x, "code") is { Length: > 0 } code) Assert.Equal(code, e.Code);
            if (e.Status != 0) Assert.Equal(heard.Last().RequestId, e.RequestId);
        }
        Assert.Equal(x.GetProperty("requests").GetInt32().ToString(System.Globalization.CultureInfo.InvariantCulture), await Http.GetStringAsync(new Uri(S(x, "issuer") + "/count"), Stop));
        Assert.Equal(x.GetProperty("events").GetInt32(), heard.Count);
    }
}
