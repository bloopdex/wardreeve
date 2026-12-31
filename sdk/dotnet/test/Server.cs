using System.Buffers.Text;
using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Wardreeve;

namespace Tests;

/// <summary>A server whose answers a test can change.</summary>
sealed class Server : IAsyncDisposable
{
    readonly WebApplication app;
    public ECDsa Key { get; private set; } = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    public string Kid { get; private set; } = "1";
    public string Issuer { get; private set; } = "";
    public ConcurrentQueue<(string Path, string Body, IHeaderDictionary Headers)> Heard { get; } = [];
    public Func<HttpContext, Task>? Before { get; set; }
    public object Answer { get; set; } = new { allowed = true, result = "allow", reason = "permitted" };
    public int Life { get; set; } = 300;

    Server()
    {
        var b = WebApplication.CreateSlimBuilder();
        b.Logging.ClearProviders();
        b.WebHost.UseUrls("http://127.0.0.1:0");
        app = b.Build();
        app.Run(async c =>
        {
            using var r = new StreamReader(c.Request.Body);
            Heard.Enqueue((c.Request.Path, await r.ReadToEndAsync(), new HeaderDictionary(c.Request.Headers.ToDictionary())));
            if (Before is not null) await Before(c);
            if (c.Response.HasStarted || c.Response.StatusCode != 200) return;
            var p = Key.ExportParameters(false);
            object answer = c.Request.Path.Value switch
            {
                "/oauth/jwks" => new { keys = new[] { new { kty = "EC", crv = "P-256", alg = "ES256", use = "sig", kid = Kid, x = Base64Url.EncodeToString(p.Q.X), y = Base64Url.EncodeToString(p.Q.Y) } } },
                "/oauth/token" => new { access_token = "t" + Count("/oauth/token"), token_type = "Bearer", expires_in = Life },
                "/api/v1/check" => new { decisions = new[] { Answer } },
                _ => new { },
            };
            await c.Response.WriteAsJsonAsync(answer);
        });
    }

    public static async Task<Server> StartAsync()
    {
        var s = new Server();
        await s.app.StartAsync();
        s.Issuer = s.app.Urls.First();
        return s;
    }

    public int Count(string path) => Heard.Count(h => h.Path == path);

    public void Rotate() => (Key, Kid) = (ECDsa.Create(ECCurve.NamedCurves.nistP256), Kid + "1");

    public string Token(string audience = "https://api.test", string subject = "ulf")
    {
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var s = Part(new { alg = "ES256", typ = "at+jwt", kid = Kid }) + "." + Part(new { iss = Issuer, sub = subject, aud = audience, scope = "a b", iat = now, exp = now + 300 });
        return s + "." + Base64Url.EncodeToString(Key.SignData(Encoding.ASCII.GetBytes(s), HashAlgorithmName.SHA256));

        static string Part(object o) => Base64Url.EncodeToString(JsonSerializer.SerializeToUtf8Bytes(o));
    }

    public WardreeveOptions Options() => new() { Issuer = Issuer, ClientId = "c", ClientSecret = "s", Audience = "https://api.test" };

    public async ValueTask DisposeAsync() => await app.DisposeAsync();
}
