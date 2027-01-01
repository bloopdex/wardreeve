using System.Buffers.Text;
using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace Wardreeve;

/// <summary>Who the application is.</summary>
public sealed class WardreeveOptions
{
    /// <summary>The address of the tenant, as in its tokens, such as https://id.example.com/t/acme.</summary>
    public string Issuer { get; set; } = "";

    /// <summary>The client.</summary>
    public string ClientId { get; set; } = "";

    /// <summary>Its secret; none for a public client.</summary>
    public string? ClientSecret { get; set; }

    /// <summary>agt_..., for scripts, instead of a client.</summary>
    public string? ApiToken { get; set; }

    /// <summary>For the client's own tokens.</summary>
    public string Scopes { get; set; } = "authz.check authz.write";

    /// <summary>What tokens for this application must name; needed by VerifyAsync.</summary>
    public string? Audience { get; set; }

    /// <summary>The address of an agent beside the application, such as http://127.0.0.1:8181: CheckAsync and CheckAllAsync ask it.</summary>
    public string? Agent { get; set; }

    /// <summary>What the agent wants to see.</summary>
    public string AgentToken { get; set; } = "";

    /// <summary>The longest time for one request.</summary>
    public TimeSpan Timeout { get; set; } = TimeSpan.FromSeconds(10);

    /// <summary>For requests that are safe to repeat; at least 1.</summary>
    public int Attempts { get; set; } = 3;

    /// <summary>The ID of the request that the application is answering: it goes along, and into the server's log.</summary>
    public Func<string?>? RequestId { get; set; }

    /// <summary>Hears of every request to the API, for logs, metrics and traces.</summary>
    public Action<Exchange>? Observe { get; set; }

    /// <summary>For a proxy or certificates of your own. It must not follow redirects. The client disposes of it.</summary>
    public HttpMessageHandler? Handler { get; set; }
}

/// <summary>Client for applications that use Wardreeve: it checks the access tokens that people bring, asks for decisions, maintains
/// relationships and signs people in. Safe for use by several threads. Make one and keep it.</summary>
/// <example><code>
/// var wardreeve = new WardreeveClient(new() { Issuer = "https://id.example.com/t/acme", ClientId = id, ClientSecret = secret, Audience = "https://docs.example.com" });
/// var d = await wardreeve.CheckAsync(new("read", new("docs.document", "1")) { Token = token });
/// if (!d.Allowed) ... // an exception is never a permit
/// </code></example>
public sealed class WardreeveClient : IDisposable
{
    const int Skew = 30; // seconds that clocks may differ
    static readonly JsonWebTokenHandler Jwt = new() { MapInboundClaims = false };

    readonly WardreeveOptions o;
    readonly string issuer;
    readonly string? agent;
    readonly HttpClient http;
    readonly Lock tokenLock = new(), keysLock = new();
    string token = "";
    long until; // Environment.TickCount64
    Task<string>? granting;
    Dictionary<string, JsonWebKey> keys = [];
    long? keysAt, keysTried;
    Task? fetching;

    /// <summary>Checks the addresses, and asks nobody yet.</summary>
    /// <exception cref="ArgumentException">An address is not https, nor on this machine.</exception>
    public WardreeveClient(WardreeveOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentOutOfRangeException.ThrowIfLessThan(options.Attempts, 1);
        o = options;
        issuer = Address(options.Issuer);
        agent = options.Agent is null ? null : Address(options.Agent);
        http = new HttpClient(options.Handler ?? new SocketsHttpHandler { AllowAutoRedirect = false, UseCookies = false, PooledConnectionLifetime = TimeSpan.FromMinutes(5), ConnectTimeout = options.Timeout, Proxy = new Outside() }) { Timeout = System.Threading.Timeout.InfiniteTimeSpan, MaxResponseContentBufferSize = 64 << 20 };
    }

    /// <summary>The address of the tenant.</summary>
    public string Issuer => issuer;

    /// <summary>What tokens for this application must name.</summary>
    public string? Audience => o.Audience;

    /// <summary>Closes the connections.</summary>
    public void Dispose() => http.Dispose();

    /// <summary>The proxy of the system, but not for http: that is only this machine.</summary>
    internal sealed class Outside : IWebProxy
    {
        public ICredentials? Credentials { get => HttpClient.DefaultProxy.Credentials; set { } }
        public Uri? GetProxy(Uri destination) => IsBypassed(destination) ? null : HttpClient.DefaultProxy.GetProxy(destination);
        public bool IsBypassed(Uri host) => host.Scheme == "http" || HttpClient.DefaultProxy.IsBypassed(host);
    }

    // Steps in a path that lead to another address: what belongs there is an ID, and no ID looks like them.
    static readonly Regex Dots = new(@"(^|/)(\.|%2e){1,2}([/?#]|\z)|[\\\x00-\x1f]", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    static string Address(string s) =>
        Uri.TryCreate(s, UriKind.Absolute, out var u) && u.Host != "" && (u.Scheme == "https" || (u.Scheme == "http" && (u.Host is "localhost" or "127.0.0.1" or "[::1]"))) ? s.TrimEnd('/') : throw new ArgumentException($"wardreeve: \"{s}\" is not an https address");

    // ---------------------------------------------------------------- decisions

    /// <summary>Asks one question.</summary>
    public async Task<Decision> CheckAsync(Question question, CancellationToken cancel = default) => (await CheckAllAsync([question], null, cancel).ConfigureAwait(false))[0];

    /// <summary>Up to 200 questions, answered from the same state.</summary>
    /// <param name="questions">The questions.</param>
    /// <param name="minRevision">What a change returned, so that older data refuses.</param>
    /// <param name="cancel">Gives up.</param>
    public async Task<IReadOnlyList<Decision>> CheckAllAsync(IReadOnlyList<Question> questions, string? minRevision = null, CancellationToken cancel = default)
    {
        ArgumentNullException.ThrowIfNull(questions);
        var a = await SendAsync(true, HttpMethod.Post, "/api/v1/check", Json.Of(("requests", questions), ("min_revision", minRevision)), agent is null ? null : new(agent, o.AgentToken, null), cancel).ConfigureAwait(false);
        var ds = Read<Decisions>(a).All;
        return ds is not null && ds.Count == questions.Count ? ds : throw new WardreeveException("the server did not answer every question");
    }

    sealed record Decisions([property: System.Text.Json.Serialization.JsonPropertyName("decisions")] List<Decision>? All);

    static T Read<T>(Answer a)
    {
        try { return a.Body is { } b && b.Deserialize<T>(Json.Options) is { } v ? v : throw new WardreeveException("the answer is empty"); }
        catch (JsonException e) { throw new WardreeveException("the answer cannot be understood", e); }
    }

    /// <summary>Which objects of a type may somebody act on? The ID in the resource is ignored.</summary>
    public async Task<Objects> ListObjectsAsync(Question question, CancellationToken cancel = default) => Read<Objects>(await SendAsync(true, HttpMethod.Post, "/api/v1/list-objects", question, null, cancel).ConfigureAwait(false));

    /// <summary>Adds and removes relationships in one step and returns the revision, for CheckAllAsync. Writing the same again changes nothing.</summary>
    public async Task<string> WriteAsync(string app, IEnumerable<Relationship>? add = null, IEnumerable<Relationship>? remove = null, CancellationToken cancel = default) =>
        (await SendAsync(true, HttpMethod.Post, $"/api/v1/applications/{Uri.EscapeDataString(app)}/relations", new { add = add ?? [], remove = remove ?? [] }, null, cancel).ConfigureAwait(false)).Revision;

    /// <summary>Removes every relationship of a deleted object. The type is without the application's name.</summary>
    public Task ForgetAsync(string app, string type, string id, CancellationToken cancel = default) => CallAsync(HttpMethod.Delete, $"/api/v1/applications/{Uri.EscapeDataString(app)}/objects/{Uri.EscapeDataString(type)}/{Uri.EscapeDataString(id)}", null, cancel);

    /// <summary>Says what objects of a type are called, by their IDs, so that whoever manages access finds and recognizes them: at most 1000 at
    /// a time. An empty name forgets it. The type is without the application's name.</summary>
    public Task NameAsync(string app, string type, IReadOnlyDictionary<string, string> names, CancellationToken cancel = default) =>
        CallAsync(HttpMethod.Put, $"/api/v1/applications/{Uri.EscapeDataString(app)}/objects", new { objects = names.Select(n => new { type, id = n.Key, name = n.Value }) }, cancel);

    /// <summary>Any request of the API, described in its OpenAPI document. POST and PATCH are not repeated. The names of what the body has are written in snake_case, and what is null is left out; to send null, use a dictionary.</summary>
    public Task<Answer> CallAsync(HttpMethod method, string path, object? body = null, CancellationToken cancel = default) => SendAsync(method != HttpMethod.Post && method != HttpMethod.Patch, method, path, body, null, cancel);

    /// <summary>The sign-in on the application's own pages, for one browser.</summary>
    public SignIn SignIn(Browser browser) => new(this, browser);

    /// <summary>The account of the person whose access token this is, for the application's own account pages.</summary>
    public Account Account(string token, Browser? browser = null)
    {
        ArgumentException.ThrowIfNullOrEmpty(token);
        return new(this, token, browser ?? new Browser());
    }

    internal async Task<JsonElement?> AsAsync(string? token, Browser browser, HttpMethod method, string path, object? body, CancellationToken cancel) =>
        (await SendAsync(method != HttpMethod.Post && method != HttpMethod.Patch, method, path, body, new(issuer, token, browser), cancel).ConfigureAwait(false)).Body;

    // ---------------------------------------------------------------- transport

    /// <summary>Whom to ask, with what instead of the client's own token, and for which browser.</summary>
    sealed record By(string Base, string? Token, Browser? Browser);

    /// <summary>Sends, and reads the whole answer, within the time for one request.</summary>
    async Task<(HttpResponseMessage Head, string Body)> FetchAsync(HttpRequestMessage r, CancellationToken cancel)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancel);
        limit.CancelAfter(o.Timeout);
        try
        {
            using (r)
            {
                var a = await http.SendAsync(r, HttpCompletionOption.ResponseContentRead, limit.Token).ConfigureAwait(false);
                using (a) return (a, await a.Content.ReadAsStringAsync(limit.Token).ConfigureAwait(false));
            }
        }
        catch (OperationCanceledException e) when (!cancel.IsCancellationRequested) { throw new WardreeveException("the server did not answer in time", e); }
        catch (Exception e) when (e is HttpRequestException or IOException or InvalidOperationException) { throw new WardreeveException("the server cannot be reached", e); }
    }

    static string Header(HttpResponseMessage a, string name) => a.Headers.TryGetValues(name, out var v) ? v.First() : "";

    async Task<Answer> SendAsync(bool again, HttpMethod method, string path, object? body, By? by, CancellationToken cancel)
    {
        if (Dots.IsMatch(path)) throw new ArgumentException($"wardreeve: \"{path[(path.LastIndexOf('/') + 1)..]}\" is not an ID", nameof(path));
        var renewed = false;
        for (var n = 1; ; n++)
        {
            var used = by?.Token ?? await AccessAsync(cancel).ConfigureAwait(false);
            var r = new HttpRequestMessage(method, (by?.Base ?? issuer) + path);
            r.Headers.Authorization = new("Bearer", used);
            if (body is not null) r.Content = JsonContent.Create(body, body.GetType(), new MediaTypeHeaderValue("application/json"), Json.Options);
            if (by?.Browser is { } b)
            {
                if (by.Token is not null && b.Ip is not null) r.Headers.TryAddWithoutValidation("X-Browser-IP", b.Ip);
                if (by.Token is not null && b.UserAgent is not null) r.Headers.TryAddWithoutValidation("X-Browser-Agent", b.UserAgent);
                if (b.Languages is not null) r.Headers.TryAddWithoutValidation("Accept-Language", b.Languages);
            }
            if (o.RequestId?.Invoke() is { Length: > 0 } id) r.Headers.TryAddWithoutValidation("X-Request-Id", id);
            WardreeveException failure;
            var wait = "";
            var start = Stopwatch.GetTimestamp();
            try
            {
                var (a, text) = await FetchAsync(r, cancel).ConfigureAwait(false);
                var status = (int)a.StatusCode;
                var answered = Header(a, "X-Request-Id");
                o.Observe?.Invoke(new(method.Method, path, n, status, answered, Stopwatch.GetElapsedTime(start), null));
                var json = Json.Parse(text);
                if (status < 300) return json is not null || string.IsNullOrWhiteSpace(text) ? new(json, Header(a, "X-Authz-Revision")) : throw new WardreeveException("the answer is not JSON");
                failure = new(status, json, answered);
                wait = Header(a, "Retry-After");
                if (status == 401 && !renewed && by?.Token is null && o.ApiToken is null) // revoked or expired early: one more try
                {
                    renewed = true;
                    lock (tokenLock)
                    {
                        if (token == used) until = 0;
                    }
                    continue;
                }
                if (!Passing(status)) throw failure;
            }
            catch (WardreeveException e) when (e is { Status: 0, InnerException: not null })
            {
                failure = e;
                o.Observe?.Invoke(new(method.Method, path, n, 0, "", Stopwatch.GetElapsedTime(start), e.InnerException));
            }
            if (!again || n >= o.Attempts) throw failure;
            await Task.Delay(int.TryParse(wait, out var s) && s is >= 0 and <= 30 ? TimeSpan.FromSeconds(s) : Pause(n), cancel).ConfigureAwait(false);
        }
    }

    /// <summary>Whether another try may change the answer.</summary>
    static bool Passing(int status) => status is 429 or 502 or 503 or 504;

    /// <summary>How long to wait after the nth try.</summary>
    static TimeSpan Pause(int n) => TimeSpan.FromMilliseconds(100 * (1 << Math.Min(n, 8)) * (0.5 + Random.Shared.NextDouble() / 2));

    /// <summary>The client's own token. Several who need a new one wait for the same, and one that gives up does not take it from the others.</summary>
    Task<string> AccessAsync(CancellationToken cancel)
    {
        if (o.ApiToken is not null) return Task.FromResult(o.ApiToken);
        lock (tokenLock)
        {
            if (Environment.TickCount64 < until) return Task.FromResult(token);
            granting ??= Task.Run(RenewAsync, CancellationToken.None);
            return granting.WaitAsync(cancel);
        }

        async Task<string> RenewAsync()
        {
            try
            {
                for (var n = 1; ; n++)
                {
                    try
                    {
                        var t = await GrantAsync(new Dictionary<string, string> { ["grant_type"] = "client_credentials", ["scope"] = o.Scopes, ["resource"] = issuer + "/api" }, CancellationToken.None).ConfigureAwait(false);
                        lock (tokenLock)
                        {
                            until = Environment.TickCount64 + 1000L * t.ExpiresIn - Math.Min(200L * t.ExpiresIn, 30_000);
                            return token = t.AccessToken;
                        }
                    }
                    catch (WardreeveException e) when (n < o.Attempts && (e is OAuthException { Error: "temporarily_unavailable" } || e is { Status: 0, InnerException: not null } || Passing(e.Status))) { }
                    await Task.Delay(Pause(n), CancellationToken.None).ConfigureAwait(false);
                }
            }
            finally
            {
                lock (tokenLock) granting = null;
            }
        }
    }

    /// <summary>Asks the token endpoint, for example with grant_type refresh_token.</summary>
    /// <exception cref="OAuthException">It refuses.</exception>
    public async Task<Tokens> GrantAsync(IReadOnlyDictionary<string, string> form, CancellationToken cancel = default)
    {
        var f = new Dictionary<string, string>(form);
        var r = new HttpRequestMessage(HttpMethod.Post, issuer + "/oauth/token");
        if (o.ClientSecret is null) f["client_id"] = o.ClientId;
        else r.Headers.Authorization = new("Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes(Encode(o.ClientId) + ":" + Encode(o.ClientSecret)))); // RFC 6749 §2.3.1
        r.Content = new FormUrlEncodedContent(f);
        var (a, text) = await FetchAsync(r, cancel).ConfigureAwait(false);
        var body = Json.Parse(text);
        if ((int)a.StatusCode == 200 && Json.Text(body, "access_token") is not null) return Read<Tokens>(new(body, ""));
        if (Json.Text(body, "error") is { } error) throw new OAuthException(error, Json.Text(body, "error_description"));
        throw new WardreeveException((int)a.StatusCode, null, Header(a, "X-Request-Id"));
    }

    static string Encode(string s) => Uri.EscapeDataString(s).Replace("%20", "+", StringComparison.Ordinal);

    static string Query(IEnumerable<(string Name, string Value)> all) => string.Join('&', all.Select(x => Encode(x.Name) + "=" + Encode(x.Value)));

    // ---------------------------------------------------------------- tokens

    /// <summary>Finds a key. A withdrawn key stops working after ten minutes; an unknown ID fetches the keys again, at most every 30 seconds, so
    /// that invented IDs cannot keep the application busy; while the server is away, the known keys do for an hour.</summary>
    async Task<JsonWebKey?> KeyAsync(string kid, CancellationToken cancel)
    {
        const long Fresh = 600_000, Pause = 30_000, Old = 3_600_000;
        Task wait;
        lock (keysLock)
        {
            var now = Environment.TickCount64;
            var key = keys.GetValueOrDefault(kid);
            if (key is not null && now - keysAt < Fresh) return key;
            if (fetching is null)
            {
                if (keys.Count > 0 && now - keysTried < Pause) return key is null || now - keysAt < Old ? key : throw new WardreeveException("the signing keys could not be fetched for an hour");
                keysTried = now;
                fetching = Task.Run(FetchKeysAsync, CancellationToken.None);
            }
            wait = fetching;
        }
        WardreeveException? failure = null;
        try { await wait.WaitAsync(cancel).ConfigureAwait(false); }
        catch (WardreeveException e) { failure = e; }
        lock (keysLock)
        {
            var key = keys.GetValueOrDefault(kid);
            return failure is null || key is not null && Environment.TickCount64 - keysAt < Old ? key : throw failure;
        }
    }

    async Task FetchKeysAsync()
    {
        try
        {
            var (a, text) = await FetchAsync(new(HttpMethod.Get, issuer + "/oauth/jwks"), CancellationToken.None).ConfigureAwait(false);
            if ((int)a.StatusCode != 200) throw new WardreeveException("the signing keys cannot be fetched");
            Dictionary<string, JsonWebKey> found;
            try { found = new JsonWebKeySet(text).Keys.Where(k => k.Kid is not null).DistinctBy(k => k.Kid).ToDictionary(k => k.Kid); }
            catch (ArgumentException e) { throw new WardreeveException("the signing keys cannot be understood", e); }
            lock (keysLock) (keys, keysAt) = (found, Environment.TickCount64);
        }
        finally
        {
            lock (keysLock) fetching = null;
        }
    }

    async Task<JsonElement> OpenAsync(string token, string typ, string audience, CancellationToken cancel)
    {
        JsonWebToken jwt;
        try { jwt = new(token); }
        catch (Exception e) when (e is ArgumentException or SecurityTokenException) { throw new TokenException(e); }
        if (jwt.Kid is not { Length: > 0 } || jwt.TryGetHeaderValue<object>("crit", out _) || jwt.Alg is not ("ES256" or "RS256")) throw new TokenException();
        var key = await KeyAsync(jwt.Kid, cancel).ConfigureAwait(false);
        if (key is null || key.Alg != jwt.Alg) throw new TokenException();
        var r = await Jwt.ValidateTokenAsync(jwt, new TokenValidationParameters
        {
            ValidTypes = [typ, "application/" + typ], ValidAlgorithms = [key.Alg], IssuerSigningKey = key, ValidIssuer = issuer, ValidAudience = audience,
            RequireExpirationTime = true, RequireSignedTokens = true, ClockSkew = TimeSpan.FromSeconds(Skew),
        }).ConfigureAwait(false);
        if (!r.IsValid) throw new TokenException(r.Exception);
        var c = JsonElement.Parse(Base64Url.DecodeFromChars(jwt.EncodedPayload));
        if (jwt.Audiences.Count() != 1 || jwt.Audiences.First() != audience || // the validator overlooks a slash at the end
             !(Number(c, "iat") <= DateTimeOffset.UtcNow.ToUnixTimeSeconds() + Skew)) throw new TokenException();
        return c;
    }

    static double? Number(JsonElement c, string name) => c.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.Number ? v.GetDouble() : null;

    /// <summary>Checks an access token (RFC 9068) without asking the server. It stays good until it expires, five minutes by default, even if the
    /// session has ended since; CheckAsync knows at once. Tokens bound to a key or certificate are refused, because this method cannot see the proof.</summary>
    /// <exception cref="TokenException">The token is not good. Other exceptions: that cannot be found out.</exception>
    public async Task<AccessToken> VerifyAsync(string token, CancellationToken cancel = default)
    {
        if (string.IsNullOrEmpty(o.Audience)) throw new InvalidOperationException("wardreeve: an audience is needed to verify tokens");
        var c = await OpenAsync(token, "at+jwt", o.Audience, cancel).ConfigureAwait(false);
        return Json.Text(c, "sub") is { Length: > 0 } sub && !Json.Has(c, "cnf") ? new(sub, (Json.Text(c, "scope") ?? "").Split(' ', StringSplitOptions.RemoveEmptyEntries), c) : throw new TokenException();
    }

    /// <summary>Reads the message of a back-channel logout (the form field logout_token).</summary>
    /// <exception cref="TokenException">It is not good.</exception>
    public async Task<SignedOut> SignedOutAsync(string token, CancellationToken cancel = default)
    {
        var c = await OpenAsync(token, "logout+jwt", o.ClientId, cancel).ConfigureAwait(false);
        var (sid, sub) = (Json.Text(c, "sid"), Json.Text(c, "sub"));
        return c.TryGetProperty("events", out var e) && e.ValueKind == JsonValueKind.Object && e.TryGetProperty("http://schemas.openid.net/event/backchannel-logout", out _) && !Json.Has(c, "nonce") && (sid ?? sub) is not null ? new(sid, sub) : throw new TokenException();
    }

    // ---------------------------------------------------------------- sign-in

    internal static string RandomText() => Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));

    internal static string Challenge(string verifier) => Base64Url.EncodeToString(SHA256.HashData(Encoding.ASCII.GetBytes(verifier)));

    /// <summary>Returns the address to send the browser to, and what to keep until it comes back.</summary>
    public (string Url, Login Login) Begin(LoginOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        long? age = options.MaxAge is { } m ? (long)m.TotalSeconds : null;
        var l = new Login(RandomText(), RandomText(), RandomText(), options.Redirect, options.Strong, options.Fresh ? now : now - age ?? 0);
        List<(string, string)> q = [("response_type", "code"), ("client_id", o.ClientId), ("redirect_uri", options.Redirect), ("scope", options.Scope), ("state", l.State), ("nonce", l.Nonce), ("code_challenge", Challenge(l.Verifier)), ("code_challenge_method", "S256")];
        if (options.Strong) q.Add(("acr_values", "aal2"));
        if (options.Silent) q.Add(("prompt", "none"));
        else if (options.Create) q.Add(("prompt", "create"));
        else if (options.Fresh) q.Add(("prompt", "login"));
        if (age is not null && !options.Fresh) q.Add(("max_age", age.Value.ToString(System.Globalization.CultureInfo.InvariantCulture)));
        if (options.Hint is not null) q.Add(("login_hint", options.Hint));
        if (options.Language is not null) q.Add(("ui_locales", options.Language));
        return (issuer + "/oauth/authorize?" + Query(q), l);
    }

    /// <summary>Takes the raw query that the browser brought back and returns the person. An exception means that nobody is signed in.</summary>
    public async Task<Identity> FinishAsync(Login login, string? query, CancellationToken cancel = default)
    {
        ArgumentNullException.ThrowIfNull(login);
        var q = new Dictionary<string, string>();
        foreach (var pair in (query ?? "").TrimStart('?').Split('&'))
            if (pair.IndexOf('=', StringComparison.Ordinal) is > 0 and var i) q[Decode(pair[..i])] = Decode(pair[(i + 1)..]);
        if (string.IsNullOrEmpty(login.State) || !CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(login.State), Encoding.UTF8.GetBytes(q.GetValueOrDefault("state", "")))) throw new WardreeveException("the answer does not belong to this sign-in");
        if (q.GetValueOrDefault("iss") != issuer) throw new WardreeveException("the answer comes from another server");
        if (q.TryGetValue("error", out var error)) throw new OAuthException(error, q.GetValueOrDefault("error_description"));
        var t = await GrantAsync(new Dictionary<string, string> { ["grant_type"] = "authorization_code", ["code"] = q.GetValueOrDefault("code", ""), ["redirect_uri"] = login.Redirect, ["code_verifier"] = login.Verifier }, cancel).ConfigureAwait(false);
        return await PersonAsync(t, login.Nonce, login.Strong, login.After, cancel).ConfigureAwait(false);

        static string Decode(string s) => Uri.UnescapeDataString(s.Replace('+', ' '));
    }

    /// <summary>Checks the ID token of a sign-in and reads who it is.</summary>
    internal async Task<Identity> PersonAsync(Tokens t, string nonce, bool strong, long after, CancellationToken cancel)
    {
        var c = await OpenAsync(t.IdToken, "JWT", o.ClientId, cancel).ConfigureAwait(false);
        if (string.IsNullOrEmpty(nonce) || Json.Text(c, "nonce") != nonce) throw new WardreeveException("the ID token belongs to another sign-in");
        if (strong && Json.Text(c, "acr") != "aal2") throw new WardreeveException("the person did not use two factors");
        if (after > 0 && !(Number(c, "auth_time") >= after - Skew)) throw new WardreeveException("the person did not sign in again");
        var r = new HttpRequestMessage(HttpMethod.Get, issuer + "/oauth/userinfo");
        r.Headers.Authorization = new("Bearer", t.AccessToken);
        var (a, text) = await FetchAsync(r, cancel).ConfigureAwait(false);
        var info = (int)a.StatusCode == 200 ? Json.Parse(text) : null;
        if (Json.Text(c, "sub") is not { Length: > 0 } sub || Json.Text(info, "sub") != sub) throw new WardreeveException("the user information cannot be had"); // OpenID Connect Core §5.3.2
        var all = new Dictionary<string, JsonElement>();
        foreach (var p in c.EnumerateObject().Concat(info!.Value.EnumerateObject())) all[p.Name] = p.Value;
        var e = JsonSerializer.SerializeToElement(all);
        return new(sub, Json.Text(e, "sid") ?? "", Json.Text(e, "preferred_username") ?? "", Json.Text(e, "name") ?? "", Json.Text(e, "email") ?? "", e.TryGetProperty("email_verified", out var v) && v.ValueKind == JsonValueKind.True, Json.Strings(e, "groups"), Json.Strings(e, "roles"), e, t);
    }

    /// <summary>The address that ends the person's session and then leads back. With the ID token of the sign-in, Wardreeve does not ask again whether they want that.</summary>
    public string SignOutUrl(string back, string? idToken = null) => issuer + "/oauth/logout?" + Query([("client_id", o.ClientId), ("post_logout_redirect_uri", back), .. idToken is null ? Array.Empty<(string, string)>() : [("id_token_hint", idToken)]]);

    /// <summary>Wardreeve's own page where people manage passkeys, password, second factors and sessions, for applications without one; see Account. It
    /// leads back to the home page that is registered for the client (client_uri).</summary>
    public string AccountUrl => issuer + "/account/?" + Query([("from", o.ClientId)]);

    /// <summary>What an API says about itself, so that programs which know only its address, such as assistants that use an MCP server, find the way
    /// to sign in (RFC 9728). The audience must be the https address of the API, exactly as its users write it.</summary>
    /// <param name="scopes">What they may ask for.</param>
    public Description Describe(params string[] scopes)
    {
        if (!Uri.TryCreate(o.Audience, UriKind.Absolute, out var u) || u.Scheme is not ("https" or "http") || u.Fragment != "") throw new InvalidOperationException($"wardreeve: the audience \"{o.Audience}\" is not the address of an API");
        return new(new Uri(u.GetLeftPart(UriPartial.Authority) + "/.well-known/oauth-protected-resource" + u.AbsolutePath.TrimEnd('/') + u.Query), JsonSerializer.Serialize(Json.Of(("resource", o.Audience), ("authorization_servers", new[] { issuer }), ("bearer_methods_supported", new[] { "header" }), ("scopes_supported", scopes.Length > 0 ? scopes : null)), Json.Options));
    }
}
