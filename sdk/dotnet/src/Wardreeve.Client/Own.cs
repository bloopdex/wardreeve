using System.Text.Json;

namespace Wardreeve;

/// <summary>What the application knows about the browser that it serves. Limits, risk rules, mails and the audit log go by it.</summary>
/// <param name="Ip">Its address.</param>
/// <param name="UserAgent">Its header User-Agent.</param>
/// <param name="Device">A random value of at least 20 characters that the application keeps in a cookie of this browser.</param>
/// <param name="Languages">Its header Accept-Language, or the language of the application's pages: reasons come in it.</param>
public sealed record Browser(string? Ip = null, string? UserAgent = null, string? Device = null, string? Languages = null)
{
    internal Dictionary<string, object?> Json() => Wardreeve.Json.Of(("ip", Ip), ("user_agent", UserAgent), ("device", Device));
}

/// <summary>A sign-in on the application's own pages. Keep it on the server, or in an encrypted cookie, for this one browser.</summary>
public sealed record Attempt(string Flow, string Nonce, string Verifier, bool Strong)
{
    /// <summary>Without its secrets.</summary>
    public override string ToString() => nameof(Attempt);
}

/// <summary>An account elsewhere that people can sign in with.</summary>
/// <param name="Id">Of the connection.</param>
/// <param name="Slug">Its short name.</param>
/// <param name="Name">For people.</param>
/// <param name="Kind">Whose sign it is, for an icon: google, github, microsoft, okta, oidc for any other ...</param>
public sealed record Provider(string Id, string Slug, string Name, string Kind)
{
    internal static IReadOnlyList<Provider> List(JsonElement? o, string name) =>
        o is { ValueKind: JsonValueKind.Object } x && x.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.Array ? [.. v.EnumerateArray().Select(p => new Provider(Json.Text(p, "id") ?? "", Json.Text(p, "slug") ?? "", Json.Text(p, "name") ?? "", Json.Text(p, "provider") ?? ""))] : [];
}

/// <summary>Where a sign-in on the application's own pages stands, for its page to show.</summary>
public sealed record Stage
{
    /// <summary>To be kept for this browser; null when it is over.</summary>
    public Attempt? Attempt { get; init; }

    /// <summary>identify, second, confirm_email, password, enroll, blocked, done or linked.</summary>
    public required string Step { get; init; }

    /// <summary>What the answer may be now: password, passkey, email, provider, totp, sms, recovery, new_password, enroll_passkey, enroll_totp.</summary>
    public IReadOnlyList<string> Methods { get; init; } = [];

    /// <summary>login, invite or recover.</summary>
    public string Kind { get; init; } = "";

    /// <summary>Once it is known who it is; else empty.</summary>
    public string Username { get; init; } = "";

    /// <summary>Once it is known who it is; else empty.</summary>
    public string Name { get; init; } = "";

    /// <summary>Accounts elsewhere that people can sign in with.</summary>
    public IReadOnlyList<Provider> Providers { get; init; } = [];

    /// <summary>People can register themselves.</summary>
    public bool SignUp { get; init; }

    /// <summary>Characters that a password must have.</summary>
    public int MinPassword { get; init; }

    /// <summary>Of a new second factor: show them once.</summary>
    public IReadOnlyList<string> RecoveryCodes { get; init; } = [];

    /// <summary>When it is done; else null.</summary>
    public Identity? Person { get; init; }

    /// <summary>Without its secrets.</summary>
    public override string ToString() => $"Stage {{ {Step} }}";
}

/// <summary>Answers a step of a sign-in with one of its methods.</summary>
public sealed class Reply
{
    internal readonly Dictionary<string, object?> Json;

    Reply(params (string, object?)[] all) => Json = all.Where(x => x.Item2 is not null).ToDictionary(x => x.Item1, x => x.Item2);

    /// <summary>Login is a username or email address, or null if it is known who it is.</summary>
    public static Reply Password(string? login, string password) => new(("method", "password"), ("login", login), ("password", password));

    /// <summary>Method is totp, sms, email or recovery.</summary>
    public static Reply Code(string method, string code) => new(("method", method), ("code", code));

    /// <summary>With what the browser returned.</summary>
    public static Reply Passkey(JsonElement response) => new(("method", "passkey"), ("response", response));

    /// <summary>After an invitation or a recovery.</summary>
    public static Reply NewPassword(string password) => new(("method", "new_password"), ("password", password));

    /// <summary>With a name for the new passkey and what the browser returned.</summary>
    public static Reply EnrollPasskey(string name, JsonElement response) => new(("method", "enroll_passkey"), ("name", name), ("response", response));

    /// <summary>With the first code of the new authenticator app.</summary>
    public static Reply EnrollTotp(string code) => new(("method", "enroll_totp"), ("code", code));

    /// <summary>With the query that came from the provider to the return address.</summary>
    public static Reply Provider(IReadOnlyDictionary<string, string> query) => new(("method", "provider"), ("query", query));
}

/// <summary>What a sign-in on the application's own pages is for.</summary>
/// <param name="Scope">What to learn about the person, and more.</param>
public sealed record Wanted(string Scope = "openid profile email")
{
    /// <summary>With two factors.</summary>
    public bool Strong { get; init; }

    /// <summary>The API that the access token is for, if not the application's own.</summary>
    public string? Resource { get; init; }

    /// <summary>For BeginAsync: a username or email address.</summary>
    public string? Hint { get; init; }

    /// <summary>For BeginAsync: of somebody who is signed in. They confirm that it is them, and their session goes on.</summary>
    public string? AccessToken { get; init; }

    /// <summary>Without the token.</summary>
    public override string ToString() => $"Wanted {{ {Scope} }}";
}

/// <summary>What became of a link: its purpose, what happened, and how it goes on, if it does.</summary>
public sealed record Opened(string Purpose, string Done, Stage? Stage);

/// <summary>Signs people in, registers them and gets them back in on the application's own pages. All of this happens on the application's
/// server; the browser sees only what the application shows. The client needs the scope login, in its registration and in
/// WardreeveOptions.Scopes. A WardreeveException has the code "wrong" if the answer was, "too_many_attempts" after too many, and
/// "login_expired" if the person has to begin again.</summary>
/// <example><code>
/// var at = await wardreeve.SignIn(browser).BeginAsync(new("openid profile email account account.manage"));
/// // keep at.Attempt for this browser, show at.Methods, and with what the person gave:
/// at = await wardreeve.SignIn(browser).AnswerAsync(at.Attempt!, Reply.Password(login, password));
/// if (at.Person is not null) ... // signed in; otherwise show at.Step, such as "second"
/// </code></example>
public sealed class SignIn
{
    readonly WardreeveClient w;
    readonly Browser browser;

    internal SignIn(WardreeveClient w, Browser browser) => (this.w, this.browser) = (w, browser);

    async Task<JsonElement?> PostAsync(string path, Dictionary<string, object?> body, CancellationToken cancel)
    {
        body["browser"] = browser.Json();
        return await w.AsAsync(null, browser, HttpMethod.Post, "/api/v1/login" + path, body, cancel).ConfigureAwait(false);
    }

    static Dictionary<string, object?> Body(Wanted p, Attempt at) => Json.Of(("scope", p.Scope), ("nonce", at.Nonce), ("code_challenge", WardreeveClient.Challenge(at.Verifier)), ("acr_values", p.Strong ? "aal2" : null), ("resource", p.Resource));

    static Attempt New(Wanted p) => new("", WardreeveClient.RandomText(), WardreeveClient.RandomText(), p.Strong);

    async Task<Stage> StageAsync(Attempt at, JsonElement? s, CancellationToken cancel)
    {
        var step = Json.Text(s, "step") ?? throw new WardreeveException("the answer cannot be understood");
        Attempt? next = at;
        Identity? person = null;
        if (step == "done")
        {
            var t = await w.GrantAsync(new Dictionary<string, string> { ["grant_type"] = "authorization_code", ["code"] = Json.Text(s, "code") ?? "", ["code_verifier"] = at.Verifier }, cancel).ConfigureAwait(false);
            person = await w.PersonAsync(t, at.Nonce, at.Strong, 0, cancel).ConfigureAwait(false);
            next = null;
        }
        else if (step == "linked") next = null;
        else if (Json.Text(s, "flow") is { Length: > 0 } flow) next = at with { Flow = flow };
        var o = s!.Value;
        JsonElement? user = o.TryGetProperty("user", out var u) ? u : null;
        return new()
        {
            Attempt = next, Step = step, Methods = Json.Strings(s, "methods"), Kind = Json.Text(s, "kind") ?? "", Username = Json.Text(user, "username") ?? "", Name = Json.Text(user, "name") ?? "", Providers = Provider.List(s, "providers"),
            SignUp = o.TryGetProperty("sign_up", out var up) && up.ValueKind == JsonValueKind.True, MinPassword = o.TryGetProperty("min_password", out var n) && n.TryGetInt32(out var min) ? min : 0, RecoveryCodes = Json.Strings(s, "recovery_codes"), Person = person,
        };
    }

    /// <summary>Begins.</summary>
    public async Task<Stage> BeginAsync(Wanted wanted, CancellationToken cancel = default)
    {
        ArgumentNullException.ThrowIfNull(wanted);
        var at = New(wanted);
        var body = Body(wanted, at);
        if (wanted.Hint is not null) body["login_hint"] = wanted.Hint;
        if (wanted.AccessToken is not null) body["access_token"] = wanted.AccessToken;
        return await StageAsync(at, await PostAsync("", body, cancel).ConfigureAwait(false), cancel).ConfigureAwait(false);
    }

    /// <summary>Where it stands, for a page that was loaded again.</summary>
    public async Task<Stage> StepAsync(Attempt at, CancellationToken cancel = default)
    {
        ArgumentNullException.ThrowIfNull(at);
        return await StageAsync(at, await PostAsync("/step", Json.Of(("flow", at.Flow)), cancel).ConfigureAwait(false), cancel).ConfigureAwait(false);
    }

    /// <summary>What a method needs first: options for a passkey (passkey, enroll_passkey), key, uri and qr for an authenticator app
    /// (enroll_totp), or a code that goes out (email, sms). Login is for email, of somebody not yet known.</summary>
    public Task<JsonElement?> PrepareAsync(Attempt at, string method, string? login = null, CancellationToken cancel = default)
    {
        ArgumentNullException.ThrowIfNull(at);
        return PostAsync("/prepare", Json.Of(("flow", at.Flow), ("method", method), ("login", login)), cancel);
    }

    /// <summary>The address of a provider to send the browser to, or null if none speaks for the domain of the login.</summary>
    /// <param name="at">The sign-in.</param>
    /// <param name="slug">Of the provider, or null to find it by the login.</param>
    /// <param name="login">A username or email address.</param>
    /// <param name="returnTo">A redirect address of the client.</param>
    /// <param name="cancel">Gives up.</param>
    public async Task<string?> ProviderAsync(Attempt at, string? slug, string? login, string returnTo, CancellationToken cancel = default)
    {
        ArgumentNullException.ThrowIfNull(at);
        return Json.Text(await PostAsync("/prepare", Json.Of(("flow", at.Flow), ("method", "provider"), ("provider", slug), ("login", login), ("return_to", returnTo)), cancel).ConfigureAwait(false), "location") is { Length: > 0 } to ? to : null;
    }

    /// <summary>Answers the step.</summary>
    public async Task<Stage> AnswerAsync(Attempt at, Reply reply, CancellationToken cancel = default)
    {
        ArgumentNullException.ThrowIfNull(at);
        ArgumentNullException.ThrowIfNull(reply);
        return await StageAsync(at, await PostAsync("/answer", new(reply.Json) { ["flow"] = at.Flow }, cancel).ConfigureAwait(false), cancel).ConfigureAwait(false);
    }

    /// <summary>Registers somebody. A link to finish it goes to their address; the answer is the same if they already have an account.</summary>
    public Task RegisterAsync(string username, string email, string name, string password, CancellationToken cancel = default) => PostAsync("/register", Json.Of(("username", username), ("email", email), ("name", name), ("password", password)), cancel);

    /// <summary>Sends a recovery link, if there is such an account. The answer does not say.</summary>
    public Task RecoverAsync(string login, CancellationToken cancel = default) => PostAsync("/recover", Json.Of(("login", login)), cancel);

    /// <summary>What a link from a mail is for: invite, recover, signup or verify. Ask this when the page opens, and open the link after a click: mail scanners visit links too.</summary>
    public async Task<string> LookAsync(string token, CancellationToken cancel = default) => Json.Text(await PostAsync("/link", Json.Of(("token", token)), cancel).ConfigureAwait(false), "purpose") ?? "";

    /// <summary>Opens a link from a mail, once.</summary>
    public async Task<Opened> OpenAsync(string token, Wanted wanted, CancellationToken cancel = default)
    {
        ArgumentNullException.ThrowIfNull(wanted);
        var at = New(wanted);
        var body = Body(wanted, at);
        body["token"] = token;
        body["open"] = true;
        var r = await PostAsync("/link", body, cancel).ConfigureAwait(false);
        var login = r is { ValueKind: JsonValueKind.Object } o && o.TryGetProperty("login", out var l) && l.ValueKind == JsonValueKind.Object ? await StageAsync(at, l, cancel).ConfigureAwait(false) : null;
        return new(Json.Text(r, "purpose") ?? "", Json.Text(r, "done") ?? "", login);
    }

    /// <summary>Signs out: ends the session (Identity.Session), here and in other applications.</summary>
    public Task EndAsync(string session, CancellationToken cancel = default) => PostAsync("/end", Json.Of(("session", session)), cancel);
}

/// <summary>What the person must do before a change.</summary>
public enum Confirmation
{
    /// <summary>The error is about something else.</summary>
    None,

    /// <summary>Sign in again.</summary>
    SignIn,

    /// <summary>Sign in again with two factors.</summary>
    TwoFactors,
}

/// <summary>What to keep for this browser, and where to send it.</summary>
public sealed record Link(Attempt Attempt, string Location);

/// <summary>Somebody's own account, for the application's own pages about it. Reading needs the scope account of the person's token, changing how
/// they sign in account.manage and a sign-in within the last hour, with their second factor if they have one; see Confirm. Answers are as the
/// OpenAPI document describes them.</summary>
public sealed class Account
{
    readonly WardreeveClient w;
    readonly string token;
    readonly Browser browser;

    internal Account(WardreeveClient w, string token, Browser browser) => (this.w, this.token, this.browser) = (w, token, browser);

    /// <summary>Whether the error of a change means that the person must first confirm that it is them: SignIn(browser).BeginAsync with their access token, and then the change again.</summary>
    public static Confirmation Confirm(Exception error) =>
        error is not WardreeveException { Code: "step_up_required" } e ? Confirmation.None : e.Required.Any(o => o.Kind == "require_aal") ? Confirmation.TwoFactors : Confirmation.SignIn;

    /// <summary>Any other request of the API as this person.</summary>
    public Task<JsonElement?> CallAsync(HttpMethod method, string path, object? body = null, CancellationToken cancel = default) => w.AsAsync(token, browser, method, path, body, cancel);

    async Task<JsonElement> MeAsync(HttpMethod method, string path, object? body, CancellationToken cancel) => await CallAsync(method, "/api/v1/me" + path, body, cancel).ConfigureAwait(false) ?? default;

    Task<JsonElement> PostAsync(string path, object? body, CancellationToken cancel) => MeAsync(HttpMethod.Post, path, body ?? new { }, cancel);

    Task DeleteAsync(string path, CancellationToken cancel) => MeAsync(HttpMethod.Delete, path, null, cancel);

    static async Task<IReadOnlyList<string>> CodesAsync(Task<JsonElement> a) => Json.Strings(await a.ConfigureAwait(false), "recovery_codes");

    async Task<IReadOnlyList<JsonElement>> ItemsAsync(string path, CancellationToken cancel) => await MeAsync(HttpMethod.Get, path, null, cancel).ConfigureAwait(false) is { ValueKind: JsonValueKind.Object } o && o.TryGetProperty("items", out var v) && v.ValueKind == JsonValueKind.Array ? [.. v.EnumerateArray()] : [];

    /// <summary>user, factors, min_password and session.</summary>
    public Task<JsonElement> GetAsync(CancellationToken cancel = default) => MeAsync(HttpMethod.Get, "", null, cancel);

    /// <summary>Changes the name.</summary>
    public Task RenameAsync(string name, CancellationToken cancel = default) => MeAsync(HttpMethod.Patch, "", new { name }, cancel);

    /// <summary>Sets the language that the person reads, such as "fr"; empty for none.</summary>
    public Task SetLanguageAsync(string language, CancellationToken cancel = default) => MeAsync(HttpMethod.Patch, "", new { language }, cancel);

    /// <summary>Sends a link to a new address, which counts once the link was opened. Until then the old one stays.</summary>
    public Task SetEmailAsync(string email, CancellationToken cancel = default) => MeAsync(HttpMethod.Put, "/email", new { email }, cancel);

    /// <summary>Sends that link again.</summary>
    public Task VerifyEmailAsync(CancellationToken cancel = default) => PostAsync("/email/verify", null, cancel);

    /// <summary>Ends all other sessions.</summary>
    public Task SetPasswordAsync(string password, CancellationToken cancel = default) => MeAsync(HttpMethod.Put, "/password", new { password }, cancel);

    /// <summary>A passkey must remain.</summary>
    public Task RemovePasswordAsync(CancellationToken cancel = default) => DeleteAsync("/password", cancel);

    /// <summary>Returns options, for the browser, and ceremony, for AddPasskeyAsync.</summary>
    public Task<JsonElement> BeginPasskeyAsync(CancellationToken cancel = default) => PostAsync("/passkeys/options", null, cancel);

    /// <summary>The first second factor brings recovery codes, to be shown once.</summary>
    public Task<IReadOnlyList<string>> AddPasskeyAsync(string ceremony, string name, JsonElement response, CancellationToken cancel = default) => CodesAsync(PostAsync("/passkeys", new { ceremony, name, response }, cancel));

    /// <summary>Removes one.</summary>
    public Task RemovePasskeyAsync(string id, CancellationToken cancel = default) => DeleteAsync("/passkeys/" + Uri.EscapeDataString(id), cancel);

    /// <summary>The key for an authenticator app: key, uri, and qr, an image.</summary>
    public Task<JsonElement> BeginTotpAsync(CancellationToken cancel = default) => PostAsync("/totp", null, cancel);

    /// <summary>Takes the app's first code. The first second factor brings recovery codes, to be shown once.</summary>
    public Task<IReadOnlyList<string>> AddTotpAsync(string name, string code, CancellationToken cancel = default) => CodesAsync(PostAsync("/totp/confirm", new { name, code }, cancel));

    /// <summary>Removes one.</summary>
    public Task RemoveTotpAsync(string id, CancellationToken cancel = default) => DeleteAsync("/totp/" + Uri.EscapeDataString(id), cancel);

    /// <summary>The old ones stop working.</summary>
    public Task<IReadOnlyList<string>> NewRecoveryCodesAsync(CancellationToken cancel = default) => CodesAsync(PostAsync("/recovery-codes", null, cancel));

    /// <summary>Where the person is signed in.</summary>
    public Task<IReadOnlyList<JsonElement>> SessionsAsync(CancellationToken cancel = default) => ItemsAsync("/sessions", cancel);

    /// <summary>Ends one.</summary>
    public Task EndSessionAsync(string id, CancellationToken cancel = default) => DeleteAsync("/sessions/" + Uri.EscapeDataString(id), cancel);

    /// <summary>Ends every session and token but this one.</summary>
    public Task EndOtherSessionsAsync(CancellationToken cancel = default) => DeleteAsync("/sessions", cancel);

    /// <summary>Accounts elsewhere that sign this person in.</summary>
    public Task<IReadOnlyList<JsonElement>> LinkedAsync(CancellationToken cancel = default) => ItemsAsync("/identities", cancel);

    /// <summary>Providers that can be connected.</summary>
    public async Task<IReadOnlyList<Provider>> ProvidersAsync(CancellationToken cancel = default) => Provider.List(await MeAsync(HttpMethod.Get, "/connections", null, cancel).ConfigureAwait(false), "items");

    /// <summary>Begins connecting an account elsewhere. Give what comes back to SignIn.AnswerAsync with Reply.Provider.</summary>
    public async Task<Link> LinkAsync(string provider, string returnTo, CancellationToken cancel = default)
    {
        var r = await PostAsync("/identities", new { provider, return_to = returnTo, browser = browser.Json() }, cancel).ConfigureAwait(false);
        return new(new(Json.Text(r, "flow") ?? "", "", "", false), Json.Text(r, "location") ?? "");
    }

    /// <summary>Disconnects one, by the connection_id of what LinkedAsync returned.</summary>
    public Task UnlinkAsync(string connection, CancellationToken cancel = default) => DeleteAsync("/identities/" + Uri.EscapeDataString(connection), cancel);
}
