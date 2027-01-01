using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Wardreeve;

/// <summary>An object, a person or a group by type and ID.</summary>
public sealed record Ref(string Type, string Id);

/// <summary>What somebody wants to act on. The type is application.type, such as docs.document.</summary>
public sealed record Resource(string Type, string Id)
{
    /// <summary>What policies may want to know about it.</summary>
    public IReadOnlyDictionary<string, object?>? Attributes { get; init; }

    /// <summary>Objects that it lies in, if no relationship says so.</summary>
    public IReadOnlyList<Ref>? Parents { get; init; }
}

/// <summary>May somebody do this? Give the person's access token, or the ID of a user or service as Principal.</summary>
public sealed record Question(string Action, Resource Resource)
{
    /// <summary>The person's access token: identity and sign-in are taken from it.</summary>
    public string? Token { get; init; }

    /// <summary>Or the ID of a user or service.</summary>
    public string? Principal { get; init; }

    /// <summary>What policies may want to know about the request.</summary>
    public IReadOnlyDictionary<string, object?>? Context { get; init; }

    /// <summary>The kinds of obligations that this application carries out.</summary>
    public IReadOnlyList<string>? Supports { get; init; }

    /// <summary>A signed capability that the caller brought.</summary>
    public string? Capability { get; init; }

    /// <summary>The person whose delegation is used.</summary>
    public string? OnBehalfOf { get; init; }

    /// <summary>Asks for the reasons in detail.</summary>
    public bool? Explain { get; init; }

    /// <summary>Without the token: secrets do not belong in a log.</summary>
    public override string ToString() => $"Question {{ {Action} {Resource.Type}:{Resource.Id} }}";
}

/// <summary>Something to be done with a permit, or something that would turn a refusal into one.</summary>
public sealed record Obligation(string Kind)
{
    /// <summary>What exactly, such as the names of fields.</summary>
    public IReadOnlyList<string> Args { get; init => field = value ?? []; } = [];
}

/// <summary>The answer. Only Allowed permits anything, together with its obligations.</summary>
public sealed record Decision
{
    /// <summary>Whether it may be done.</summary>
    public required bool Allowed { get; init; }

    /// <summary>allow, deny or indeterminate.</summary>
    public string Result { get; init => field = value ?? ""; } = "";

    /// <summary>Why, as a code.</summary>
    public string Reason { get; init => field = value ?? ""; } = "";

    /// <summary>Why, for the person, if a policy has a text for it.</summary>
    public string Message { get; init => field = value ?? ""; } = "";

    /// <summary>What would turn a refusal into a permit.</summary>
    public IReadOnlyList<Obligation> Required { get; init => field = value ?? []; } = [];

    /// <summary>What must be done with a permit.</summary>
    public IReadOnlyList<Obligation> Obligations { get; init => field = value ?? []; } = [];

    /// <summary>The state that the answer comes from.</summary>
    public string Revision { get; init => field = value ?? ""; } = "";

    /// <summary>The version of the policies.</summary>
    public int PolicyVersion { get; init; }

    /// <summary>The reasons in detail, if they were asked for.</summary>
    public JsonElement? Explanation { get; init; }

    /// <summary>
    /// What the obligations mask_fields and limit_fields leave of a record: hidden fields are null, and if only some may be shown, the
    /// others are missing. Name both kinds in Supports. Only fields at the top are looked at. A refusal shows nothing: it throws.
    /// </summary>
    public Dictionary<string, object?> Visible(IReadOnlyDictionary<string, object?> record)
    {
        ArgumentNullException.ThrowIfNull(record);
        if (!Allowed) throw new InvalidOperationException("a refusal shows nothing");
        // More than one of a kind, if several permits let a request through.
        var only = Obligations.Where(o => o.Kind == "limit_fields").ToList(); // one without Args: two policies have no field in common, so nothing is left
        var hidden = Obligations.Where(o => o.Kind == "mask_fields").ToList();
        if (hidden.Any(o => o.Args.Count == 0)) throw new InvalidOperationException("the decision does not say which fields to hide");
        return record.Where(x => only.All(o => o.Args.Contains(x.Key))).ToDictionary(x => x.Key, x => hidden.Any(o => o.Args.Contains(x.Key)) ? null : x.Value);
    }
}

/// <summary>A filter for the application's own query: one of Ids; or all, or inside one of Under, but then neither one of Except nor inside one. Check the conditional ones one by one, also if All or Under would include them. <see cref="Allows"/> does this for one object.</summary>
public sealed record Objects
{
    /// <summary>Every object of the type.</summary>
    public bool All { get; init; }

    /// <summary>Every one, but each has to be checked.</summary>
    public bool AllConditional { get; init; }

    /// <summary>These.</summary>
    public IReadOnlyList<string> Ids { get; init => field = value ?? []; } = [];

    /// <summary>These, but each has to be checked.</summary>
    public IReadOnlyList<string> ConditionalIds { get; init => field = value ?? []; } = [];

    /// <summary>What lies in these.</summary>
    public IReadOnlyList<Ref> Under { get; init => field = value ?? []; } = [];

    /// <summary>What lies in these, but each has to be checked.</summary>
    public IReadOnlyList<Ref> UnderConditional { get; init => field = value ?? []; } = [];

    /// <summary>Not these, nor what lies in them.</summary>
    public IReadOnlyList<Ref> Except { get; init => field = value ?? []; } = [];

    /// <summary>Whether the list ends here. If not, there is more than it could hold.</summary>
    public required bool Complete { get; init; }

    /// <summary>The state that the answer comes from.</summary>
    public string Revision { get; init => field = value ?? ""; } = "";

    /// <summary>Whether an object is in the list. null: only a check can tell.</summary>
    /// <param name="item">The object.</param>
    /// <param name="inside">Everything that it lies in, also the outer containers.</param>
    public bool? Allows(Ref item, params IReadOnlyCollection<Ref> inside)
    {
        ArgumentNullException.ThrowIfNull(item);
        ArgumentNullException.ThrowIfNull(inside);
        bool under = Under.Any(inside.Contains), maybe = UnderConditional.Any(inside.Contains), refused = Except.Any(inside.Contains);
        if (Ids.Contains(item.Id)) return refused || maybe ? null : true; // perhaps Wardreeve did not know that it lies there
        if (ConditionalIds.Contains(item.Id) || !Complete) return null;
        if (refused || Except.Contains(item)) return under || maybe ? null : false; // what it lies in disagrees
        return maybe || AllConditional ? null : All || under;
    }
}

/// <summary>A user, the members of a group (type group, relation member), or another object.</summary>
public sealed record Subject(string Type, string Id, string? Relation = null);

/// <summary>A subject has a relation to an object.</summary>
public sealed record Relationship(Ref Object, string Relation, Subject Subject)
{
    /// <summary>When it ends by itself.</summary>
    public DateTimeOffset? ExpiresAt { get; init; }
}

/// <summary>An access token that is good.</summary>
/// <param name="Subject">The only stable name of the person or service.</param>
/// <param name="Scopes">What the token may be used for.</param>
/// <param name="Claims">All it says.</param>
public sealed record AccessToken(string Subject, IReadOnlyList<string> Scopes, JsonElement Claims);

/// <summary>What to ask for when a person is sent to sign in.</summary>
/// <param name="Redirect">The application's address for the answer, as registered.</param>
public sealed record LoginOptions(string Redirect)
{
    /// <summary>What to learn about the person, and more.</summary>
    public string Scope { get; init; } = "openid profile email";

    /// <summary>With two factors.</summary>
    public bool Strong { get; init; }

    /// <summary>With a new sign-in.</summary>
    public bool Fresh { get; init; }

    /// <summary>With a sign-in that is not older.</summary>
    public TimeSpan? MaxAge { get; init; }

    /// <summary>Fails with login_required instead of showing a page.</summary>
    public bool Silent { get; init; }

    /// <summary>Shows the registration first, if the tenant allows it.</summary>
    public bool Create { get; init; }

    /// <summary>A username or email address to fill in.</summary>
    public string? Hint { get; init; }

    /// <summary>The language of the pages, such as "fr". What the person chose themselves comes first.</summary>
    public string? Language { get; init; }
}

/// <summary>A sign-in on its way. Keep it for this one browser, on the server or in an encrypted cookie, and give it to FinishAsync.
/// Whoever can change it can sign a person in to someone else's account.</summary>
public sealed record Login(string State, string Nonce, string Verifier, string Redirect, bool Strong = false, long After = 0)
{
    /// <summary>Without its secrets.</summary>
    public override string ToString() => nameof(Login);
}

/// <summary>The tokens of a person.</summary>
public sealed record Tokens
{
    /// <summary>For the API.</summary>
    public required string AccessToken { get; init; }

    /// <summary>Who it is; needed again for signing out.</summary>
    public string IdToken { get; init => field = value ?? ""; } = "";

    /// <summary>For new tokens, with the scope offline_access. It changes each time.</summary>
    public string RefreshToken { get; init => field = value ?? ""; } = "";

    /// <summary>Seconds that the access token is good for.</summary>
    public int ExpiresIn { get; init; }

    /// <summary>What was granted.</summary>
    public string Scope { get; init => field = value ?? ""; } = "";

    /// <summary>Without its secrets.</summary>
    public override string ToString() => nameof(Tokens);
}

/// <summary>The person who signed in. Subject is the only stable name.</summary>
public sealed record Identity(string Subject, string Session, string Username, string Name, string Email, bool EmailVerified, IReadOnlyList<string> Groups, IReadOnlyList<string> Roles, JsonElement Claims, Tokens Tokens);

/// <summary>Whom a back-channel logout is about. Without a session, end all of the subject's.</summary>
public sealed record SignedOut(string? Session, string? Subject);

/// <summary>What the API answered: a JSON value, or none, and the revision of the state.</summary>
public sealed record Answer(JsonElement? Body, string Revision);

/// <summary>What an API says about itself: the JSON to serve, to everybody, at the address.</summary>
public sealed record Description(Uri Address, string Json);

/// <summary>One request to the API and what came back. It holds no token and no body.</summary>
/// <param name="Method">Of HTTP.</param>
/// <param name="Path">Without the address of the tenant.</param>
/// <param name="Attempt">1 for the first.</param>
/// <param name="Status">0 without an answer.</param>
/// <param name="RequestId">Under which the server's log and audit log have it.</param>
/// <param name="Duration">Until the answer was there.</param>
/// <param name="Error">Of the connection.</param>
public sealed record Exchange(string Method, string Path, int Attempt, int Status, string RequestId, TimeSpan Duration, Exception? Error);

/// <summary>Something went wrong. It is never a permit. Status is 0 if the server did not refuse but could not be reached or understood.</summary>
public class WardreeveException : Exception
{
    /// <summary>For something that is not the server's refusal.</summary>
    public WardreeveException(string message, Exception? cause = null) : base("wardreeve: " + message, cause) { }

    internal WardreeveException(int status, JsonElement? body, string requestId) : base($"wardreeve: {Json.Text(body, "detail") ?? "the server answered with an error"} ({Json.Text(body, "code") ?? "http"}, {status})")
    {
        Status = status;
        RequestId = requestId;
        Code = Json.Text(body, "code") ?? "http";
        Detail = Json.Text(body, "detail") ?? "";
        if (body is { ValueKind: JsonValueKind.Object } o && o.TryGetProperty("required", out var r) && r.ValueKind == JsonValueKind.Array) Required = r.Deserialize<List<Obligation>>(Json.Options) ?? [];
    }

    /// <summary>Of HTTP, or 0.</summary>
    public int Status { get; }

    /// <summary>What a program can go by.</summary>
    public string Code { get; } = "";

    /// <summary>The reason in the reader's language.</summary>
    public string Detail { get; } = "";

    /// <summary>Under which the server's log has the request.</summary>
    public string RequestId { get; } = "";

    /// <summary>What the person would have to do.</summary>
    public IReadOnlyList<Obligation> Required { get; } = [];
}

/// <summary>A token is not good, for whatever reason.</summary>
public sealed class TokenException : WardreeveException
{
    internal TokenException(Exception? cause = null) : base("the token is not valid", cause) { }
}

/// <summary>A message that is not from Wardreeve, or not of these minutes. Answer it with 400.</summary>
public sealed class WebhookException : WardreeveException
{
    internal WebhookException() : base("the message of the webhook is not genuine") { }
}

/// <summary>What a webhook tells. Delivery is at least once: ignore an ID that you have seen.</summary>
/// <param name="Id">The same if the message is repeated.</param>
/// <param name="Type">Such as user.created.</param>
/// <param name="At">When it happened.</param>
/// <param name="Actor">Who did it.</param>
/// <param name="Target">What it was done to.</param>
/// <param name="Outcome">Such as ok.</param>
/// <param name="Data">What belongs to this type.</param>
public sealed record WebhookEvent(string Id, string Type, DateTimeOffset At, string? Actor, string? Target, string? Outcome, JsonElement Data)
{
    /// <summary>Reads a message of a webhook.</summary>
    /// <param name="secret">As it was shown when the webhook was made (whsec_...).</param>
    /// <param name="header">Gives a header of the request by its name, such as name => request.Headers[name].</param>
    /// <param name="body">Of the request, as it came.</param>
    /// <exception cref="WebhookException">It is not from Wardreeve, or not of these minutes.</exception>
    public static WebhookEvent Read(string secret, Func<string, string?> header, ReadOnlySpan<byte> body)
    {
        ArgumentNullException.ThrowIfNull(secret);
        ArgumentNullException.ThrowIfNull(header);
        var coded = secret.StartsWith("whsec_", StringComparison.Ordinal) ? secret[6..] : secret;
        var key = new byte[coded.Length];
        if (!Convert.TryFromBase64String(coded, key, out var n) || n == 0) throw new ArgumentException("wardreeve: this is no secret of a webhook", nameof(secret));
        var at = header("webhook-timestamp") ?? "";
        if (!long.TryParse(at, NumberStyles.None, CultureInfo.InvariantCulture, out var seconds) || Math.Abs((decimal)DateTimeOffset.UtcNow.ToUnixTimeSeconds() - seconds) > 300) throw new WebhookException();
        var want = Encoding.UTF8.GetBytes("v1," + Convert.ToBase64String(HMACSHA256.HashData(key.AsSpan(0, n), [.. Encoding.UTF8.GetBytes($"{header("webhook-id")}.{at}."), .. body])));
        foreach (var s in (header("webhook-signature") ?? "").Split(' ')) // two while a secret changes
        {
            if (!CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(s), want)) continue;
            try { if (JsonSerializer.Deserialize<WebhookEvent>(body, Json.Options) is { Type.Length: > 0 } e) return e; }
            catch (JsonException) { }
        }
        throw new WebhookException();
    }
}

/// <summary>A refusal by the token or authorization endpoint. Only invalid_grant means that a session is over.</summary>
public sealed class OAuthException : WardreeveException
{
    internal OAuthException(string error, string? detail) : base($"{detail} ({error})") => Error = error;

    /// <summary>The code of the error, such as access_denied.</summary>
    public string Error { get; }
}

static class Json
{
    public static readonly JsonSerializerOptions Options = new(JsonSerializerDefaults.Web) { PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower, DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull };

    public static JsonElement? Parse(string s)
    {
        if (string.IsNullOrWhiteSpace(s)) return null;
        try { return JsonElement.Parse(s); }
        catch (JsonException) { return null; }
    }

    public static string? Text(JsonElement? o, string name) => o is { ValueKind: JsonValueKind.Object } x && x.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;

    public static bool Has(JsonElement o, string name) => o.TryGetProperty(name, out var v) && v.ValueKind != JsonValueKind.Null;

    public static IReadOnlyList<string> Strings(JsonElement? o, string name) => o is { ValueKind: JsonValueKind.Object } x && x.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.Array ? [.. v.EnumerateArray().Where(s => s.ValueKind == JsonValueKind.String).Select(s => s.GetString()!)] : [];

    /// <summary>An object of what is set.</summary>
    public static Dictionary<string, object?> Of(params (string Name, object? Value)[] all) => all.Where(x => x.Value is not null and not "" and not false).ToDictionary(x => x.Name, x => x.Value);
}
