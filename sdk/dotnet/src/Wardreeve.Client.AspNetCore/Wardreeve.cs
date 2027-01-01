using System.Diagnostics;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Security.Claims;
using System.Text.Encodings.Web;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Authorization.Policy;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Wardreeve.AspNetCore;

/// <summary>How requests with access tokens are answered.</summary>
public sealed class WardreeveBearerOptions : AuthenticationSchemeOptions
{
    /// <summary>The application serves what WardreeveClient.Describe returns (see MapWardreeveDescription), so that a refusal can name it.</summary>
    public bool Described { get; set; }
}

/// <summary>Wardreeve in an ASP.NET Core application.</summary>
public static class WardreeveExtensions
{
    /// <summary>The scheme for access tokens.</summary>
    public const string Scheme = "Wardreeve";

    /// <summary>Adds a WardreeveClient, a scheme that takes access tokens from the header Authorization, and what RequireAccess needs. The scheme is the
    /// default one if the application names no other. Without a RequestId of your own, the ID of the trace goes to Wardreeve's log.</summary>
    public static AuthenticationBuilder AddWardreeve(this IServiceCollection services, Action<WardreeveOptions> configure, Action<WardreeveBearerOptions>? bearer = null)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);
        services.AddSingleton(_ =>
        {
            var o = new WardreeveOptions { RequestId = () => Activity.Current?.TraceId.ToString() };
            configure(o);
            return new WardreeveClient(o);
        });
        services.AddSingleton<IAuthorizationHandler, AccessHandler>();
        services.AddSingleton<IAuthorizationMiddlewareResultHandler, Answers>();
        services.AddAuthorization();
        return services.AddAuthentication(Scheme).AddScheme<WardreeveBearerOptions, BearerHandler>(Scheme, bearer);
    }

    /// <summary>Lets a request through if whoever makes it may do the action on the resource whose ID is in the route.</summary>
    /// <param name="endpoint">The endpoint.</param>
    /// <param name="action">Such as "read".</param>
    /// <param name="type">Such as "docs.document".</param>
    /// <param name="key">The name of the route value with the ID.</param>
    /// <param name="supports">The kinds of obligations that the endpoint carries out; see GetDecision.</param>
    public static TBuilder RequireAccess<TBuilder>(this TBuilder endpoint, string action, string type, string key = "id", params string[] supports) where TBuilder : IEndpointConventionBuilder =>
        endpoint.RequireAuthorization(new RequireAccessAttribute(action, type, key) { Supports = supports });

    /// <summary>The permit that let this request through, with its obligations; null if RequireAccess did not ask.</summary>
    public static Decision? GetDecision(this HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        return context.Items[typeof(Decision)] as Decision;
    }

    /// <summary>The subject of the person or service, if Wardreeve named it: by an access token, or by ToPrincipal after a sign-in.</summary>
    public static string? GetSubject(this ClaimsPrincipal user, WardreeveClient wardreeve)
    {
        ArgumentNullException.ThrowIfNull(user);
        ArgumentNullException.ThrowIfNull(wardreeve);
        return Known(user, wardreeve)?.Value;
    }

    /// <summary>The claim that names the subject. Another issuer's "sub" is somebody else, even with the same value.</summary>
    internal static Claim? Known(ClaimsPrincipal user, WardreeveClient wardreeve) => user.Identities.Where(i => i.IsAuthenticated).SelectMany(i => i.Claims).FirstOrDefault(c => c.Type == "sub" && c.Issuer == wardreeve.Issuer);

    /// <summary>The person, for HttpContext.SignInAsync with a cookie scheme of your own. RequireAccess then asks about them. It holds no tokens.</summary>
    public static ClaimsPrincipal ToPrincipal(this Identity person, WardreeveClient wardreeve, string authenticationType = "Cookies")
    {
        ArgumentNullException.ThrowIfNull(person);
        ArgumentNullException.ThrowIfNull(wardreeve);
        List<Claim> all = [New("sub", person.Subject), New("sid", person.Session), New("preferred_username", person.Username), New("name", person.Name), New("email", person.Email), .. person.Groups.Select(g => New("groups", g)), .. person.Roles.Select(r => New("roles", r))];
        return new(new ClaimsIdentity(all.Where(c => c.Value != ""), authenticationType, "name", "roles"));

        Claim New(string type, string value) => new(type, value, ClaimValueTypes.String, wardreeve.Issuer);
    }

    /// <summary>Serves what the API says about itself, so that programs which know only its address find the way to sign in (RFC 9728).</summary>
    public static IEndpointConventionBuilder MapWardreeveDescription(this IEndpointRouteBuilder endpoints, params string[] scopes)
    {
        ArgumentNullException.ThrowIfNull(endpoints);
        var d = endpoints.ServiceProvider.GetRequiredService<WardreeveClient>().Describe(scopes);
        return endpoints.MapGet(d.Address.AbsolutePath, () => Results.Text(d.Json, "application/json")).AllowAnonymous();
    }
}

/// <summary>Lets a request through if whoever makes it may do the action on the resource whose ID is in the route. For controllers, their actions, and endpoints.
/// Several must all be fulfilled. An error is never a permit: without an answer from Wardreeve the request ends with 503.</summary>
/// <param name="action">Such as "read".</param>
/// <param name="type">Such as "docs.document".</param>
/// <param name="key">The name of the route value with the ID.</param>
[AttributeUsage(AttributeTargets.Class | AttributeTargets.Method, AllowMultiple = true)]
public sealed class RequireAccessAttribute(string action, string type, string key = "id") : AuthorizeAttribute, IAuthorizationRequirement, IAuthorizationRequirementData
{
    /// <summary>What is to be done.</summary>
    public string Action { get; } = action;

    /// <summary>To an object of this type.</summary>
    public string Type { get; } = type;

    /// <summary>The name of the route value with the ID.</summary>
    public string Key { get; } = key;

    /// <summary>The kinds of obligations that the endpoint carries out; see GetDecision.</summary>
    [SuppressMessage("Performance", "CA1819", Justification = "An attribute can have nothing else.")]
    public string[] Supports { get; set; } = [];

    /// <inheritdoc/>
    public IEnumerable<IAuthorizationRequirement> GetRequirements() => [this];
}

/// <summary>Why RequireAccess did not let a request through.</summary>
public sealed class AccessRefusal : AuthorizationFailureReason
{
    internal AccessRefusal(IAuthorizationHandler handler, Decision? decision, bool byToken) : base(handler, decision?.Message is { Length: > 0 } m ? m : decision is null ? "Access cannot be decided right now." : "You may not do this.") => (Decision, ByToken) = (decision, byToken);

    internal bool ByToken { get; }

    /// <summary>The refusal; null if there was no answer.</summary>
    public Decision? Decision { get; }
}

sealed partial class AccessHandler(WardreeveClient wardreeve, ILogger<AccessHandler> log) : AuthorizationHandler<RequireAccessAttribute>
{
    protected override async Task HandleRequirementAsync(AuthorizationHandlerContext context, RequireAccessAttribute requirement)
    {
        if (context.User.Identities.All(i => !i.IsAuthenticated)) return; // they are asked to sign in
        if (context.Resource is not HttpContext http || http.GetRouteValue(requirement.Key) is not { } value || Convert.ToString(value, CultureInfo.InvariantCulture) is not { Length: > 0 } id) throw new InvalidOperationException($"wardreeve: this endpoint has no route value \"{requirement.Key}\" to ask about");
        var subject = WardreeveExtensions.Known(context.User, wardreeve);
        var token = subject?.Subject?.BootstrapContext as string; // it says more than the ID: how and when they signed in, and whether that still counts
        if (subject is null)
        {
            context.Fail(new AuthorizationFailureReason(this, "Wardreeve does not know this person."));
            return;
        }
        var question = new Question(requirement.Action, new(requirement.Type, id)) { Token = token, Principal = token is null ? subject.Value : null, Supports = requirement.Supports };
        Decision d;
        try { d = await wardreeve.CheckAsync(question, http.RequestAborted); }
        catch (WardreeveException e)
        {
            NoAnswer(log, e, question);
            context.Fail(new AccessRefusal(this, null, token is not null));
            return;
        }
        if (d.Allowed)
        {
            http.Items[typeof(Decision)] = http.GetDecision() is { } before ? d with { Obligations = [.. before.Obligations, .. d.Obligations] } : d;
            context.Succeed(requirement);
        }
        else context.Fail(new AccessRefusal(this, d, token is not null));
    }

    [LoggerMessage(1, LogLevel.Error, "Wardreeve gave no answer to {Question}")]
    static partial void NoAnswer(ILogger log, Exception e, Question question);
}

/// <summary>Turns refusals into answers for programs: 403 with the reason, 401 if the person could sign in again for it (RFC 9470), 503 without a decision.
/// People who came with a cookie see what their scheme shows to those who may not, except without a decision.</summary>
sealed class Answers : IAuthorizationMiddlewareResultHandler
{
    readonly AuthorizationMiddlewareResultHandler otherwise = new();

    public Task HandleAsync(RequestDelegate next, HttpContext context, AuthorizationPolicy policy, PolicyAuthorizationResult authorizeResult)
    {
        var all = authorizeResult.AuthorizationFailure?.FailureReasons.OfType<AccessRefusal>().ToList() ?? [];
        if (!authorizeResult.Forbidden || all.Count == 0) return otherwise.HandleAsync(next, context, policy, authorizeResult);
        var r = all.Find(x => x.Decision is null) ?? all[0];
        if (r.Decision is null) return Problem(context, 503, "unavailable", r.Message);
        if (!r.ByToken) return otherwise.HandleAsync(next, context, policy, authorizeResult);
        foreach (var o in r.Decision.Required)
        {
            var how = o.Kind == "require_aal" ? "acr_values=\"aal2\"" : o is { Kind: "reauthenticate", Args: [var age] } && int.TryParse(age, NumberStyles.None, CultureInfo.InvariantCulture, out var seconds) ? $"max_age=\"{seconds}\"" : null;
            if (how is null) continue;
            context.Response.Headers.WWWAuthenticate = "Bearer error=\"insufficient_user_authentication\", " + how;
            return Problem(context, 401, "step_up_required", r.Message);
        }
        return Problem(context, 403, r.Decision.Reason, r.Message);
    }

    internal static Task Problem(HttpContext context, int status, string code, string detail)
    {
        context.Response.StatusCode = status;
        return context.Response.WriteAsJsonAsync(new { type = "about:blank", title = Microsoft.AspNetCore.WebUtilities.ReasonPhrases.GetReasonPhrase(status), status, code, detail }, (JsonSerializerOptions?)null, "application/problem+json", context.RequestAborted);
    }
}

sealed class BearerHandler(IOptionsMonitor<WardreeveBearerOptions> options, ILoggerFactory logger, UrlEncoder encoder, WardreeveClient wardreeve) : AuthenticationHandler<WardreeveBearerOptions>(options, logger, encoder)
{
    internal const string Token = "access_token";

    protected override async Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        var h = Request.Headers.Authorization.ToString();
        if (!h.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase) || h[7..].Trim() is not { Length: > 0 } token) return AuthenticateResult.NoResult();
        AccessToken a;
        try { a = await wardreeve.VerifyAsync(token, Context.RequestAborted); }
        catch (WardreeveException e) { return AuthenticateResult.Fail(e); }
        var identity = new ClaimsIdentity(Scheme.Name, "sub", "roles") { BootstrapContext = token };
        foreach (var c in a.Claims.EnumerateObject())
        {
            if (c.Name == "scope") continue;
            if (c.Value.ValueKind == JsonValueKind.String) Add(c.Name, c.Value.GetString()!);
            else if (c.Value.ValueKind == JsonValueKind.Array)
                foreach (var v in c.Value.EnumerateArray().Where(v => v.ValueKind == JsonValueKind.String)) Add(c.Name, v.GetString()!);
            else Add(c.Name, c.Value.GetRawText());
        }
        foreach (var s in a.Scopes) Add("scope", s);
        var p = new AuthenticationProperties();
        p.StoreTokens([new() { Name = Token, Value = token }]);
        return AuthenticateResult.Success(new(new(identity), p, Scheme.Name));

        void Add(string type, string value) => identity.AddClaim(new(type, value, ClaimValueTypes.String, wardreeve.Issuer));
    }

    protected override async Task HandleChallengeAsync(AuthenticationProperties properties)
    {
        var failure = (await HandleAuthenticateOnceSafeAsync()).Failure;
        if (failure is not null and not TokenException)
        {
            await Answers.Problem(Context, 503, "unavailable", "Access tokens cannot be checked right now.");
            return;
        }
        List<string> parts = [];
        if (failure is not null) parts.Add("error=\"invalid_token\"");
        if (Options.Described) parts.Add($"resource_metadata=\"{wardreeve.Describe().Address}\"");
        Response.Headers.WWWAuthenticate = ("Bearer " + string.Join(", ", parts)).TrimEnd();
        await Answers.Problem(Context, 401, "invalid_token", failure is null ? "An access token is needed." : "The access token is not valid.");
    }

    protected override Task HandleForbiddenAsync(AuthenticationProperties properties) => Answers.Problem(Context, 403, "forbidden", "You may not do this.");
}
