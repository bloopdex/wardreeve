#:project ../src/Wardreeve.Client
#:property PublishAot=false
// Gives a person a document and asks whether they may read it. In a project of your own: dotnet add package Wardreeve.Client
using Wardreeve;

static string Env(string name) => Environment.GetEnvironmentVariable(name) ?? throw new InvalidOperationException(name + " is not set");
using var wardreeve = new WardreeveClient(new() { Issuer = Env("WARDREEVE_ISSUER"), ClientId = Env("WARDREEVE_CLIENT_ID"), ClientSecret = Env("WARDREEVE_CLIENT_SECRET") });
var person = Env("WARDREEVE_PERSON"); // the ID of a user, as in "sub"

await wardreeve.WriteAsync("docs", add: [new(new("docs.document", "1"), "owner", new("user", person))]);

// Throws if there is no answer: an error is never a permit.
var decision = await wardreeve.CheckAsync(new("read", new("docs.document", "1")) { Principal = person }); // or Token
Console.WriteLine($"allowed: {decision.Allowed.ToString().ToLowerInvariant()} {decision.Reason}");
