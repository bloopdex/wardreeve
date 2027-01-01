# Getting started

From nothing to an application that asks who may do what, on your own machine. Wardreeve is a beta: use it to evaluate and to develop, not for
other people's accounts ([why](../limitations.md#assurance)).

1. [Start a server](#start-a-server)
2. [Sign in as its first person](#sign-in-as-its-first-person)
3. [Connect your project](#connect-your-project)
4. [Ask the first question](#ask-the-first-question)
5. [See a refusal, and why](#see-a-refusal-and-why)
6. [Let people sign in to your application](#let-people-sign-in-to-your-application)

## Start a server

**With Docker** (Docker Compose 2.24 or newer). PostgreSQL, the server and a page that shows its mail:

```sh
git clone https://github.com/bloopdex/wardreeve
cd wardreeve/deploy/development
docker compose up
```

**Without Docker.** You need PostgreSQL 18 or newer. Download the program for your system from the
[releases](https://github.com/bloopdex/wardreeve/releases), unpack it and put it into your `PATH`; then:

```sh
createdb wardreeve
export WARDREEVE_DATABASE_URL='postgres://postgres:secret@localhost:5432/wardreeve?sslmode=disable'
export WARDREEVE_PUBLIC_URL=http://localhost:8080 WARDREEVE_DEV=true
export WARDREEVE_MASTER_KEYS=$(wardreeve genkey)      # keep it: the same database needs the same key
wardreeve setup --owner admin --tenant acme --name Acme
wardreeve serve
```

`WARDREEVE_DEV` permits plain HTTP and a database superuser, and works only for `localhost`.

What you should see: two tenants, `system` and `acme`, and for each an invitation link like
`http://localhost:8080/t/acme/link?token=...`. A **tenant** is one organization with its own people, applications, keys and
policies; `system` is there to manage the others.

## Sign in as its first person

1. Open the link of `acme`. It works once, within three days.
2. Choose a passkey (your device asks for your finger, face or PIN) or a password. An administrator with a password also
   sets up an authenticator app. Keep the recovery codes.
3. You are in the [console](../administration/README.md), at <http://localhost:8080/t/acme/console/>.

Now the command line. Download it as above if you started with Docker. In a second terminal:

```sh
wardreeve login http://localhost:8080/t/acme    # shows an address and a code; allow it in the browser
wardreeve whoami
```

Make somebody besides yourself, so that you can see a difference later. You own the organization, and
[owners may do everything](../authorization/README.md#roles-and-administration):

```sh
wardreeve user create ada
wardreeve user invite ada        # prints a link for ada; not needed for the next steps
```

## Connect your project

In the directory of your code:

```sh
wardreeve init docs
```

This registers an application with the short name `docs` and a client, which is how your code proves who it is. It writes

| | |
|---|---|
| `.env` | The address, the client and its secret. **Keep it out of version control** |
| `wardreeve/model.json` | What there is: documents with owners and viewers, and what these may do |
| `wardreeve/policies.cedar` | Rules that go beyond that. The first one asks for two factors before confidential documents |
| `wardreeve/scenarios.json` | Who should be able to do what. `wardreeve policy test docs wardreeve` checks it, also in your pipeline |

and publishes the policy as version 1.

## Ask the first question

Install a [client library](../../sdk/README.md#installing). Then, with the variables of `.env` in the environment
(`set -a; . ./.env; set +a`), give a person a document and ask whether they may read it.

<details open><summary><b>TypeScript</b></summary>

```ts sdk/typescript/example/quickstart.ts
import { Client } from 'wardreeve-client';

const wardreeve = new Client(process.env.WARDREEVE_ISSUER!, {
  clientID: process.env.WARDREEVE_CLIENT_ID!,
  clientSecret: process.env.WARDREEVE_CLIENT_SECRET!,
});
const person = process.env.WARDREEVE_PERSON!; // the ID of a user, as in "sub"

await wardreeve.write('docs', {
  add: [{ object: { type: 'docs.document', id: '1' }, relation: 'owner', subject: { type: 'user', id: person } }],
});

// Throws if there is no answer: an error is never a permit.
const decision = await wardreeve.check({
  principal: person, // or token: the access token that came with a request
  action: 'read',
  resource: { type: 'docs.document', id: '1' },
});
console.log('allowed:', decision.allowed, decision.reason);
```

</details>
<details><summary><b>Python</b></summary>

```python sdk/python/example/quickstart.py
import os

from wardreeve_client import Client, Question, Ref, Resource, Subject, Tuple

wardreeve = Client(
    os.environ["WARDREEVE_ISSUER"],
    client_id=os.environ["WARDREEVE_CLIENT_ID"],
    client_secret=os.environ["WARDREEVE_CLIENT_SECRET"],
)
person = os.environ["WARDREEVE_PERSON"]  # the ID of a user, as in "sub"

wardreeve.write("docs", add=[Tuple(Ref("docs.document", "1"), "owner", Subject("user", person))])

# Raises if there is no answer: an error is never a permit.
decision = wardreeve.check(
    Question("read", Resource("docs.document", "1"), principal=person)  # or token=: the access token of a request
)
print("allowed:", str(decision.allowed).lower(), decision.reason)
```

</details>
<details><summary><b>Go</b></summary>

```go client/example/quickstart/main.go
	wardreeve, err := client.New(os.Getenv("WARDREEVE_ISSUER"), client.Options{
		ClientID:     os.Getenv("WARDREEVE_CLIENT_ID"),
		ClientSecret: os.Getenv("WARDREEVE_CLIENT_SECRET"),
	})
	if err != nil {
		log.Fatal(err)
	}
	person := os.Getenv("WARDREEVE_PERSON") // the ID of a user, as in "sub"

	_, err = wardreeve.Write(ctx, "docs", []client.Tuple{{
		Object:   client.Ref{Type: "docs.document", ID: "1"},
		Relation: "owner",
		Subject:  client.Subject{Type: "user", ID: person},
	}}, nil)
	if err != nil {
		log.Fatal(err)
	}

	decision, err := wardreeve.Check(ctx, client.Question{
		Principal: person, // or Token: the access token that came with a request
		Action:    "read",
		Resource:  client.Resource{Type: "docs.document", ID: "1"},
	})
	if err != nil { // an error is never a permit
		log.Fatal(err)
	}
	fmt.Println("allowed:", decision.Allowed, decision.Reason)
```

</details>
<details><summary><b>Java</b></summary>

```java sdk/java/example/Quickstart.java
		var wardreeve = new Wardreeve(System.getenv("WARDREEVE_ISSUER"),
				Wardreeve.Options.client(System.getenv("WARDREEVE_CLIENT_ID"), System.getenv("WARDREEVE_CLIENT_SECRET")));
		var person = System.getenv("WARDREEVE_PERSON"); // the ID of a user, as in "sub"

		wardreeve.write("docs", List.of(new Tuple(new Ref("docs.document", "1"), "owner", new Ref("user", person))), List.of());

		// Throws if there is no answer: an error is never a permit.
		var decision = wardreeve.check(Question.by(person, "read", new Resource("docs.document", "1"))); // or byToken
		System.out.println("allowed: " + decision.allowed() + " " + decision.reason());
```

</details>
<details><summary><b>C#</b></summary>

```csharp sdk/dotnet/example/quickstart.cs
using Wardreeve;

static string Env(string name) => Environment.GetEnvironmentVariable(name) ?? throw new InvalidOperationException(name + " is not set");
using var wardreeve = new WardreeveClient(new() { Issuer = Env("WARDREEVE_ISSUER"), ClientId = Env("WARDREEVE_CLIENT_ID"), ClientSecret = Env("WARDREEVE_CLIENT_SECRET") });
var person = Env("WARDREEVE_PERSON"); // the ID of a user, as in "sub"

await wardreeve.WriteAsync("docs", add: [new(new("docs.document", "1"), "owner", new("user", person))]);

// Throws if there is no answer: an error is never a permit.
var decision = await wardreeve.CheckAsync(new("read", new("docs.document", "1")) { Principal = person }); // or Token
Console.WriteLine($"allowed: {decision.Allowed.ToString().ToLowerInvariant()} {decision.Reason}");
```

</details>
<details><summary><b>PHP</b></summary>

```php sdk/php/example/quickstart.php
<?php
use Wardreeve\Client;
use Wardreeve\Question;
use Wardreeve\Ref;
use Wardreeve\Relationship;
use Wardreeve\Resource;
use Wardreeve\Subject;

require __DIR__ . '/../vendor/autoload.php';

$wardreeve = new Client((string) getenv('WARDREEVE_ISSUER'), (string) getenv('WARDREEVE_CLIENT_ID'), (string) getenv('WARDREEVE_CLIENT_SECRET'));
$person = (string) getenv('WARDREEVE_PERSON'); // the ID of a user, as in "sub"

$wardreeve->write('docs', add: [new Relationship(new Ref('docs.document', '1'), 'owner', new Subject('user', $person))]);

// Throws if there is no answer: an error is never a permit.
$decision = $wardreeve->check(new Question('read', new Resource('docs.document', '1'), principal: $person)); // or token
echo 'allowed: ', var_export($decision->allowed, true), ' ', $decision->reason, "\n";
```

</details>

You should see `allowed: true granted`. The whole programs, with their imports, are the files `example/quickstart` of each library.

## See a refusal, and why

`WARDREEVE_PERSON` in `.env` is you. Ask about ada instead:

```sh
wardreeve check ada read docs.document:1                        # "allowed": false, "reason": "no_match"; exit code 3
wardreeve relations add docs "docs.document:1#viewer@user:ada"
wardreeve check --explain ada read docs.document:1              # allowed, and through which path
wardreeve check ada write docs.document:1                       # still refused: viewers only read
wardreeve relations remove docs "docs.document:1#viewer@user:ada"
wardreeve check ada read docs.document:1                        # refused again, at once
```

The console shows the same under *Access explorer*, with a graph, and under the application's *Decisions* what was refused.

## Let people sign in to your application

Wardreeve is an OpenID Connect provider, so any certified library works with the issuer `http://localhost:8080/t/acme`. The client
libraries do it too:

```ts sdk/typescript/example/app.ts
app.get('/login', async (_req, res) => {
  const { url, login } = await wardreeve.begin({ redirect: address + '/callback' });
  newSession(res, { login });
  res.redirect(303, url);
});
```

A complete small application with sign-in, sign-out, documents that belong to people and an API is in
[TypeScript](../../sdk/typescript/example/app.ts), [Python](../../sdk/python/example/app.py), [Go](../../client/example/main.go),
[Java](../../sdk/java/example/App.java), [C#](../../sdk/dotnet/example/app.cs) and [PHP](../../sdk/php/example/app.php). `wardreeve init` has registered the address `http://localhost:8081/callback` for it. From a clone of
this repository, for example:

```sh
set -a; . /path/to/your/project/.env; set +a
APP_ADDRESS=http://localhost:8081 go run ./client/example      # then http://localhost:8081/login
```

## Where to go from here

- [Integrations](../integrations/README.md): what belongs into your application, step by step, and how to test it.
- [Authorization](../authorization/README.md): roles, relationships, attributes and policies in one decision.
- [Deployment](../deployment/README.md): with HTTPS, on a server.
- Something does not work: [troubleshooting](../troubleshooting/README.md).
- Remove everything: `docker compose down -v` in `deploy/development`, or drop the database.
