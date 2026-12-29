# Troubleshooting

## First

```sh
wardreeve doctor             # on the server: settings, database, clocks, keys, mail
wardreeve diagnostics        # the same with versions, for a report. Names of settings, never values
```

Every answer has an `X-Request-Id`. With it you find the line in the server's log, and what happened, in the console under *Audit log* or with
`wardreeve audit query --request ID`. The client libraries give it with each error, and send the ID of your own request along (`requestID`), which the log
shows as `callers_id`.

## The server does not start

| Message | Why, and what helps |
|---|---|
| `there is no such setting` | A misspelled `WARDREEVE_` variable. `wardreeve config` lists them |
| `… is a superuser, bypasses row-level security or owns the tables` | `WARDREEVE_DATABASE_URL` uses the owner's role. Use the other one |
| `the database is not initialized`, `database schema is version …` | Run `wardreeve migrate`, or start the program that belongs to the tables |
| `master key … is not configured` | Not the key that encrypted this database. Add the old one to the list |
| `must use https` | Plain HTTP works only for `localhost` with `WARDREEVE_DEV=true` |
| `PostgreSQL 18 or newer is required` | As it says; older ones lack what the tables use |

## Connections

| What you see | Why, and what helps |
|---|---|
| 503 | No decision or change was made. The database does not answer: `wardreeve doctor` |
| 429, everybody at once | The proxy is missing in `WARDREEVE_TRUSTED_PROXIES`, so all people share one address |
| 404 for a tenant that exists | It is suspended, or the proxy changes the `Host` header |
| `is not an https address` from a library or the command line | The issuer must begin with `https://`, except for `localhost` |
| Certificate errors from your application | The authority is unknown to its system. Go: `SSL_CERT_FILE`; Node.js: `NODE_EXTRA_CA_CERTS`; Python: `SSL_CERT_FILE`; Java: its trust store |
| An outgoing address is refused | It lies in a private network. If that is right, `WARDREEVE_OUTBOUND_ALLOW` |

## Signing in

| What you see | Why, and what helps |
|---|---|
| A page with `invalid_request` instead of the application | The return address is not registered exactly like that. The page names what was wrong |
| "This link has expired or was already used." | It was used, is older than three days, or a restore ended it. Send a new one |
| "Too many attempts. Try again in …" after wrong passwords | The pause doubles up to 15 minutes. It protects the account; a browser that the person used before has its own count |
| No mail arrives | `wardreeve doctor` says whether a mail server is set; *Webhooks*, *Not delivered* shows what waits and what was given up |
| Passkeys do not work after the address changed | They belong to the host name where they were made. Send a link and make new ones |
| Codes of the authenticator app are refused | The clock of the phone or of the server is wrong |

[More about sign-in from applications](../authentication/README.md#what-can-go-wrong).

## Decisions

Ask why first: `wardreeve check --explain USER ACTION TYPE:ID`, or *Explorer*, *Why?*.

| What you see | Why, and what helps |
|---|---|
| Everything is refused with `no_active_policy` | No version is published |
| `invalid_input` | The type, action or an attribute is not in the model, or of the wrong type. Actions have no prefix (`read`), types do (`docs.document`) |
| `unknown_principal` | An ID of another tenant, or a name instead of the ID |
| `unsupported_obligation` | The policy asks for something that the application did not name in `supports` |
| `step_up_required` | Send the person to sign in with two factors. A question with `principal` instead of `token` has no session, so it never has any |
| Everybody may do everything | You test with an `owner`, who may. Use another person |
| `stale` from an agent | It cannot reach the server. Its log says why ([agent](../deployment/agent.md#if-it-refuses)) |

[What each reason means](../authorization/policies.md#why-was-somebody-refused-or-let-in).

## Client libraries

| What you see | Why, and what helps |
|---|---|
| An error instead of an answer | Treat it as a refusal. Busy or unreachable servers were already tried three times for whatever is safe to repeat |
| `the token is not valid` | The wrong `audience`, an ID token instead of an access token, or it has expired |
| `forbidden` when writing relationships | The client lacks the scope `authz.write` |
| `the server did not answer every question` | Something between you and Wardreeve changes answers |

## Recovery

| What happened | What to do |
|---|---|
| The only owner of a tenant is gone | On the server: `wardreeve tenant owner acme NAME [ADDRESS]` prints a link for a new one |
| Nobody administers the platform | `wardreeve tenant owner system NAME` |
| The database is lost | [Restore](../administration/operations.md#restoring) |
| The master key is lost | It cannot be recovered. Everything encrypted with it is gone: signing keys, authenticator apps, webhook and provider secrets. Accounts, rights and policies remain |
| A key or token leaked | [Keys](../administration/operations.md#keys); for a person, `wardreeve session end USER all` |

## Still stuck

[Support](../../SUPPORT.md) says where to ask. Send the output of `wardreeve diagnostics`, the version and the `X-Request-Id`; never a token, a link or a key.
