# Sign-in and account pages of your own

People who use your application need not see a page of Wardreeve. Your application draws the registration, sign-in, recovery, second
factors, passkeys, sessions and linked accounts itself, and its server does the steps with Wardreeve. The **management console** is something else: it is
for those who look after the identity system, and nobody else is ever sent there.

| | Pages | Who sees the password | Take it when |
|---|---|---|---|
| **A. Your own pages** | Yours | Your server, for a moment | The application belongs to the same organization as the tenant, and you want one product |
| **B. Hosted pages** | Wardreeve's, with your name, colour and logo: `/login`, `/signup`, `/recover`, `/account/` | Only Wardreeve | The application belongs to somebody else, has no server, or you want the least work |
| **C. Libraries** | None. They do the steps of A and the redirects of B in six languages | | Either way |

A and B can be mixed: one application with pages of its own, another with the hosted ones, for the same people.

**What A costs.** If somebody breaks into your application's server, they can read the passwords typed there while they are in it. With B they cannot. Passkeys
are safe in both: an answer is good for one address only. That is why A is only for the organization's own applications, and only an owner can switch it on.
[ADR-037](../adr/037-application-owned-sign-in.md) has the reasons.

## Set it up

1. Make a client of the type *Website with its own sign-in pages* in the console, or:

   ```sh
   wardreeve client create shop "Shop" --kind own --return-to https://shop.example.com/callback --env
   ```

   That is a client with a secret, `trusted`, the grants `authorization_code` and `client_credentials`, the scopes `login`, `account` and `account.manage`, and `login_origins` with the
   addresses of your pages.
2. In its settings, give the **address for links in emails** (`link_uri`), such as `https://shop.example.com/link`. Wardreeve adds `?token=…`.
3. Under *Signing in*, choose it as the **application with its own sign-in pages** (`login.application`), so that people who were invited arrive there too.
4. For passkeys, see [below](#passkeys).

Then ask the library for the scope of your own token: `scopes: ['login', 'authz.check', 'authz.write']`.

## Sign-in

A sign-in goes through **steps**. After each one you get a stage: what comes next (`step`), and with which `methods` it can be answered. Draw what it says instead of
assuming an order: which steps there are depends on the tenant's rules, the person and the risk.

```ts
import { Client, WardreeveError } from 'wardreeve-client';

const wardreeve = new Client(issuer, { clientID, clientSecret, scopes: ['login', 'authz.check', 'authz.write'] });
const browser = { ip, user_agent, device };         // of the request that you are answering

let stage = await wardreeve.signIn(browser).begin();
keep(stage.attempt);                                 // on the server, or in an encrypted cookie of this browser
show(stage.step, stage.methods, stage.providers);    // 'identify', ['password', 'passkey', 'provider']

stage = await wardreeve.signIn(browser).answer(kept, { method: 'password', login, password });
if (stage.step === 'done') startSession(stage.person.identity, stage.person.tokens);
```

| `step` | Show |
|---|---|
| `identify` | Username and password, passkey, *Continue with …* for each of `providers`, a code by mail. `sign_up` says whether people can register |
| `second` | The second factor: `totp`, `passkey`, `sms` or `recovery` |
| `confirm_email` | A code that was sent by mail, because the sign-in is unusual |
| `password` | A new password (`new_password`), at least `min_password` characters: it is temporary, too old, too short without a second factor, or was asked for by a link |
| `enroll` | A second factor has to be set up: `enroll_passkey`, `enroll_totp`. The next stage can bring `recovery_codes`: show them once |
| `blocked` | It was refused as too risky. There is nothing to answer |
| `done` | `person` has who it is and their tokens. The attempt is over |

`prepare` gets what a method needs first: options for a passkey, the key and picture for an authenticator app, a code that goes out by mail or SMS, or the address of a provider.
`step` tells where it stands after somebody loaded the page again.

| In | Sign-in | Account |
|---|---|---|
| TypeScript | `client.signIn(browser)` | `client.account(token, browser)` |
| Go | `c.SignIn(browser)` | `c.Account(token, browser)` |
| Python | `client.sign_in(browser)` | `client.account(token, browser)` |
| Java | `wardreeve.signIn(browser)` | `wardreeve.account(token, browser)` |

The names of the methods are the same: `begin`, `step`, `prepare`, `answer`, `register`, `recover`, `look`, `open`, `end`. Without a library: `POST /api/v1/login…` in the
[OpenAPI description](../openapi.json), with a token of the scope `login`, and the `code` of the last stage at the token endpoint with PKCE.

### Refusals

| `code` | Say |
|---|---|
| `wrong` | "That is not right." Never whether the name or the password was wrong; Wardreeve does not tell you either |
| `too_many_attempts` | Wait, for as long as `Retry-After` says |
| `login_expired` | Begin again. An attempt lasts 15 minutes, and belongs to the client that began it |
| `invalid` | The detail is for people, such as why a new password is not good enough |

## Registration, recovery and links

```ts
await wardreeve.signIn(browser).register({ username, email, name, password });
await wardreeve.signIn(browser).recover(login);
```

Both answer the same whether the account exists or not, and send a link to your `link_uri`. On that page:

```ts
const purpose = await wardreeve.signIn(browser).look(token);   // 'signup', 'recover', 'invite' or 'verify'
// … after a click on a button:
const { done, stage } = await wardreeve.signIn(browser).open(token);
```

Open the link only after a click, because mail scanners visit links too. If there is a `stage`, it goes on like a sign-in, for instance with a new password. **A registration is an account only once this `stage` is answered** with the password that was chosen: do not begin a new sign-in instead. If the tenant has no passwords, `register` needs none, and the stage
leads to a passkey.

## Providers

```ts
const { location } = await wardreeve.signIn(browser).prepare(attempt, 'provider', { provider: 'google', return_to });
redirect(location);
// at return_to, a redirect address of the client:
stage = await wardreeve.signIn(browser).answer(kept, { method: 'provider', query });
```

Here a redirect is part of the protocol: the browser goes to the provider, to Wardreeve's callback, and back to you, without a page of Wardreeve in between. Give `login` instead of
`provider` to find the one of somebody's mail domain. `provider` in the list says whose sign to draw (`google`, `github`, `okta` …).
[Setting up a provider](providers.md) is done once, in the console, for all applications.

## Passkeys

`wardreeve-client/browser` is a small module for the browser. It holds no secret and no token:

```ts
import { getPasskey, createPasskey, passkeyProblem } from 'wardreeve-client/browser';

const response = await getPasskey(await post('/auth/passkey/options'));   // options from prepare(attempt, 'passkey')
await post('/auth/passkey', { response });                                // to answer(attempt, { method: 'passkey', response })
```

After a sign-in, and after passkeys or the name changed, tell the browser what there is now, so that it stops offering a passkey that was removed. `me` is the answer of `account(…).get()`, sent to your page:

```ts
import { keepPasskeys } from 'wardreeve-client/browser';
await keepPasskeys(me.passkey_domain, me.user, me.factors.passkeys);      // browsers that cannot do this ignore it
```

A passkey belongs to a domain. Which ones work:

| Your pages and Wardreeve | Do |
|---|---|
| `shop.example.com` and `id.example.com` | Set the **domain of passkeys** (`login.passkey_domain`) to `example.com` **before** anybody makes a passkey: it cannot be changed while there are any. Without it, passkeys are bound to `id.example.com` |
| `shop.com` and `id.example.com` | Give the tenant a host name of its own. It then answers `/.well-known/webauthn` with your `login_origins`, and browsers that know *related origins* accept it. Others do not offer passkeys there |
| The same host | Nothing |

An answer that was made on an address outside `login_origins` is refused, so a copy of your application elsewhere cannot use them.

## Account pages

With the person's access token (scopes `account` and `account.manage`):

```ts
const account = wardreeve.account(accessToken, browser);
const { user, factors } = await account.get();
try { await account.setPassword(password); } catch (e) {
  const confirm = Account.confirm(e);                // they must first show that it is them
  if (confirm) stage = await wardreeve.signIn(browser).begin({ strong: confirm.strong, accessToken });
  else throw e;
}
```

| | |
|---|---|
| Profile | `get`, `rename`, `setEmail`, `verifyEmail` |
| | `setEmail` sends a link to the new address. `email` stays as it is until the link is opened; `get` shows the other one as `pending_email` meanwhile, and `verifyEmail` sends the link again |
| Password | `setPassword` (ends all other sessions), `removePassword` |
| Passkeys | `beginPasskey`, `addPasskey`, `removePasskey` |
| Authenticator app, recovery codes | `beginTOTP`, `addTOTP`, `removeTOTP`, `newRecoveryCodes` |
| Sessions | `sessions`, `endSession`, `endOtherSessions` |
| Accounts elsewhere | `linked`, `providers`, `link`, `unlink` |
| Requests for access, delegations, activity | `do`, with the paths below `/api/v1/me/` |

Changes need a sign-in within the last hour, with the second factor if the account has one. After confirming, the same session goes on, and the change can be repeated.
API tokens can be made only on the hosted account page.

## Signing out

`end(identity.sid)` ends the session at Wardreeve and tells every application that registered a back-channel address. Then end your own.

## What your application has to do

- **Talk to Wardreeve from the server only.** The browser never gets the secret, a token, or an attempt that it could read. A request that a page sends to these endpoints is refused with `not_for_browsers`.
- Give the browser a session cookie of your own: `HttpOnly`, `Secure`, `SameSite=Lax`, and a new value after the sign-in. Protect forms against requests from other sites.
- When a provider's answer comes back, or a link was made, take the attempt from the cookie of *this* browser, never one that you look up by `state`. Otherwise somebody can begin to connect an account, send the address of the provider to another person, and have that person's account connected to their own.
- Use HTTPS, do not allow frames around your pages, and load no scripts from others on them.
- Do not write passwords, codes, `response` or tokens to a log.
- Pass the browser's true address and user agent. Behind a proxy, take the address from the header that *your* proxy sets. Limits per network, risk rules, mails and the audit log go
  by it; limits per account do not depend on it. Never leave it out: all people then count as one network, and somebody who keeps guessing makes everybody wait.
- `device` is a random value of at least 20 characters in a long-lived cookie of the browser. With it, a known browser counts as less risky, and has a limit of its own that strangers who guess cannot use up. Without it no browser is ever known.

Wardreeve checks everything again: the client, the attempt, limits, the password rules, factors, the code with PKCE, and the nonce.

## Hosted pages

Nothing has to be built. Send people to `begin()` and read the answer with `finish()` ([sign-in with redirects](README.md#let-people-sign-in-to-your-application)). For the account, `accountURL()` leads to
`/account/`, a page of its own with your name, colour and logo, and a way back to your application. It has the profile, sign-in methods, sessions, access, applications, API
tokens and activity. It is not a part of the console, and shows a way to the console only to those who manage something.

## A complete example

[Fieldnote](../testing/local-full-stack-environment.md) has every page of this guide, with tests in a real browser. `TestOwnPagesPassword`, `TestOwnPagesSecondFactor` and their neighbours in `internal/server`
check the rules.

## What can go wrong

| What you see | Why |
|---|---|
| `the scopes login and account.manage are for the organization's own applications` | The client is not `trusted`, or has no secret |
| 403 when you save the client | Only an owner can give `login`, or change a client that has it |
| `passkeys need login_origins` | They are missing in the client's settings |
| The browser says that passkeys do not work at this address | The domain of passkeys is not your page's domain or one above it |
| The sign-in is over at once with `login_expired` | The attempt came from another client, was used already, or your server forgot it |
| Everything ends in `too_many_attempts` | You pass the address of your proxy instead of the browser's |
