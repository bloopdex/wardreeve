# ADR-037: An application may own its sign-in and account pages

- Status: **Accepted.** Supersedes in [ADR-031](031-account-scope-and-way-back.md) the requirement that passkeys, passwords and second factors change only on Wardreeve's own pages.
- Date: 2026-12-30

**Context.** With ADR-031, every sign-in and every change of a password or passkey happens on Wardreeve's pages. For people who use an application, that is a second product in the middle of the first. The owner's brief makes pages of the application's own the normal case.

**Requirements.** An application can offer registration, sign-in, recovery, second factors, passkeys, sessions and linked accounts without sending people away. No password grant. Nothing confidential in the browser. PKCE stays. Passkeys stay bound to an origin. The rules are the same as on the hosted pages. The hosted pages remain, as a choice.

**Alternatives.**

| Option | For | Against |
|---|---|---|
| Hosted pages with more branding | Nothing new to secure | People still leave the application; the brief excludes it as the only way |
| Hosted pages in a frame | Little work | Passkeys and cookies in frames are restricted; invites clickjacking |
| The password grant | Every library has it | No second factor, no passkey, no recovery; forbidden by OAuth 2.1 |
| Endpoints for the browser, with CORS | No server needed in the application | Any page could try passwords; the client cannot prove itself |
| Endpoints for the application's server, after the draft [OAuth 2.0 for First-Party Applications](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-first-party-apps) | The steps exist already; ends in an ordinary code | The application's server sees passwords |

**Evaluation criteria.** What a stolen token, a stolen client secret or a dishonest application can do; how much of the examined code stays the same.

**Evidence.** `TestOwnPages*` in `internal/server`, the contract cases of the libraries, and Fieldnote's browser tests.

**Decision.**

- `POST /api/v1/login…` runs the steps of `internal/authn` for a client that proves itself with a client-credentials token of the scope `login`. The last step gives an authorization code for the token endpoint.
- The draft's endpoint is not implemented under its name: it is not a standard yet, and leaves the steps themselves open. The shape is close enough to add it later.
- `login` and `account.manage` need a confidential client with `trusted`, and an owner gives them.
- A sign-in belongs to the client that began it: its key in the database includes the client.
- `account.manage` lets an access token do what the account page can do: within one hour of a sign-in, with the second factor if the account has one. Making API tokens stays with the account page.
- `login_origins` names the pages where the client's passkey ceremonies happen. The relying party ID is Wardreeve's host, or the tenant's `login.passkey_domain`, which must be a parent of it. On a tenant's own host, `/.well-known/webauthn` lists the origins, for applications on another domain.
- An answer of an identity provider arrives at Wardreeve and goes on to a redirect address registered for the client.
- `link_uri` is where links in mail lead. `login.application` names the application for people who come from nowhere, such as those who were invited.

**Consequences.** An application whose server is broken into can collect the passwords typed there while that lasts. With hosted pages it could not. So this is for the tenant's own applications; others use the hosted pages. Applications with pages of their own do not share a session with each other: the browser has no cookie of Wardreeve.

**Compatibility.** Only additions. Clients without the scopes behave as before.

**Security.** Throttles, risk rules and password rules are the same functions. The application tells the browser's address; an application that lies about it can only weaken limits per network, not those per account. Those per network are what slows somebody who tries one password with many accounts, so the address matters. Without one, everybody counts as one network, that of the application's server: strict, but one attacker can then make all wait. Passkeys cannot be used by a copy of the application on another address.

**Reconsider when** the draft becomes a standard, or when applications need one session across domains.
