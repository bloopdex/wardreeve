# ADR-031: Applications send people to Wardreeve's pages and get them back

- Status: **Accepted**, amended by [ADR-037](037-application-owned-sign-in.md): an application of the organization itself may have pages for passkeys, passwords and second factors.
- Date: 2026-12-30

**Context.** While building an [application of our own](../testing/local-full-stack-environment.md) on the public interfaces, four things were missing. An application could not begin a registration. Whoever registered or recovered their account ended in Wardreeve's console, not in the application. A page "where am I signed in" needed the scope `admin`. And delegating needed the other person's ID, which an ordinary person cannot look up.

**Requirements.** Passkeys, passwords and second factors change only on Wardreeve's own pages. No open redirect. An application cannot use this to collect the names of people who never came to it.

**Alternatives.**

| Option | For | Against |
|---|---|---|
| Interfaces for passwords and passkeys in applications | An application may look all of one piece | Every application becomes a place where a password can be stolen, and a stolen access token a way to add a passkey |
| Take the way back from the request | No registration | An open redirect, or a second list of allowed addresses |
| Registered addresses, and a narrow scope | Standard names (`initiate_login_uri`, `client_uri`, `prompt=create`); nothing to steal | An application's own list shows less than Wardreeve's page |

**Evaluation criteria.** What a stolen token or a dishonest application can do.

**Evidence.** `TestArrivalFromAnApplication`, `TestDelegateByName`, `TestHomeOfClient`, `TestClientAuthority`.

**Decision.**

- `prompt=create` ([standard](https://openid.net/specs/openid-connect-prompt-create-1_0.html)) shows the registration, if the tenant allows it.
- The flow remembers the client. After the link for registration or recovery, people go on to the client's `initiate_login_uri`, or its `client_uri`. The link can be opened in another browser, so the interrupted request is not resumed.
- The scope `account` lets an application read the person's own account, sessions, activity, consents and delegations, end sessions and withdraw delegations. Ending "all other sessions" keeps the one that the token came from. Everything that changes how somebody signs in refuses it.
- `check` takes a token with this scope as the person's token, if a client of the asked application got it. An application then needs one token for a person, not one for itself and one for Wardreeve's interface.
- With the ID token, signing out from the application does not ask again.
- Each library has a link to the account page, which leads back to `client_uri`.
- `delegatee` takes a username or a confirmed address.

**Consequences.** Only somebody who may read and change people can give a client the scope `account`.

**Compatibility.** Only additions.

**Security.** `delegatee` tells a signed-in person whether an exact name exists in their tenant. The interface is limited to people who signed in within the last hour, and does not list names. A wrong name is refused: without `delegatee_id`, the interface makes a token that anybody may use, and a typing error must not lead there.

**Reconsider when** an application needs to add passkeys on its own domain, which the browser would tie to that domain.
