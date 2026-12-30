# Report: pages of applications, and a console by names

What became of the [plan](application-owned-auth-plan.md) of 2026-12-30. **Not published:** the newest release is still 1.0.0-beta.3.

## Causes, and what replaced them

| What hurt | Cause | Now |
|---|---|---|
| Signing in, adding a passkey or changing a password led people of an application into Wardreeve's console | Beta.3 had no interface for a sign-in outside its own pages, and the account page was a corner of the console | Two kinds of pages ([ADR-038](../adr/038-two-kinds-of-pages.md)): the console for administrators, and account pages, which are the application's own or the hosted ones at `/account/` |
| IDs had to be typed: object, subject, client, event | The server knew no names of objects of applications and had no list of what can be chosen | Names and catalogs in the interface ([ADR-039](../adr/039-names-and-catalogs.md)), and one field for choosing that searches |
| Connections, roles and policies' facts were JSON or free text | The console showed the interface instead of the task | Steps with checks before anything is saved |
| Webhooks were a list of prefixes, and failures stayed invisible | Nothing kept what was sent | [Catalog of events](../api/events.md), test, history, retry, change of the secret |

## Applications with pages of their own

The application's server takes the steps over `POST /api/v1/login…` and gets an authorization code, which it redeems with PKCE. The [guide](../authentication/own-pages.md) has it all; the rules are in
[ADR-037](../adr/037-application-owned-sign-in.md). What was not given up:

| Rule | Test |
|---|---|
| Only confidential clients of the organization, switched on by an owner | `TestOwnPagesAreForTheOrganizationsOwn` |
| No password grant; the end is a code with PKCE and nonce that works once | `TestOwnPagesPassword`, `TestTokenRequestsRefused` |
| Browsers cannot call these endpoints | `TestOwnPagesAreForTheOrganizationsOwn` |
| The same second factors, limits, and rules for passwords and risk as on the hosted pages; an application that lies about the browser's address gains nothing against one account | `TestOwnPagesSecondFactor`, `TestOwnPagesLimits` |
| Passkeys only from registered addresses | `TestOwnPagesAccount`, `TestPasskeysOfOtherDomains` |
| Changes to an account need a recent sign-in, with the second factor if there is one | `TestOwnPagesAccount` |

It has a price that no code removes: the application's server sees the password for a moment. It is written in the guide, in the [threat model](../security/threat-model.md) (T64) and in the [limitations](../limitations.md).

## Fieldnote, point by point

[Fieldnote](../testing/local-full-stack-environment.md) runs against a build of this branch, with a real browser and a virtual authenticator.

| # | Asked for | Seen in its tests |
|---|---|---|
| 1–3 | Register, sign in, sign out on its own pages | Registration from the first page to a workspace; the browser gets no token; both sessions end |
| 4 | Recover an account | The link leads to Fieldnote and works once |
| 5 | Second factor | A confidential document leads to setting one up; wrong, right and recovery code |
| 6–8 | Passkeys: add, use, remove | Also a used answer sent again, and the removed one tried |
| 9 | Account information | Name, address with confirmation, password, linked provider (a stand-in) |
| 10 | Sessions | Ending one signs out that browser alone |
| 11–12 | Roles through Wardreeve have effect | A changed definition counts for the next request; nine accounts against what the policy says |
| 13–14 | Refusals, and no administration without the right | Every hidden button is also tried at the server; the answer says why |
| – | Nobody is led away | The last browser test looks at every address that was opened |
| – | The console finds Fieldnote's things by name | Workspaces, projects and documents; a confidential title is not sent |

## Results

On 2026-12-30, on Windows 11 with PostgreSQL 18, and then on Linux, Windows and macOS in the [pipeline](https://github.com/bloopdex/wardreeve/actions/runs/52695235207):

| What | Result |
|---|---|
| Go: all packages, with the console in a real browser and updates from the three published versions | Passed. 17 tests are new, none was removed |
| Console: types, and tests of its logic | 11 of 11 |
| Libraries against the same contract: Go, TypeScript, Python, Java | Passed |
| Fieldnote, on Windows | 48 of 48 |
| Conformance suite of the OpenID Foundation | 240 passed, none failed, 16 for review, 12 skipped, 4 warnings: the same as 1.0.0-beta.3 |
| Keycloak, Kubernetes, failover and recovery, scan of code and image, three minutes of fuzzing per parser | Passed |
| Load, 920,000 relationships | 1256 checks a second at most (beta.3: 1209), nothing slower beyond what differs between two machines |
| Accessibility: axe-core for WCAG 2.2 AA on every page of the console, light, dark and narrow | No violation. That is what a program can find; nobody with a screen reader has tried it |

## Defects that were found on the way

| Defect | Since | Now |
|---|---|---|
| Who could change a connection could point it at another address, and its stored secret would have gone there | 1.0.0-beta.1 | The secret has to be entered again with a new address |
| Events for a webhook that is switched off were counted as delivered | 1.0.0-beta.1 | They are not |
| Lists wider than a narrow screen | 1.0.0-beta.2 | Checked for twelve pages |
| Names in the audit log made it read every account of the tenant: 107 ms instead of 2 with 100,000 of them. The load test showed it | Only on this branch | `TestNamesUseTheKeys`; 2.7 ms |

## What is left

- No provider was tried with a real account, no hardware key, no phone. The console says so at each provider.
- An application on another domain than Wardreeve can offer passkeys only in browsers that know *related origins*, or with a host name of its own.
- API tokens can be made only on the hosted account page.
- Objects have a name in the console only if the application says it; others show their kind and a number.
- Nobody outside the project has examined any of this. What blocks 1.0.0 is [unchanged](HANDOFF.md#what-blocks-100).

## Release

Everything is on the branch `app-owned-auth`. The changes add to the interface, and updating from beta.3 is [one migration](../deployment/upgrading.md). By [ADR-025](../adr/025-beta-until-examined.md) the next
version is 1.0.0-beta.4. **Publishing it needs the owner's word.** After that, Fieldnote takes the published program instead of a build.
