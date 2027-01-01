# Upgrading

Read the [changelog](../../CHANGELOG.md) first: it names every change that needs something from you. Then, for any version:

1. Back up the database with `wardreeve backup`, and keep the master keys apart from it ([operations](../administration/operations.md#backup)).
2. Run `wardreeve migrate` of the new version; `wardreeve migrate status` shows what it would do. All of it happens in one transaction, or nothing. Servers of the old version go on while it runs and
   afterwards, but do not start again ([ADR-026](../adr/026-exact-schema-version.md)).
3. Replace the servers one after the other. Change no settings meanwhile: a server of the old version does not know the new ones, keeps to none of them and forgets them when it saves. Then run `wardreeve doctor`. Agents last: a new agent needs a server that is as new.

To go back, restore the backup with the old version. There is no way back without it.

`TestUpgrade` does this in every run with each published version: it installs the old program with two database logins, uses it, brings up the tables
while it runs, replaces it, and checks that sessions, passkeys, tokens, decisions and the audit log are still right. It also starts the new program on the old tables and the old one on the new, which both must
refuse; lets something else use the tables during the update; kills the update in the middle; and counts the rows of every table before and after.

## From 1.0.0-beta.5

Nothing has to be done for people and applications. This is about the next version, which is not published yet.

| What | What to do |
|---|---|
| Migrations 16 to 19 add columns for the values of an approval, for approvals that were used, for short passwords and for the last use of a client | `wardreeve migrate`. They take moments |
| Models can name the types `decimal`, `datetime` and `ip`, an action in `approve`, and policies `context.sys.time` and values in `require_approval` | **Update all agents before you publish a version that uses them.** An agent of beta.5 refuses such a version, and with it every question about the application |
| New recovery codes have 15 characters instead of 10. Codes that people printed go on working | Nothing. An application with pages of its own must not check the length of a code |
| Whoever signs in with a password that is shorter than 15 characters and has no second factor (any more) has to choose a longer one, if it was set since this version. Older passwords are not known to be short and stay | Nothing. Applications with pages of their own see the stage `password`, as for a password that has expired |
| A sign-in through a provider that is switched off meanwhile ends with an error | Nothing |
| `GET /api/v1/clients` gives `last_used_at`. It is empty until a client is used for the first time after the update, and exact to the hour | Wait as long as `governance.stale_days` says before you conclude anything from it. *Insights* waits by itself |
| The state of an access request can be `used` | Programs that list all states learn a new one |
| Roles that name an application, type or action that does not exist are reported | Look at *Insights* once |
| A policy can join or nest at most 1000 conditions, and a path has at most 32 parts. **A published version beyond that is no longer read, and every question about its application is refused** | Nothing for policies that people wrote. If a program writes yours, have it use sets with `contains`, or several policies, and publish that before the update |
| `list-objects` names objects and folders that a policy refuses or permits by name | **Look at how your applications read the answer.** With `all` or `under`, what `except` names has to be left out, and everything inside it. Our examples to 1.0.0-beta.5 did not do that. Use `allows` of the library, or the [formula](../authorization/README.md#lists) |
| A new password that the sign-in asks for ends offline access and API tokens of the person, and a session that is ended from a list takes its offline access along | People with API tokens for scripts make new ones after such a change. Use service accounts for what nobody should have to renew |
| Tokens for delegations end with a new password, too, and people get a mail when one is made for them or when they let somebody act for them | Nothing |
| `list-objects` has objects in `conditional_ids` if their policy has an obligation that is not in `supports` | Applications that hide or mask fields name what they do in `supports`, as in `check`. Otherwise their lists get shorter |
| Migration 20 adds a column for the last number of a version | `wardreeve migrate`. It takes moments |
| Migration 21 adds an index for the roles among the relationships, and one for messages that could not be delivered | About a second for each million relationships. The servers wait for that time, because migrations 16 to 20 belong to the same transaction |
| **New accounts from a provider have no address until the person confirms it**, if the provider does not say that it is verified. Accounts that exist stay as they are | Microsoft Entra and others do not say it. Name their domains and choose *trust* in the connection (`trust_email`), then it is as before. Otherwise people get a mail with a link |
| `tenant:groups.write` is marked as sensitive | Look at who has it, if policies or relationships name groups |
| A role on an object cannot be taken away through `relations` any more | Use `assignments/remove` |
| `parents` of a question have to be things of the same application, or groups if the model has them as `parent` | Look at what your applications send, if they have several models. Others are refused as `invalid_request` |
| People who allowed a program something at an application that is not its own are asked once more, by its name | Nothing |
| A suspended person whose invitation was still open needs a new link afterwards | *Send a recovery link* |
| A tenant with a host name of its own is found at the default port or at the port in `WARDREEVE_PUBLIC_URL`. Another port was taken from the request | Only if your proxy serves such names at another port than the rest: put both on one |
| The libraries refuse an account without a token, and `.` or `..` as an ID | Nothing. It was a mistake before |
| The mail `verify` names the account (`{username}`) | If your organization wrote its own text for it, add the name |
| `restore`, `backup --check` and `backup --open` refuse a file that is not encrypted | For a dump of your own, made with `backup --plain`, with `pg_dump` or by `backup.sh` before beta.3: add `--plain`, also to `restore.sh` |
| No object can have the ID `*` | Nothing, unless somebody wrote relationships to `*`: they open nothing in lists any more. Remove them with `DELETE /api/v1/applications/{app}/objects/{type}/*`, and give what counts for all at the application |
| **A policy about groups or attributes of somebody else than `principal` can no longer be published, nor made active again.** One that is active goes on as before: it never applied | Look for `resource.owner in`, `resource.owner has` and the like, in prohibitions first. *Check* in the studio names them. Send what they need as an attribute |
| `assignments/remove` answers 404 if exactly this assignment does not exist | Name the whole subject: for a group, `"relation": "member"` |
| `at` in a scenario counts hours in the zone it is written in, no longer in UTC | Scenarios with `Z` stay as they are |
| A `PUT` through SCIM without `active` leaves the status as it is | Nothing. Directories send it |
| The name of an organization has at most 100 characters and no address of a web page | Nothing for the name you have, until you change it |
| While servers of both versions run, one of beta.5 does not know `details` of a request nor that an approval is used | Let applications send `details` and call `use` only when no server of beta.5 runs any more |
| An invitation ends when the account becomes active by another way, such as a provider | Nothing |
| The mail to approvers has what people wrote in quotes; an `action` in a request has to be a name such as `release` | Nothing |
| The description of a provider has at most 10 KiB, and a set of keys at an address at most 100 keys | Nothing. Those of large providers have 2 KiB and a handful of keys |
| Failed proofs of clients are recorded up to `WARDREEVE_RATE_LIMIT` in a minute for each network; what comes after is in the log of the server | If you count them, count there as well |
| The filter for a directory has at most 1000 bytes | Shorten it if it is longer. The connection works, but cannot be saved until then |
| `auth_time` is the time at the provider, if it tells one and that was before the person was sent there | Nothing for most. Whoever comes with a sign-in of this morning is asked again before they change their account, as everybody else is. If a provider does not ask although it is told to (`max_age=0`), signing in *again* with it fails, and the audit log says so: `identity.failed` |
| `wardreeve_jobs_last_success_timestamp_seconds` is missing where `WARDREEVE_JOBS` is off, and stands still while a job fails | Alert on `time() - max(…)` over all servers ([what to watch](../administration/operations.md#what-to-watch)) |
| Give `/readyz` 3 seconds (`timeoutSeconds`) | It is in our `kubernetes.yaml` |

## From 1.0.0-beta.4

Nothing has to be done for people and applications.

| What | What to do |
|---|---|
| Migration 6 adds columns for the end of accounts and tenants, and lets the server's database login delete tenants that are due | `wardreeve migrate`. It takes moments |
| For applications that only assigned people may use, and for those that ask for a second factor, both are checked again whenever a token is renewed or exchanged, and also for the application that a token is *for* | Check that people who use one application through another are assigned to both. Whoever is not gets `invalid_grant` and has to sign in again |
| Agents of beta.4 do not know the end of an account | Update them when convenient. Until then they hear of it within a minute, when the server suspends the account |
| Migration 7 adds columns for the networks of API tokens and for notices about webhooks | `wardreeve migrate`. It takes moments |
| Where anybody may register, the account is made when the password is typed after opening the link, no longer by the link | Nothing for the hosted pages. An application with pages of its own has to go on with the `stage` that `open` returns, [as the guide shows](../authentication/own-pages.md#registration-recovery-and-links). Links sent before the update work |
| The answer 410 of a webhook's receiver switches the webhook off. Until now it ended one message | Receivers that mean "not this one" answer 400 or 2xx |
| `PUT /api/v1/me/email` (`setEmail`) no longer changes the address at once. It counts when the link sent there is opened | Applications with an account page of their own: take the address from the token or from `get` after that, and show `pending_email` until then ([why](../adr/047-an-address-counts-when-proven.md)) |
| Codes by SMS are offered only to people without a passkey or an authenticator app | People who lost those use a recovery code, or ask an administrator, as where SMS is off |
| Lists of members, requests, reviews and versions give `next` when there is more. Members come in the order of their letters' codes: capitals first | Programs that read only the first answer read the rest too |
| Migration 8 adds a table for the texts of mails | `wardreeve migrate`. It takes moments |
| Migration 9 adds a column for sessions of identity providers | `wardreeve migrate`. It takes moments. People who are signed in from before end with their provider's session only after the next sign-in |
| Migrations 10 to 12 add indexes | About 5 seconds for each million events in the audit log and 7 for each million entries in the decision log. The servers wait for that time, because migrations 7 and 9 change the tables of tokens and sessions in the same transaction, and answer 503 after some seconds: with a very large log, choose a quiet hour |
| Migration 13 adds a column for the language of a person and one for that of a mail's text | `wardreeve migrate`. It takes moments |
| Migration 14 lets the server delete events of the audit log, but only those that are older than the tenant says, and never of a tenant that says nothing | `wardreeve migrate`. It takes moments. Nothing is deleted until somebody sets a time ([why](../adr/051-keeping-the-audit-log.md)) |
| Migration 15 adds two small indexes, for API tokens and for what people agreed to | `wardreeve migrate`. It takes moments |
| People get a mail when their account is connected to a provider, an API token is made for it, or an administrator changes their address or phone number | Tell whoever answers their questions. Programs that change many addresses through `PATCH /api/v1/users/{user}` cause as many mails |
| Secrets of a client end when it changes to a key, a certificate or no secret, and do not come back | Nothing: a client that uses a secret now keeps it |
| Sign-ins that are under way on an application's own pages do not survive the change of servers | Nothing. Whoever is typing a password at that moment starts again (`login_expired`) |
| Pages and mails follow the reader's language, and so does `detail` in answers of the API | To keep English for all, offer only English under *Settings*, *Languages*. Programs compare `code`, not `detail`. Texts of mails that you wrote yourself still go to everybody, until you write one for a single language |
| Mails that wait are sent newest first, and each webhook has a queue of its own | Nothing. Within one webhook the order is as before |
| Delegations, requests and approved operations end with the object or application they are for, and approvals of suspended people no longer count | Nothing. An operation that two people approved, one of whom has left since, needs another approval |
| Imported password hashes that cost too much are refused when a tenant is imported | Nothing for hashes that Wardreeve made. Others: [limits](../security/README.md#signing-in) |

## From 1.0.0-beta.3

Nothing has to be done for people and applications: they stay signed in and go on as they are.

| What | What to do |
|---|---|
| Migration 5 adds a table for the names of objects and an index | `wardreeve migrate`. It takes moments and does not touch existing rows |
| The account page is at `/account/`, no longer in the console | Old links lead there. **Update the servers before the libraries**: `accountURL` of the new ones needs a new server |
| People without any right to manage no longer see the console | They get their account page instead |
| Changing the address of a provider needs its secret again ([advisory](https://github.com/bloopdex/wardreeve/security/advisories/GHSA-mm6h-pgjx-qqxp)) | Scripts that change `issuer` or `ldap.url` have to send `secret` too |
| A webhook that is switched off no longer counts its events as delivered | Nothing. What happens meanwhile is not sent later, as before |
| The console is ordered anew: *Analysis* is *Governance*, *Insights*; *Organization* is *Settings*; *Assignments* stands with *Roles* ([all](../design/information-architecture.md)) | Nothing: addresses and rights are the same. Guides of your own may name buttons that are called differently now |
| The color of buttons that a tenant chose is no longer used in the console, only on the sign-in and account pages | Nothing |
| Titles of events (`name` in `GET /api/v1/events`) use other words, such as "A role was assigned" | Nothing, unless a program compares titles. Types, such as `role.assigned`, are the same |
| The pages load fonts from the server itself: `font-src 'self'` in the policy | Only if a proxy in front replaces the `Content-Security-Policy` header: permit it there. Without it the system's font is used |
| Service accounts of clients are called after the client in lists | Nothing, unless a script compares these names. The usernames are the same |

## From 1.0.0-beta.2

| What | What to do |
|---|---|
| **People could not remove their own passkeys** ([advisory](https://github.com/bloopdex/wardreeve/security/advisories/GHSA-r9vr-5f3g-hjmf)) | Tell people who lost a device to remove its passkey again |
| Logos of tenants were addresses | They are gone. Upload the picture under *Settings*, PNG or JPEG up to 256 KiB. `branding.logo_url` is no longer accepted |
| Attributes of people have a permission of their own, `tenant:users.attributes` | Roles that had `tenant:users.write` got it. Take it from those that should not change what policies read |
| "Somebody else must approve" now means somebody who wrote nothing of the version | If two people always edit together, a third must approve |
| A session that ends for lack of use now also ends its refresh tokens and tells the applications | Applications that need to work without the person ask for `offline_access`, as before. Using a refresh token counts as use |
| `wardreeve backup` encrypts with the master key | Scripts that give the file to `pg_restore` need `backup --open` or `--plain`. Old files can be restored |
| A restore also ends API tokens and recovery codes | `--nothing-lost` keeps them, if nothing happened after the backup |
| Agents hear of ended sessions | Servers first, then agents: an agent of this version refuses to work with an older server. While old and new servers run side by side, agents of the old version may fetch their whole copy more often |
| With an LDAP directory, a wrong password is answered on the next full second | Nothing. It hides whether an account exists |

## From 1.0.0-beta.1

The product was called Aegis then ([why it changed](../project/renaming-decision.md)). Nothing that is stored changes: people stay signed in, tokens,
clients, passkeys and policies go on.

| What | What to do |
|---|---|
| Settings `AEGIS_…` | Rename them to `WARDREEVE_…`. Until 1.0.0 the old names work, and each start says which ones it found |
| Program `aegis`, image `ghcr.io/bloopdex/aegis` | `wardreeve`, `ghcr.io/bloopdex/wardreeve`. In the image the program is `/wardreeve` |
| Bridge `aegis-saml` | `wardreeve-saml`. Its file is the same |
| Role `aegis_runtime` in PostgreSQL | `wardreeve migrate` makes `wardreeve_runtime` with the same rights and gives it to the login of the server. When no old server runs any more, remove the old one in this database: `DROP OWNED BY aegis_runtime`, and `DROP ROLE aegis_runtime` if no other database uses it |
| Metrics `aegis_…` | `wardreeve_…`. Change dashboards and alarms at the same time as the server |
| DNS record `_aegis-challenge` | `_wardreeve-challenge`, only for host names that you add from now on. Proved ones stay proved |
| Backups | `wardreeve backup` needs to see the rows of all tenants. As an administrator of the database: `ALTER ROLE` your owner role `BYPASSRLS`. Or go on with your own tool, and tell the server with `wardreeve backup --record BYTES` |
| Compose | The project is now called `wardreeve`, and with it the volume. To keep your data: put `COMPOSE_PROJECT_NAME=aegis` into `deploy/.env`, and rename `AEGIS_HOST` and `AEGIS_MAIL_FROM` there |
| Kubernetes | Objects have new names. Point the new Deployment to the same database, then delete the old one |
| Go module | `github.com/bloopdex/wardreeve/client`. The package is still called `client` |
| TypeScript | Package `wardreeve-client`; the classes `Aegis…` are `Wardreeve…` |
| Python | Package `wardreeve-client`, module `wardreeve_client`; `AegisError` is `WardreeveError` |
| Java | `io.github.bloopdex.wardreeve`; the classes `Aegis…` are `Wardreeve…` |
| `aegis login` on your machine | Sign in once with `wardreeve login` |
