# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

The next version is not published. What is here is about approvals, what policies can say, and who is still able to get in. Six migrations, which only add ([upgrade guide](docs/deployment/upgrading.md#from-100-beta5)).

### Security

- **A list could show what a policy refuses** (all versions to 1.0.0-beta.5). If somebody may act on everything, or on everything in a folder, and a policy excludes an object or a folder *by name* (`resource == document::"7"`, `resource in folder::"legal"`), `list-objects` answered *all* without naming the exception.
  An application that uses the answer as a filter then lists it; opening it was refused. Medium severity, and only with such a policy. The other way round, what a policy permits by name was missing. **Correct your application, too, if it does not look at `except`:** the examples that came with the libraries did not.
  The same was true for lists with `on_behalf_of` or a capability: what was denied to the person who delegated was missing as an exception.
  The libraries have `allows` for it now ([how to read the answer](docs/authorization/README.md#lists)).
- **Access that somebody got with an old password could outlive the password** (all versions to 1.0.0-beta.5). When the sign-in itself asked for a new one, because the old one had leaked, was temporary or too old, the sessions ended, but not access of applications for when nobody is there (`offline_access`) and API tokens. They end now, as they always did on the account page and after a recovery. Medium severity.
- **Ending a session from the list of sessions ends everything that came from it** (all versions to 1.0.0-beta.5: an application in it kept its `offline_access`). Whoever ends a session that they do not know expects that. Signing out leaves that access, as the standard says. Medium severity.
- Agents learn when what an application was given is taken back: a withdrawn consent, a refresh token that was used twice, a new password. Until 1.0.0-beta.5 they answered for its access tokens until these ran out, after 5 minutes unless a client was set to more. Low severity.
- **What was given in the very moment in which everything ended could stay** (all versions to 1.0.0-beta.5): an API token, `offline_access` or a token for a delegation, if the request for it crossed *End all other sessions*, a new password or a suspension. One waits for the other now. Medium severity.
- **Lists know two more things that `check` refuses** (all versions to 1.0.0-beta.5): with `on_behalf_of`, a policy that forbids something to the one who acts, depending on an attribute; and an obligation such as `mask_fields` that the application does not name in `supports`. Such objects are in `conditional_ids` now, and the searches of AuthZEN leave them out. Medium severity.
  If objects move to `conditional_ids` that were in `ids` before, add `supports` to the question, and carry the obligation out.
- Tokens that let their holder use a part of somebody's access end with the other tokens of the person, and there is a mail when one is made or when somebody else may act for you. Low severity.
- **An invitation could get past a second factor** (all versions to 1.0.0-beta.5). If somebody was invited, came through a provider instead and set up a second factor, whoever read their mailbox could still open the invitation, for 72 hours, and choose a new way to sign in. It ends with the arrival now. Medium severity.
- **Where a second person approves policies, the approval could count for a text that they had not read** (all versions to 1.0.0-beta.5): the number of a version that was thrown away was given to the next one. Medium severity.
- **Strangers could use up the guesses for somebody's authenticator app** (all versions to 1.0.0-beta.5) where codes by mail are allowed, and keep them out if they have no passkey. Each kind of code has its own count now. Medium severity.
- **An address that a provider does not vouch for no longer belongs to the new account until it is confirmed** (all versions to 1.0.0-beta.5). Whoever registered at an open provider with an address of somebody else kept them from registering. Medium severity with such a provider. **If you use Microsoft Entra, look at the [upgrade guide](docs/deployment/upgrading.md#from-100-beta5).**
- Guesses at the password of somebody in a directory count for the person, not for each spelling of their name. Medium severity if the directory takes different spellings for one person.
- Low severity, all versions to 1.0.0-beta.5: an account elsewhere could still be connected up to 15 minutes after the session was ended; a link for registering worked after registration was closed; somebody with a role for a while could end what others have for good; roles on objects could be taken away with the right to write relationships.
- **An application could ask who has access to something of another one** (all versions to 1.0.0-beta.5), by naming it in `parents`, and so learn names and groups that are not its business. Containers have to be its own, or groups if its model puts things into groups; others are `invalid_request`. Medium severity where applications do not trust each other.
- The page on which people allow a program names the application that the access is for, if that is not the program's own, and asks for each of them. Low severity, all versions to 1.0.0-beta.5.
- If two rules of a library guard one address, the decision has the obligations of both, and `visible` follows all of them. Low severity, all versions to 1.0.0-beta.5.
- **Libraries: an ID that is `..` or `.` is refused** (Python to 1.0.0-beta.5; Go if you gave it an HTTP client of your own). `end_session("..")` was sent to the address that deletes the account, where people are allowed to do that. If your application passes on IDs that a browser sends, **update the library.** Medium severity.
- **Libraries for Python, PHP and .NET: nothing that goes to an agent on the same machine goes through a proxy** (to 1.0.0-beta.5). With `HTTP_PROXY` set and no `NO_PROXY`, the proxy saw the tokens, and its answers were believed. Medium severity with such a proxy. Until you update, set `NO_PROXY=localhost,127.0.0.1`.
- Low severity, libraries to 1.0.0-beta.5: an account without a token acted as the application (refused now); Go followed redirects with an HTTP client of your own; Python, Java and Go printed secrets of a sign-in when it was logged; Java answered *not signed in* instead of *not now* while the keys could not be read.
- The mail and the page that confirm an address name the account, so that nobody confirms somebody else's. Low severity; medium where anybody can register and applications trust the address.
- In the console only accounts of programs are called by their name. Somebody who registered as `client-…` could appear as another person (all versions to 1.0.0-beta.5). Low severity; medium where anybody can register.
- A port that somebody writes into a request gets into no link any more, for tenants with a host name of their own. Low severity.
- The question before an approval says what it is for, and the ones before an account is suspended or a client disabled say which tokens go on for some minutes.
- **No object can have the ID `*`** (all versions to 1.0.0-beta.5). A relationship or role at `docs.document:*` opened one object in `check`, but all of them in `list-objects`. Medium severity where people choose IDs, or where somebody took `*` for a wildcard. What counts for all objects is given at the application.
- **A policy that asks for groups or attributes of anybody but `principal` is refused when it is checked, submitted, published or made active again** (all versions to 1.0.0-beta.5 took it). `resource.owner in Group::"…"` and `resource.owner has department` were always false, so a prohibition with them never applied. Medium severity with such a policy. **Look through the policies that you have published:** they go on deciding as before. Send what the rule needs as an attribute of the resource.
- **`wardreeve restore`, `backup --check` and `backup --open` take a file that is not encrypted only with `--plain`** (1.0.0-beta.3 to beta.5). Whoever could write where the backups are could put a file of their own there. Low severity.
- Two changes of one person at the same moment could still overwrite each other (1.0.0-beta.5; before, they did so more often), if three requests met and two of them began in the same microsecond. Low severity.
- Low severity, all versions to 1.0.0-beta.5: the ID of a person in capitals in an attribute was taken for somebody else; `assignments/remove` with half of an assignment said that it was done; what went with a deleted object was not in the audit log; a tenant that was deleted and imported again could be decided by a policy from before, until a restart; the name of an organization
  could carry a link into mails; the download of one's own data had the network address of administrators; the failure of a webhook said which inner address a name has; a change through SCIM could cross the end of its token, and a `PUT` without `active` brought a suspended person back.
- The catalog of permissions says what *manage groups* and *manage people* do not check: access that comes from policies, relationships and attributes instead of roles.
- The audit log says what a role allows besides its permissions, and which scopes a client got.
- **A provider that was switched off or removed could still finish sign-ins that were under way**, for up to 15 minutes (all versions to 1.0.0-beta.5). Whoever switches a provider off because it was taken over expects that it is over. Low severity: it needs control of a provider that
  was trusted a moment before. Now it lets nobody in from that moment, and one more step ends the sessions and tokens that came from it ([how](docs/authentication/providers.md#when-a-provider-was-taken-over)).
- **The author of a policy could stop the server for every organization on it** (all versions to 1.0.0-beta.5): a text with conditions nested without end ended the process or kept it busy for minutes. Medium severity: it needs the right to write policies in one of the organizations, and takes nothing but availability.
  It matters where people who do not trust each other share a server. There are limits now: 1000 joined or nested conditions in a policy, 32 parts in a path.
- **Whoever may set up connections could do the same with the filter of a directory** (all versions to 1.0.0-beta.5), or connect a directory that answers with gigabytes. Medium severity, for the same reason. A filter has at most 1000 bytes.
- **Approvers can no longer be misled by a value.** A text such as `x, amount=5` looked in the mail and on the page like a second value. It stands in quotes now, and large amounts are written out instead of `1.25e+07`. Not in any published version.
- **Whoever has an account could keep the server busy with a passkey** (all versions to 1.0.0-beta.5): one with an RSA key of more than a million bits was accepted, and each sign-in with it took 20 seconds of a processor. Medium severity: nothing but availability, but any member could do it, and anybody where a tenant lets people register. An answer of an authenticator
  has at most 16 KiB now.
- **One organization could take memory, connections and processors from the others** on the same server (all versions to 1.0.0-beta.5), if it meant to. Medium severity where organizations that do not trust each other share a server, none where there is only one:
  - Keys and descriptions that other servers publish were kept in memory without an end: up to 1 MiB for each of 10,000 addresses. Now 2000, each with at most 100 keys and nothing but the keys.
  - While Wardreeve waited for the keys of a client on a slow server, for up to 10 seconds, a connection to the database waited too. The keys are read before.
  - Comparing passwords has places for all. One organization gets at most three quarters of them.
  - An answer of a directory ends after 8 MiB or 20 seconds, and the regular comparison with a directory keeps one person in memory at a time, not all.
- Whoever fails to prove a client all the time no longer fills the audit log: after as many failures in a minute as `WARDREEVE_RATE_LIMIT` says, they are only in the log of the server. Low severity.
- A notice of a provider that somebody signed out is remembered for a day at most, whatever end it names, and one that is older is refused (only 1.0.0-beta.5). Low severity.
- Any member could make a colleague's delegations useless by giving them a hundred others (all versions to 1.0.0-beta.5): only the newest were looked at. It took access away and gave none. Low severity.
- What people write in a request stands in quotes in the mail to the approvers, and an action has to look like one. Until 1.0.0-beta.5 a member could send up to 50 approvers a mail with paragraphs of their own, as often as they liked: requests that are withdrawn count towards the limit now. Low severity.
- A directory that is switched off while it checks a password connects and creates no account any more (to 1.0.0-beta.5). It let nobody in. Low severity.
- An agent looks at policies as they were understood, not at their text, to know what it has to leave to the server. A name written with escapes was overlooked.
- Recovery codes have about 74 bits instead of 50. NIST SP 800-63B-4 asks for 64. Old codes work until they are replaced, and stay under a slow hash.
- People get a mail when their recovery codes are replaced.
- A password that was allowed to be short because there was a second factor has to be replaced at the next sign-in when that factor is gone.
- An approval is not used up, and the operation refused, when the person who asked or too many of those who approved were suspended since.
- **To sign in again means to sign in again at the provider, too** (all versions to 1.0.0-beta.5). Who was still signed in there came back without a question, and `prompt=login`, `max_age` and whatever here needs a recent sign-in took it for a new one. Wardreeve sends `max_age=0` then, looks at the
  provider's `auth_time`, and refuses an answer that is older. Without `auth_time`, which GitHub never gives, nobody can tell, and it is as before ([which providers](docs/authentication/providers.md#signing-in-again)). Medium severity where applications or people rely on it.
- **Whoever may set up connections could stop the server for every organization on it with the name of an attribute** in the settings of a directory (all versions to 1.0.0-beta.5). Medium severity, for the same reason as the filter.
- Somebody who removed two ways to sign in at the same moment could be left with none, and a password that the organization does not take, or a provider that is switched off, counted as one (all versions to 1.0.0-beta.5).
- Wrong codes and passwords count for a name that nobody has as they do for one that somebody has. The difference told who exists (all versions to 1.0.0-beta.5). Low severity.
- An application that renews its tokens for fewer scopes gets an ID token for these, too. Low severity: it was entitled to what it got (all versions to 1.0.0-beta.5).
- What a device was allowed with a code is listed among the applications with access, where the person can end it (all versions to 1.0.0-beta.5).
- When an address is changed through SCIM, the old one hears of it, as with every other change. Low severity.
- An agent on a machine that slept answered the first questions from a copy older than `WARDREEVE_AGENT_MAX_AGE` allows (all versions to 1.0.0-beta.5). Low severity.
- Whoever confirms that it is them with the password of a directory is asked for there by their own name, whatever the form says. Guesses at the password of somebody else counted for the wrong person. Low severity, all versions to 1.0.0-beta.5.

### Added

- **Approvals for exact values.** `require_approval 2, amount` makes an approval count only for the amount that the approvers saw.
- **Applications ask for approvals** for the person who is there, learn what became of them, and use them up, once ([guide](docs/authorization/policies.md#approvals)).
- **Whoever is in charge of an object decides about requests for it**, when the model names an action with `approve`. No role in Wardreeve is needed; what waits is on the account page.
- Attributes and context can be amounts (`decimal`), times (`datetime`) and network addresses (`ip`), and policies can compare the time of the question (`context.sys.time`) with them.
- `visible` in all six libraries does what `mask_fields` and `limit_fields` ask of an application.
- A version says what its scenarios leave open, which relations lead to nothing, and how many stored relationships its model would not accept.
- *Insights* finds clients that nobody uses, secrets older than a year that never end, roles with permissions for something that is not there, and relationships that no longer fit. Clients show when they were last used.
- `GET /api/v1/requests?mine=true`: only what the caller may decide about.
- The metric `wardreeve_jobs_failed_total`.

### Fixed

All of it in every version to 1.0.0-beta.5.

- While the database was away, a valid token could be answered with 401, which makes applications throw it away. It is 500 or 503 now, and `check` by an agent was never affected.
- `list-objects` and `list-subjects` say `complete: false` when they could not decide about something. The limit of `list-subjects` counts people with access and no longer those who were looked at, so approvers are found behind many others.
- Entries of the decision log were lost together with one that the database does not take, such as a text with a zero byte.
- A review that ends leaves access alone that was given, or given for longer, since it began. Two people cannot both close the look back at an emergency.
- A new logo no longer takes back settings that somebody else changes at the same moment.
- One odd entry in a directory no longer ends the comparison for everybody after it.
- A tenant is created with its owner or not at all.
- A mail is not sent twice because the mail server hangs up early or Wardreeve stops, nor because sending took longer than 20 seconds. Mails wait up to three days for a mail server to be set up, instead of a number of attempts.
- A message is tried 15 times, which makes the two days that the documents promise. It was about 30 hours.
- Jobs that fail no longer look as if they had worked: `wardreeve_jobs_last_success_timestamp_seconds` stands still, and is missing where `WARDREEVE_JOBS` is off. A job that breaks in one tenant does not keep the others waiting.
- `/readyz` does not fail because all connections are in use, and a server that stops answers agents that wait, instead of hanging up on them after 20 seconds.
- *Overview* warns of secrets of providers that are about to end. The check of the audit log through the API cannot take a seal that is made meanwhile for a gap.
- A change of a role, a group or a status no longer looks through all relationships for the owners: 30 ms for each half million of them, in which the organization waited, are 0.1 ms. *Overview* and *Status* do not read everything that was sent in 30 days.
- A merge patch that names a field in other capitals changes it. Before, it was answered with 200 and did nothing.
- SCIM keeps the language of a person, and a phone number that stays the same stays confirmed.
- Signing out works for an application whose ID token is signed with a key that is gone: the person is asked.
- `wardreeve state` passes over clients that described themselves, whose name may be that of another one. The commands say within 5 seconds that the folder with the sign-in cannot be written to, instead of waiting without end.
- People are found by the commands also if many others have a name that begins the same.
- The export of the audit log takes the same filter for a request as the page does.
- The preview of a policy compares a sign-in that was as old as it was when the question was asked. Every question from yesterday was *sign in again* before, so a change was not seen.
- `list-objects` has the objects that other people approved for somebody, and with a delegation it takes half the time or less.
- **Libraries: a server that says nothing keeps nobody waiting longer than one question takes.** Threads that needed a token or a key waited one after another (Go, Python, Java), and a token with an invented key held up those with known ones (Go, Python, .NET), for 10 seconds each.
- Libraries: no token, because the server has no time, is asked for again like everything else that is safe to repeat. TypeScript keeps the known keys while the server is away: they do for an hour, as in the other libraries.
- Library for TypeScript: a caller who hangs up does not wait for the token that others want, too.
- Library for Java: the time for a request includes the body of the answer. Libraries for TypeScript and Python: a change is not repeated if its method is written in small letters. Library for Python: obligations may have fields of later versions.
- `GET /api/v1/deliveries` has pages (`after`, `limit`) instead of ending after 200 messages in silence. 429 says with `Retry-After` how long to wait in every case, and what the server refuses before it knows the operation is a problem in JSON, too.
- *Findings* names the managers of a group inside a group with an administrative role, not only those of the group itself.
- **Console: what somebody entered is not lost.** A new logo no longer takes unsaved settings along; a step of a wizard that is not finished is kept when one goes back; something chosen from a list without typing counts as a change that has to be saved; if a part of an import fails, the page says who was imported before; and who closes a dialog while it still works hears how it ended, with the secret if there was one.
- Console: a new version of policies that could not be submitted was saved again with each try. Pressing Enter before the search has answered no longer takes what belonged to the word before. A simulation no longer counts a role or person that is not on the screen any more.
- Console: what was decided in a review stays so when the list is filtered, and the progress counts it. If names cannot be loaded, nobody is called deleted. *Clear filters* empties the search field. The result of comparing a draft goes when the draft is saved. After something was deleted, the keyboard stays at the page.
- Where there are no passwords, the sign-in page no longer asks for one, and says when the browser cannot use passkeys.

## [1.0.0-beta.5] - 2027-01-01

**Update soon if other people can reach your server:** this version corrects defects in security that are in every version before it, each with an [advisory](https://github.com/bloopdex/wardreeve/security/advisories?state=published).
It also brings six languages besides English, libraries for C# and PHP, import of users, accounts and tenants that end, and the setup of an organization in files. Ten migrations, which only add; what behaves differently is in the [upgrade guide](docs/deployment/upgrading.md#from-100-beta4).
Still a beta, and examined by nobody outside the project.

### Security

- **People who lost an application went on getting tokens for it** (1.0.0-beta.1 to beta.4). With *Only people with a role in it may sign in*, that was asked at the sign-in, but not when a refresh token was used, for up to 90 days, nor for a token that another client got for this application. Decisions by
  `check` were not affected: they never looked at the token's age. The same holds for the second factor that an application asks for. Both are now asked for every new token. [GHSA-g2hq-hm2j-g6gp](https://github.com/bloopdex/wardreeve/security/advisories/GHSA-g2hq-hm2j-g6gp).
- **A registration could be prepared for somebody else** (1.0.0-beta.1 to beta.4), only where a tenant lets anybody register: with another person's address and a password of one's own. If that person clicked the link in the mail, the account existed, with a password that the stranger knew. Now the password has to be typed where the
  link was opened ([ADR-045](docs/adr/045-how-accounts-arrive.md)). [GHSA-9hg8-xfff-hqj8](https://github.com/bloopdex/wardreeve/security/advisories/GHSA-9hg8-xfff-hqj8).
- **One identity provider could get the answer of another** (1.0.0-beta.4), only for applications with sign-in pages of their own, in an organization with several providers of which one is dishonest or taken over: it sent the browser on to another provider, and was handed the code that came back. With that it could sign in as the person. An answer is now passed on only if it came to the address of the provider that the sign-in began with. [GHSA-mjcc-mxjc-8m92](https://github.com/bloopdex/wardreeve/security/advisories/GHSA-mjcc-mxjc-8m92).
- The secret name of a sign-in on an application's own pages also worked on the hosted pages, if somebody got hold of it (1.0.0-beta.4). Now it works only for the application, as documented. A sign-in that has begun when the server is updated starts again. [GHSA-76fg-8x2x-353j](https://github.com/bloopdex/wardreeve/security/advisories/GHSA-76fg-8x2x-353j).
- An imported password hash could demand any amount of memory and time (1.0.0-beta.1 to beta.4). Until now only the operator could bring one in, with a changed file for `wardreeve tenant import`. There are limits now, also for the new import of users.
- **A code by SMS could stand in for a passkey or an authenticator app** (1.0.0-beta.1 to beta.4), only where a tenant allows SMS codes: whoever had the password and the phone number could ask for one. SMS is now only for accounts with nothing better, as the documentation said. [GHSA-69pf-39ff-4fpj](https://github.com/bloopdex/wardreeve/security/advisories/GHSA-69pf-39ff-4fpj).
- Codes by mail could be asked for by hand where the tenant does not offer them (1.0.0-beta.1 to beta.4). [GHSA-76fg-8x2x-353j](https://github.com/bloopdex/wardreeve/security/advisories/GHSA-76fg-8x2x-353j).
- **People's own change of an address counts when the link sent there is opened**, not before ([ADR-047](docs/adr/047-an-address-counts-when-proven.md)). Until 1.0.0-beta.4 the old address stopped working at once, and the answer told which addresses are taken. [GHSA-76fg-8x2x-353j](https://github.com/bloopdex/wardreeve/security/advisories/GHSA-76fg-8x2x-353j).
- Older recovery links end when an account is recovered or its password is changed. [GHSA-76fg-8x2x-353j](https://github.com/bloopdex/wardreeve/security/advisories/GHSA-76fg-8x2x-353j).
- **A sign-in that somebody else had begun went on after a new password**, after a recovery and after *end all sessions*, for up to 15 minutes (1.0.0-beta.1 to beta.4). It mattered where a second factor is required and the account had none yet: whoever knew the old password could still set up one of their own. Such sign-ins end now too. [GHSA-c5g9-3cvc-3p55](https://github.com/bloopdex/wardreeve/security/advisories/GHSA-c5g9-3cvc-3p55).
- **Old secrets of a client came back** (1.0.0-beta.1 to beta.4), if it changed to a key, a certificate or no secret at all and later to a secret again: also one that was given up because it had leaked. Secrets end with the change now, and a change back needs a new one. [GHSA-fw5g-r49f-9ccm](https://github.com/bloopdex/wardreeve/security/advisories/GHSA-fw5g-r49f-9ccm).
- What lets somebody act as a client, such as a key or a trusted platform, and another person's address or phone number can be changed in the console only by somebody who signed in within the last hour, as for a new secret or an invitation (1.0.0-beta.1 to beta.4). API tokens are not affected. [GHSA-76fg-8x2x-353j](https://github.com/bloopdex/wardreeve/security/advisories/GHSA-76fg-8x2x-353j).
- An address with a wide @ and the like is refused.
- **A standby of PostgreSQL is never asked** (1.0.0-beta.1 to beta.4). An address that led to one by mistake, such as a proxy's for reading, made `check` answer with what the standby knew, which can be behind: access that had been taken away was still permitted. Of several addresses the primary is now found without `target_session_attrs`. [GHSA-rv8v-p38x-5hqw](https://github.com/bloopdex/wardreeve/security/advisories/GHSA-rv8v-p38x-5hqw).
- Two changes of the same object at the same moment could lose one that had been answered with 200, also one that took something away (1.0.0-beta.1 to beta.4). They wait for each other now. [GHSA-f38x-23xh-5q8j](https://github.com/bloopdex/wardreeve/security/advisories/GHSA-f38x-23xh-5q8j).
- **Whoever hung up at the right moment kept the keys of an outside client or provider from being read** (1.0.0-beta.1 to beta.4), for everybody and 30 seconds each time. The Go library had the same for the server's keys. [GHSA-54vj-2jrw-j99h](https://github.com/bloopdex/wardreeve/security/advisories/GHSA-54vj-2jrw-j99h).
- The Go and Python libraries accepted the server's known keys for longer than an hour while it was away. After an hour they refuse now, as they always said. [GHSA-q97m-rxm9-g52r](https://github.com/bloopdex/wardreeve/security/advisories/GHSA-q97m-rxm9-g52r).
- After signing out nobody is sent to an application that was switched off (1.0.0-beta.1 to beta.4). Its address may belong to somebody else by now. [GHSA-76fg-8x2x-353j](https://github.com/bloopdex/wardreeve/security/advisories/GHSA-76fg-8x2x-353j).
- **What was delegated or approved for an object ends when the object or its application is deleted** (1.0.0-beta.1 to beta.4). Until now it waited, and counted again for an object that got the same name later. [GHSA-76fg-8x2x-353j](https://github.com/bloopdex/wardreeve/security/advisories/GHSA-76fg-8x2x-353j).
- Approvals count only from people whose account works and who may still decide, at the moment the last one is given; and a role that can no longer be requested is not granted on an older request (1.0.0-beta.1 to beta.4). [GHSA-76fg-8x2x-353j](https://github.com/bloopdex/wardreeve/security/advisories/GHSA-76fg-8x2x-353j).
- A review of a group lists its managers too. They have all that its members have, and were missing (1.0.0-beta.1 to beta.4). [GHSA-76fg-8x2x-353j](https://github.com/bloopdex/wardreeve/security/advisories/GHSA-76fg-8x2x-353j).
- Marking somebody's phone number as confirmed needs control over that person, as it does for their address. [GHSA-76fg-8x2x-353j](https://github.com/bloopdex/wardreeve/security/advisories/GHSA-76fg-8x2x-353j).

### Added

- **Arabic, French, German, Japanese, Portuguese and Spanish** besides English: on all pages, in the console, in mails and text messages, and in the reasons that the API gives ([languages](docs/languages.md), [ADR-049](docs/adr/049-languages.md)). Arabic is read from right to left. People choose before, during or after the sign-in; an organization says which
  languages it offers. Translated by a machine, and not checked yet by anybody who speaks them.
- **Libraries for C# and PHP** ([libraries](sdk/README.md), [ADR-050](docs/adr/050-languages-of-the-libraries.md)): the same calls and the same shared tests as the other four, with ASP.NET Core, Laravel and Symfony. Files of the release; not in NuGet or Packagist.
- **More [frameworks](docs/integrations/frameworks.md)**, each tested in the framework itself: Fastify, Hono, NestJS, Flask, Django, Starlette, Spring Boot, and a route handler of Next.js. New calls: `admit` in TypeScript, `wardreeve_client.bearer`, `.flask` and `.django` in Python, `Bearer` in Java.
- **Every library checks the messages of [webhooks](docs/api/webhooks.md#check-the-signature)**: signature, time, and both secrets while one changes.
- **People see where they can go**: the account page lists the organization's own applications that let them in (*Applications*; `GET /api/v1/me/applications` for pages of your own).
- **A key instead of a secret at OpenID providers** (`client_auth: "key"`, `private_key_jwt`): made by Wardreeve for one connection, never shown, never expiring ([how](docs/authentication/providers.md#a-key-instead-of-a-secret)).
- **Reminders before something ends that others depend on**: the secret of an identity provider, if its last day was entered (`secret_expires_on`), and API tokens, also those of SCIM: by mail, on the overview, and as the events `connection.secret_expiring` and `token.expiring`.
- **Programs without a secret, set up in the console**: *Credentials*, *Sign in without a secret*, for GitHub Actions, GitLab CI, Kubernetes, other platforms, keys and certificates ([guide](docs/integrations/workloads.md)). Until now that needed the API; choosing a key or a certificate in the console could only fail.
  GitHub's new subjects with IDs are understood. If a rightly signed token is refused, the audit log says what it said.
- [How to put a program without any sign-in behind Wardreeve](docs/integrations/proxy.md), with oauth2-proxy, tested.
- Password managers find the page where a password is changed (`/.well-known/change-password`), for organizations with a host name of their own.
- **How long the audit log is kept** can be set (`audit.keep_days`, [ADR-051](docs/adr/051-keeping-the-audit-log.md)): never less than a year, by default for ever. The database itself refuses more, and the rest can still be verified.
- `language` of an account, also through import, SCIM and OpenID providers; the claim `locale`; `ui_locales` of an application and `ui_locales_supported`.
- **Mails in your own words**: an organization can replace the text of each mail and text message (*Settings*, *Mails*; `GET /api/v1/mail-texts`), for everybody or for one language ([how](docs/authentication/README.md#mails)).
- **The setup of an organization in files**: `wardreeve state pull`, `plan` and `apply` compare settings, applications, clients, policies, roles, groups, providers, webhooks and assignments with a file for version control ([how](docs/cli/README.md#common-tasks), [ADR-048](docs/adr/048-setup-in-files.md)).
- **Sign out everybody** at once, for when something was stolen and nobody knows how much: *Sessions* in the console, `wardreeve session end --everybody`, `DELETE /api/v1/sessions`. API tokens too, if asked ([when](docs/security/incident-response.md)).
- **Whoever signs out at an OpenID provider, or is signed out there, is signed out here**, if the provider sends back-channel logout messages, as Keycloak, authentik and Auth0 do. The address to register is on the page of the connection (`logout_url`).
- The audit log says with which API token, or through which client, somebody did something (`with`), and can be searched for it.
- **Import of users** from CSV or JSON, with their password hashes and a trial run: console, `wardreeve user import`, `POST /api/v1/users/import`. Hashes of scrypt and PBKDF2 are understood too.
- **`ETag` and `If-Match`**: a change is refused if somebody else was faster ([ADR-044](docs/adr/044-changes-at-the-same-time.md)). The console uses it. New: `GET /api/v1/roles/{name}` and `GET /api/v1/webhooks/{id}`.
- **Networks** from which an organization can be managed (`administration.networks`), and from which an API token works (`networks`), with an event when a token is used elsewhere ([ADR-046](docs/adr/046-networks-for-administration.md)).
- New passwords can be compared with a list of known ones, such as Have I Been Pwned or a copy of it, without telling it the password (`WARDREEVE_BREACHED_PASSWORDS_URL`).
- A webhook that nobody answers any more is reported by mail and with the event `webhook.failing`.
- Browsers are told when a passkey was removed or an account renamed (WebAuthn signals); for pages of your own there is `keepPasskeys` in `wardreeve-client/browser`, and `passkey_domain` in `GET /api/v1/me`.
- **Assistants and other programs that nobody registers** can use an API that lets them ([guide](docs/integrations/mcp.md), [ADR-043](docs/adr/043-clients-that-nobody-registers.md)), as MCP expects: they describe themselves at an address on the web (`published_clients` of an application). Built on a draft, off by default.
- Client libraries: `describe` makes what an API says about where to sign in (RFC 9728), and the middleware names it.
- **Attributes of people in tokens** under names of your choice (`claims` and `claims_in_access_token` of a client).
- **Accounts can end by themselves** ([ADR-042](docs/adr/042-ends-of-accounts-and-tenants.md)): a moment after which nothing of an account works (`valid_until`, `wardreeve user until`), and a rule that suspends unused accounts a week after a warning (`lifecycle.suspend_inactive_days`).
- **Tenants can be deleted**: suspended at once, erased after a time, with a way back until then (`wardreeve tenant delete` and `keep`, `PUT` and `DELETE /api/v1/tenants/{id}/deletion`, *Settings*, *Tenants*).
- **People can download what is stored about them** (`GET /api/v1/me/export`) and, if the tenant allows it, delete their account (`DELETE /api/v1/me`, `lifecycle.self_delete`).
- Names, addresses and IPs in audit records can be erased after a time (`audit.personal_days`).
- The metric `wardreeve_tls_certificate_expires_timestamp_seconds`, to notice a renewal that stopped.
- What a person downloads about themselves also holds the decisions about them that are in the log.
- Browsers that were remembered and not used for 400 days are forgotten.

### Changed

- **People get a mail when somebody connects their account to a provider or disconnects it, makes an API token for it, or an administrator changes their address or phone number.** The old address hears of a new one. Until now that was only in the audit log. Changes by SCIM or a directory send nothing: they come in large numbers from where the accounts are kept.
- Each decision in an access review is in the audit log (`review.decided`), and the console shows who decided and when. Until now only the last one was kept, outside the log.
- The event of a changed client names the programs that it trusts (`workloads`).
- Programs, styles and translations are sent compressed: the console is 182 KB instead of 577.
- The answer 410 of a webhook's receiver switches the webhook off.
- `password.blocked` counts at registration too. Where passwords are off, registration does not ask for one and leads to a passkey.
- The consent page names the application that access is for, and the attributes that the client learns.

### Fixed

- With several delegations for the same thing, one whose giver had lost the right hid another one that still worked. Each is tried now, the newest ten.
- A decision in an access review that was made while somebody else closed the review was stored and not carried out (1.0.0-beta.1 to beta.4). [GHSA-76fg-8x2x-353j](https://github.com/bloopdex/wardreeve/security/advisories/GHSA-76fg-8x2x-353j).
- An LDAP directory that answers slowly held up the regular work of all organizations while its accounts were compared: the end of sessions and accounts, seals, new keys (1.0.0-beta.1 to beta.4). [GHSA-q898-fv79-94px](https://github.com/bloopdex/wardreeve/security/advisories/GHSA-q898-fv79-94px).
- **One webhook that never answered delayed the mails of everybody** (1.0.0-beta.1 to beta.4), of other organizations too: codes and links went out when twenty of its messages had been tried, up to three minutes later. Each receiver now waits
  only for itself, and of the mails that wait, the newest goes first, so that a code does not queue behind a thousand invitations. [GHSA-q898-fv79-94px](https://github.com/bloopdex/wardreeve/security/advisories/GHSA-q898-fv79-94px).
- **The overview was slow in large tenants, and with 90 days failed**: with 3 million audit events and a million decisions it took up to 7 seconds, and 90 days more than the 30 seconds that a request may take. Now 1.8 and
  4 seconds. What one person did, or what happened to them, is found in the audit log in some milliseconds, however long it is. The upgrade builds two indexes for that, about 5 seconds for each million events.
- **Old decisions, tokens and messages were deleted all at once**, which PostgreSQL stopped after 30 seconds when there were some millions: then nothing was deleted, and there were more an hour later. They are deleted in pieces now, and trouble with one table does not keep the others. A tenant with a table that takes longer than 30 seconds to read can be exported.
- Lists that ended silently: the members of a group (the console showed 50), requests for access, reviews and versions of a policy now have `next`. **Somebody who approves for a part of the organization could miss requests** when 200 newer ones were waiting that were not for them.
- The comparison with LDAP directories waits a minute, not an hour, if the database was away when it was due.
- Deleting somebody read the whole decision log while all other changes of the organization waited: a quarter of a second for a million entries, and from some ten millions on it failed. The log finds a person by an index now (migration 10).
- The Go library opened a new connection for nearly every question when more than two were asked at once, which cost time and in the end every port of the machine. It keeps them now, also with an `http.Client` of your own that has no `Transport`.
- After PostgreSQL had restarted, a server with more than four connections waiting for work answered the first requests with 503, although the database was back (1.0.0-beta.1 to beta.4).
- Two people of the same name, or one person with two windows, who came from an identity provider for the first time at the same moment: only one got in, the other saw an error.
- **One person whom a directory no longer knows could keep all others here** (1.0.0-beta.1 to beta.4): if the last owner had left the LDAP directory, or anything else went wrong with one account, people who had left too were not suspended. Each is now treated for themselves. [GHSA-5w6w-4vxp-xg7q](https://github.com/bloopdex/wardreeve/security/advisories/GHSA-5w6w-4vxp-xg7q).
- The last owner, whom a group of an identity provider makes owner, could not sign in any more once the provider left that group out. Now they come in and keep it, and the event `identity.groups_refused` says so.
- A query parameter that is given twice is refused with 400. Until now the first one counted.
- A member of a group that is neither a user nor a group is refused with 400, not 503.
- `DELETE /api/v1/applications/{app}/objects/{type}/{id}` and other addresses with an ID that contains a slash, written `%2F`, were not found.

## [1.0.0-beta.4] - 2026-12-30

Applications can have sign-in and account pages of their own, and the console speaks of people and things by their names. Nothing that worked before works differently for applications
([upgrade guide](docs/deployment/upgrading.md#from-100-beta3)).

### Security

- Whoever may change the connections of a tenant could learn a stored client secret or directory password, by pointing the connection at a server of their own (1.0.0-beta.1 to beta.3). When the address of a provider changes, its
  secret now has to be entered again.

### Added

- **Sign-in on the application's own pages** ([guide](docs/authentication/own-pages.md), [ADR-037](docs/adr/037-application-owned-sign-in.md)): registration, sign-in, recovery, second factors, passkeys, providers, sessions
  and linked accounts, without a page of Wardreeve in between. The application's server does the steps over `/api/v1/login…` and gets an ordinary authorization code. For confidential clients of the
  organization itself, given by an owner: scopes `login` and `account.manage`, settings `login_origins` and `link_uri`; for the tenant `login.application` and `login.passkey_domain`.
  There is still no password grant, and browsers cannot call these endpoints.
- **Client libraries**: `signIn` and `account` in Go, TypeScript, Python and Java, passkeys in the browser with `wardreeve-client/browser`, and `name` to say what objects are called.
- **A hosted account page** at `/account/`, with the look of the tenant, apart from the console ([ADR-038](docs/adr/038-two-kinds-of-pages.md)).
- **Identity providers** in steps: fourteen to choose from with what each needs, how far it was tried, the redirect address to copy, and a check before anything is saved ([guide](docs/authentication/providers.md)).
- **Roles** in steps, with [every permission in words](docs/authorization/permissions.md), warnings for the dangerous ones, a title of their own, and who has them ([guide](docs/authorization/roles.md)).
- **Webhooks**: choose from the [catalog of events](docs/api/events.md) with examples, send a test, see what was sent and why it failed, send again, change the secret without a pause ([guide](docs/api/webhooks.md)).
- **Access explorer**: whether somebody may and why, who else, everything that one person has, and *What if?* with roles, relationships, attributes and unpublished policies, answered by the engine itself
  ([guide](docs/administration/explorer.md)).
- API: `events`, `permissions/catalog`, `connections/catalog`, `connections/check`, `names`, `applications/{app}/objects`, `me/places`, `me/identities`, `webhooks/{id}/secret|test|deliveries`, `deliveries/{id}/retry`; more in
  `simulate`, and the title of events in the audit log.
- `wardreeve client create APP NAME --kind own` for a client with pages of its own.
- An application with `account.manage` can let people delegate, as it could already show their delegations.

- API: `days` (1 to 90) for `GET /api/v1/overview`, and `builtin` in its count of applications: what comes with every tenant, the command line. Both are additions.
- **First steps** in the overview of a new tenant, a range from 7 to 90 days for all its figures, and actions in the command search (`Ctrl K`).

### Changed

- **The console was designed anew** ([design system](docs/design/README.md), [information architecture](docs/design/information-architecture.md), [report](docs/project/redesign-report.md)): fourteen entries by task instead of twenty-one,
  pages without boxes, menus for rows, drawers for details, the usual words, light and dark of equal quality, and layouts for a phone and a tablet. Addresses, rights and everything one can do are the same.
- The color of buttons that a tenant chooses is used on its sign-in and account pages, no longer in the console ([ADR-040](docs/adr/040-design-language.md)).
- Titles of events use the words of the console: "A role was assigned" instead of "A role was given". Their types are unchanged.
- The pages use two fonts that Wardreeve serves itself. The content security policy got `font-src 'self'`.

- **The console was written anew around tasks** ([guide](docs/administration/README.md), [ADR-039](docs/adr/039-names-and-catalogs.md)). It shows names instead of internal IDs and never asks for one; things are chosen from a field that searches. Developers
  switch IDs on under *Developers*, *ID lookup*. Connections, attributes and conditions are forms instead of JSON. Several rows can be changed at once, and unsaved work is not lost unasked.
- `accountURL` of the libraries leads to `/account/`, which needs a server of this version or newer.
- Whoever manages nothing no longer lands in the console after signing in.
- Service accounts of clients carry the name of the client.

### Fixed

- Events for a webhook that is switched off were counted as delivered.
- On narrow screens some lists of the console made the whole page wider than the screen.

## [1.0.0-beta.3] - 2026-12-30

Most of the [limitations](docs/limitations.md) of beta.2 are gone ([report](docs/project/limitation-resolution-report.md)). Several of them were found by building an
[application](docs/testing/local-full-stack-environment.md) on the public interfaces.
**Read the [upgrade guide](docs/deployment/upgrading.md#from-100-beta2) before you upgrade.**

### Security

- **Removing one's own passkey works** ([GHSA-r9vr-5f3g-hjmf](https://github.com/bloopdex/wardreeve/security/advisories/GHSA-r9vr-5f3g-hjmf)). In 1.0.0-beta.1 and beta.2 the account page and
  the API answered "There is no such object" when people removed one of their passkeys, so a lost device could still sign in until an administrator reset the sign-in methods of the
  account. The ID of a passkey is now written as base64url; the earlier spelling is still understood.
- **A session that ends for lack of use ends completely**, like one that is ended: its refresh tokens stop, and applications are told.
- **Agents hear when a session ends.** Its tokens are no longer answered from the copy; they go to the server, which refuses them.
- **The SAML bridge can remember used assertions in PostgreSQL** (`store_file`): across restarts, and between several instances.
- **Backups are encrypted** with the master key, and every changed byte is found before a restore begins.
- **A restore brings nothing back silently.** It also ends API tokens and recovery codes, and the command and the console say what is as it was at the time of the backup, until an administrator
  confirms that it was gone through.
- "Somebody else must approve" looks at everybody who ever wrote a part of the version, not only at the last.
- Attributes of people, which policies read, need a permission of their own: `tenant:users.attributes`.
- The logo of a tenant is a picture that Wardreeve keeps. The sign-in page loads nothing from addresses that an administrator typed.
- Where a tenant uses LDAP, a refusal no longer takes noticeably longer or shorter for names that exist.
- Policies that let in everybody who meets a condition, related to the object or not, are marked in the console and by `wardreeve policy test`. The wrong example of beta.1 was one.

### Added

- **For applications:** `prompt=create` begins with the registration. After registering or recovering, people go on to the application they came from
  (`initiate_login_uri` or `client_uri` of the client). The scope `account` shows people their own sessions, activity and delegations inside an
  application, and changes nothing about how they sign in. Every library has `create` and the address of the account page
  ([ADR-031](docs/adr/031-account-scope-and-way-back.md)).
- Signing out from an application no longer asks again if it passes the ID token of the sign-in; every library can (`signOutURL(back, idToken)`).
- Delegation takes a username or a confirmed address (`delegatee`), and the account page shows names instead of IDs.
- **Limits per tenant**: requests per minute, people, applications, relationships; in the console, the API and `wardreeve tenant limits`. One tenant can no longer take all database connections
  ([ADR-032](docs/adr/032-room-for-every-tenant.md)).
- `wardreeve backup` into a directory with `--keep`, `--check`, and `--seal` and `--open` for other tools ([ADR-034](docs/adr/034-backups-that-nobody-can-read.md)).
- `WARDREEVE_OUTBOUND_CA`: private certificate authorities for providers, webhooks, LDAP and mail.
- The caller's `traceparent` is in the log lines and passed on.
- An agent can serve HTTPS (`WARDREEVE_AGENT_TLS_CERT`, `WARDREEVE_AGENT_TLS_KEY`).
- The Python library is at PyPI and the Java library at Maven Central.
- Guides: [high availability with Patroni](docs/deployment/high-availability.md), [recovery to a moment](docs/administration/operations.md#to-a-moment), [Podman](docs/deployment/podman.md),
  [incident response](docs/security/incident-response.md), and a [whole application to try](docs/testing/local-full-stack-environment.md).
- Tests: a failover that Patroni does by itself, recovery to a moment, updates that are killed in the middle, a day of fuzzing for each parser every month.

### Changed

- `branding.logo_url` is gone; upload the picture again.
- `wardreeve migrate` gives up after five seconds if something else uses the tables, instead of making everybody wait behind it.
- The registration page says how long a password must be.

### Fixed

- `setup` and `migrate` give the server's own database login its rights in development mode too.
- A service that has the scope `admin` besides others can use what the others give it. More scopes never mean less.

## [1.0.0-beta.2] - 2026-12-29

**The product is now called Wardreeve.** It was Aegis, a name that many security products have ([why](docs/project/renaming-decision.md)). Your data,
accounts, sessions and policies stay as they are; settings, programs and packages have new names.
**Read the [upgrade guide](docs/deployment/upgrading.md) before you upgrade.**

### Changed

- Settings begin with `WARDREEVE_`. Those that begin with `AEGIS_` still work, with a warning, until 1.0.0.
- Programs, image, metrics, libraries, the Go module, the role in PostgreSQL and the DNS record for host names have the new name.
- The console is written anew in React and TypeScript, on the same public API ([ADR-028](docs/adr/028-react-console.md)).
- The documents are arranged by what you want to do ([start here](docs/README.md)). Old addresses of single files changed.
- `wardreeve check` and `wardreeve relations` take a person's name or address where they took only the ID.

### Added

- **Console:** an overview with what needs attention, sign-ins and refusals; everybody's sessions; *What if?* for relationships, roles and policy
  versions; a policy studio with checks while you type, comparison and a trial before publication; a portal for developers with examples that carry
  your settings, a token inspector and the description of every operation; the state of server, queues, backups and agents; search with Ctrl K.
- **Command line:** `init`, `app`, `client`, `user`, `role`, `permission`, `session`, `token inspect`, `audit query`, `policy validate` and `simulate`,
  `migrate status`, `backup`, `restore`, `diagnostics`, `completion` for bash, zsh, fish and PowerShell; `--json` for lists, `--help` everywhere.
- **API:** `GET overview`, `status`, `sessions` and `audit/export`, `POST simulate` and `tokens/inspect`; filters `request` and `until` of the audit log, and
  the names of the people in it; the limit of a path in time in explanations.
- **Libraries:** the ID of your own request goes along (`requestID`), an observer hears of every request, errors carry the server's request ID; TypeScript
  takes an `AbortSignal`, Java got `withAttempts`. A short first program in each language.
- **Docker:** a development setup with one command, an example with two servers, an application and an agent, and scripts for backup and restore. The
  pipeline starts each of them and scans the image for known vulnerabilities.
- The server's log holds the caller's `X-Request-Id` as `callers_id`.

### Fixed

- **A database machine that vanishes without closing its connections** stopped every answer until callers gave up and 15 seconds longer. Service is now
  back within seconds of the standby ([reliability](docs/reliability.md)).
- **With more work than a server can do**, every request waited until its caller gave up. What gets no connection to the database within 3 seconds
  is refused with 503 now, and the rest is answered.
- After a restart of PostgreSQL, the first requests failed on old connections. They now take a new one.
- **The policy that the console suggested for a new application was wrong:** whoever signed in with two factors could read every confidential document,
  shared with them or not. If you published it (`confidential-needs-second-factor`, a `permit` with the obligation `require_aal 2`), replace it by
  the new one, a `forbid … unless { context.sys.aal >= 2 }`.

## [1.0.0-beta.1] - 2026-12-29

The first release. It is complete against its [requirements](docs/requirements.md) and has **not been examined
by anybody outside the project**: use it to evaluate, not for other people's accounts. Read the
[limitations](docs/limitations.md) first. There is nothing to migrate from; interfaces may still change before
1.0.0, and each change will be listed here with what to do.

### Added

- **Signing in:** passkeys, passwords (Argon2id, checked against known ones), authenticator apps, recovery codes, codes by mail and SMS,
  invitations, recovery, step-up, reauthentication, risk checks, throttling, sessions that people can see and end.
- **Other providers:** OpenID Connect, LDAP and Active Directory, SAML 2.0 through the separate program `aegis-saml`; provisioning by SCIM 2.0.
- **Protocols for applications:** OpenID Connect with PKCE, client credentials, device flow, token exchange, refresh tokens with reuse
  detection, DPoP, mutual TLS, `private_key_jwt`, pushed requests, `authorization_details`, introspection, revocation, logout in both
  channels, registration of clients.
- **Authorization:** roles, relationships, groups in groups, hierarchies, attributes, context, denials and Cedar policies in one decision;
  obligations; capabilities; delegation; lists of objects and people; simulation; explanations; AuthZEN 1.0.
- **Policy lifecycle:** versions, tests, comparison, effect on recorded questions, review by a second person, publication, return.
- **Governance:** temporary and emergency access, requests and approvals, separation of duties, reviews, unused and dangerous access.
- **Tenants:** each with its own issuer, keys, policies, administrators, audit log, look and host names; export and deletion.
- **Operation:** `aegis setup`, `migrate`, `serve`, `check`, `rekey`, `restored`, `export`; health, metrics, sealed audit log, webhooks;
  container image, Compose and Kubernetes files.
- **The agent:** decisions beside the application from signed copies, which refuse when they are too old.
- **The console** for administrators, policy authors and people themselves.
- **Libraries** for Go, TypeScript, Python and Java, and an OpenAPI 3.1 description of the interface.

[Unreleased]: https://github.com/bloopdex/wardreeve/compare/v1.0.0-beta.5...HEAD
[1.0.0-beta.5]: https://github.com/bloopdex/wardreeve/compare/v1.0.0-beta.4...v1.0.0-beta.5
[1.0.0-beta.4]: https://github.com/bloopdex/wardreeve/compare/v1.0.0-beta.3...v1.0.0-beta.4
[1.0.0-beta.3]: https://github.com/bloopdex/wardreeve/compare/v1.0.0-beta.2...v1.0.0-beta.3
[1.0.0-beta.2]: https://github.com/bloopdex/wardreeve/compare/v1.0.0-beta.1...v1.0.0-beta.2
[1.0.0-beta.1]: https://github.com/bloopdex/wardreeve/releases/tag/v1.0.0-beta.1
