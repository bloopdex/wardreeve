# Plan for the limitations

Written on 30 December 2026 against the [limitations of 1.0.0-beta.2](https://github.com/bloopdex/wardreeve/blob/v1.0.0-beta.2/docs/limitations.md). Every line of that document has a row here.
What came of each, with the evidence, is in the [report](limitation-resolution-report.md) under the same number.

**Rules.** A limitation counts as solved when a test that would fail without the change passes in the pipeline; a sentence in the documentation solves nothing. The
document is changed after that, not before. What is left out needs a reason that somebody can disagree with ([ADR-035](../adr/035-what-was-examined-and-left-out.md)).

**Order.** What gives access that should be gone; what reveals something; what stops the service; what is missing; what is inconvenient.

*Here* means: can be solved completely inside this project.

## Assurance

| # | Limitation | What it costs | Solution, and what was turned down | Work and tests | Compatibility | Here? Needs |
|---|---|---|---|---|---|---|
| L1 | Nobody outside has examined it | Flaws that its authors cannot imagine stay | None from inside; calling a review of our own an audit was turned down. Prepare: threat model, list for examiners, more fuzzing, a rehearsal | A day of fuzzing per parser; tests for refusal by default; rehearsal of a report | – | No. An examiner: money or a volunteer |
| L2 | Never tried with Entra ID, Okta, Google, GitHub, Active Directory, other SCIM clients | Differences from the standard show at the first customer, and are about identity | Stand-ins that behave as documented; the real ones stay marked as not tried | Stand-ins exist: `TestFederation`, `TestGitHub`, `TestLDAP`, `TestSCIM` | – | No. Accounts |
| L3 | Never tried with hardware keys and phones | Their software differs from a virtual authenticator | A guide for trying them, with a table to fill in; virtual authenticator in a real browser | Browser tests of the local application | – | No. Devices |
| L4 | Never tried with managed PostgreSQL | Rights and failover differ | Needs only two roles and no extension | – | – | No. An account |
| L5 | Not in production anywhere, measured on one machine | Defects that need time and people | A whole application on it, used through a browser; measurements on a second kind of machine | [Local environment](../testing/local-full-stack-environment.md); `TestLoad` in the pipeline | – | Partly. A real application for a month |
| L6 | Name not cleared by a lawyer | A claim could force another name | None from inside | – | – | No. A lawyer |
| L7 | Libraries in no public registry | Nobody installs from a release page | PyPI by trusted publishing, Maven Central with a signature; stored tokens for PyPI were turned down | Metadata, sources and documentation, workflow, installation from the registry ([ADR-036](../adr/036-libraries-in-registries.md)) | New names of files, same coordinates | Yes, with the owner's accounts |

## Access

| # | Limitation | What it costs | Solution, and what was turned down | Work and tests | Compatibility | Here? Needs |
|---|---|---|---|---|---|---|
| L8 | Signed access tokens work until they expire | A dismissed person goes on for up to 5 minutes at applications that only check the signature | Cannot be solved for whoever only checks a signature. Everybody else must hear at once. Shorter tokens were turned down: more refreshes, same gap | State the time per kind of caller ([ADR-033](../adr/033-ends-reach-everybody.md)) | – | Retained |
| L9 | An agent does not notice that a session ended | The same, with an agent, although it asks the server all the time | Ended sessions become part of the signed copy. Asking the server for each token was turned down: that is what an agent avoids | Feed, copy, refusal; test with a real agent | Agent of beta.3 needs a server of beta.3 | Yes |
| L10 | An agent uses its copy while cut off | Withdrawn access goes on for up to the maximum age | It is the purpose of an agent; the age can be set | – | – | Retained |
| L11 | An agent has no TLS | Another program on the network reads questions and the token | HTTPS with a certificate file that is read again when it changes | Settings, test over HTTPS | Off unless set | Yes |
| L12 | An agent has no copy on disk | It refuses after a restart without a server | Turned down: answers of unknown age, relationships of everybody on the disk | – | – | Retained |
| L13 | Wardreeve cannot see whether an application enforces | An application that ignores answers protects nothing | The libraries refuse on errors and unknown obligations; more is impossible | – | – | Retained |
| L14 | `owner` includes the data of all applications | An owner can read what they should not | The role `admin` exists for this | – | – | Retained |
| L15 | SCIM groups with a role | Another system decides who administers | It is what the administrator asked for by giving the group a role; the analysis names it | – | – | Retained |
| L16 | Whoever may change users can change attributes that policies read | A help desk can give itself access | A permission of its own. Marking single attributes was turned down: one more thing to forget | Permission in the API, SCIM and console; test for refusal | Roles that need it must get it; the built-in ones have it | Yes |
| L17 | Approval compares with the last editor only | Two people can wave each other's work through, or one alone with a trick | Remember everybody who wrote a part | Migration, comparison, test | Versions before the update know their last editor only | Yes |
| L18 | Emergency access is not prevented | Misuse is found afterwards | It is its purpose; others are told at once | – | – | Retained |
| L19 | AuthZEN: attributes of subject and action not used | A caller may believe that they count | The answer names them. Using them was turned down: a caller could make its people whatever a policy wants | – | – | Retained |

## Signing in

| # | Limitation | What it costs | Solution, and what was turned down | Work and tests | Compatibility | Here? Needs |
|---|---|---|---|---|---|---|
| L20 | Level 2 is the highest; no attestation | Cannot demand a make of key | Turned down (ADR-035) | – | – | Retained |
| L21 | SMS and mail codes are weak | Whoever has the number or mailbox gets the code | Off by default, never the stronger factor | – | – | Retained |
| L22 | A stranger can use up somebody's messages | Codes and recovery wait up to 15 minutes | Without a limit the stranger could fill the mailbox. Passwords and passkeys go on | – | – | Retained |
| L23 | With LDAP, the duration tells whether an account exists | A list of names for guessing | Refusals wait for the next full second. Asking a directory for invented names was turned down: load on somebody else's system, and still a difference | Delay in one place; test measures both | Wrong passwords take a second where LDAP is used | Yes, up to a directory slower than a second |
| L24 | An address given away again, used as SAML name | The next person gets the account | Cannot be seen from here. The guide demands a lasting ID | – | – | Retained |
| L25 | No sign-out at the provider somebody came from | They stay signed in there | Turned down (ADR-035) | – | – | Retained |
| L26 | A session that ends unused takes nothing with it | Refresh tokens go on for weeks after a laptop was forgotten | The same end for every reason, by a job each minute | Job, end of refresh tokens, notice to applications; test | Applications hear of more ends | Yes |
| L27 | One language | People who do not read English | The texts are in one place; which languages, and who keeps them right, is a decision | – | – | The owner's decision |
| L28 | Delegating needs an ID | Nobody knows it | Username or confirmed address. A search for everybody was turned down: it lists all people to anybody | API, account page, libraries; tests | The ID still works | Yes |

## Tenants

| # | Limitation | What it costs | Solution, and what was turned down | Work and tests | Compatibility | Here? Needs |
|---|---|---|---|---|---|---|
| L29 | No quotas; one tenant can slow the others | One customer's mistake is everybody's outage | A share of the connections that needs no setting; limits that the operator sets. Exact counting over all servers was turned down: a write per question ([ADR-032](../adr/032-room-for-every-tenant.md)) | Pool, limits, console, command; tests with two tenants | No limits unless set | Yes |
| L30 | Tenants on one host name share a browser origin | A flaw in a page reaches the neighbours | Host names of their own exist since beta.1; browsers draw this line, not we | – | – | Retained |
| L31 | The logo loads from an address that an administrator typed | That address sees everybody who opens the sign-in page | Upload, kept in the database; no SVG | Column, endpoint, console, policy of the pages; tests | `logo_url` is gone: upload again | Yes |
| L32 | Each request reads the tenant from the database | One indexed read | Turned down: a cache can say yes after a no; measured as not worth it | – | – | Retained |

## Running it

| # | Limitation | What it costs | Solution, and what was turned down | Work and tests | Compatibility | Here? Needs |
|---|---|---|---|---|---|---|
| L33 | PostgreSQL is the single point; no promotion by itself was tried | An outage lasts until somebody wakes up | Patroni with etcd, as a guide that a test carries out. A second store was turned down (ADR-004) | [Guide](../deployment/high-availability.md), `TestPatroni` in the pipeline | – | Yes for the test. The operator runs it |
| L34 | PostgreSQL 18 only; one writable region | Older servers must be updated first | Turned down (ADR-035) | – | – | Retained |
| L35 | Old servers do not start again after a migration | A rolling update needs a short overlap | Turned down for now ([ADR-026](../adr/026-exact-schema-version.md)); the refusal and an interrupted migration must be tested | Tests: refusal, waiting for tables, killed in the middle | – | Retained, now tested |
| L36 | A restore brings back what was removed | Dismissed people and withdrawn tokens work again | End everything that can be ended; name the rest until somebody confirms. Guessing what was withdrawn is impossible from the backup itself | `restored` ends tokens and codes too; report in command and console; tests | API tokens must be made again after a restore | Partly: only a log outside knows |
| L37 | One instance of the SAML bridge, which forgets assertions | A stolen assertion works again after a restart; no second instance | Remember them in PostgreSQL. A shared cache was turned down: another server to run | Table, setting; tests with two bridges and a restart | In memory unless set | Yes |
| L38 | Private authorities only through the system | Every image must be changed | A file for outgoing calls | Setting; test with an authority of its own | Off unless set | Yes |
| L39 | No traces | A slow request cannot be followed across services | The caller's trace in logs and onwards. Spans were turned down: a large library in a program that handles keys | Header, log, outgoing calls; test | – | Partly by choice |
| L40 | No Helm chart, KMS or HSM | Some companies demand them | Turned down until somebody does (ADR-035) | – | – | Retained; a KMS needs an account to test |
| L41 | A backup is one unencrypted file at one moment | A stolen file is everybody's personal data; up to a day is lost | Encrypt with the master key, check, rotate ([ADR-034](../adr/034-backups-that-nobody-can-read.md)); recovery to a moment with PostgreSQL's tools. Reimplementing archiving was turned down | Format, options, fuzzing; a test that destroys a table and goes back to before | Older backups can still be restored | Yes |

## OpenID Connect

| # | Limitation | What it costs | Solution, and what was turned down | Work and tests | Compatibility | Here? Needs |
|---|---|---|---|---|---|---|
| L42 | No `claims`, `address`, request objects, pairwise subjects | A few applications cannot use it | Turned down one by one (ADR-035); discovery says so | Conformance suite | – | Retained |
| L43 | Registration of clients needs a token | – | It is a protection | – | – | Retained |

## Found on the way

Building the [local application](../testing/local-full-stack-environment.md) with the published interfaces showed what no list had:

| # | Limitation | What it costs | Solution | Work and tests | Compatibility |
|---|---|---|---|---|---|
| L44 | **Nobody could remove their own passkey** | A lost device still signs in | One spelling of the ID in every answer and every address | `TestRemovePasskey`, `TestKeyID`; advisory | The earlier spelling is still understood |
| L45 | No way from an application to the registration and back | People end on an account page and are lost | `prompt=create`, `initiate_login_uri` ([ADR-031](../adr/031-account-scope-and-way-back.md)) | API, pages, libraries; tests | – |
| L46 | An application cannot show people their own sessions and activity | Every application sends them away | Scope `account`, read-only | Tests that it changes nothing | – |
| L47 | The scope `admin` next to others gave less than the others alone | Services were refused what they had | More scopes never mean less | Test | – |
| L48 | In development mode the server's login lacked rights | The first start fails | `setup` and `migrate` give them | Test | – |
| L49 | A policy that permits everybody looks like any other | The wrong example of beta.1 went unnoticed | Mark it in console and command | Tests of the starting policy with strangers | – |
