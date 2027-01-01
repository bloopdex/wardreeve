# Limitations

What this version does not do, does only partly, or does in a way that may surprise. Status of every protocol and product:
[compatibility](compatibility.md). What was removed from this list in 1.0.0-beta.3, how, and what stays for which reason: [report](project/limitation-resolution-report.md).

## Assurance

- **Nobody outside the project has examined it.** No penetration test, no audit, no certification. This is why it is a beta.
- Never tried with real accounts or devices: every named identity provider in the console (Google, GitHub, Microsoft, Entra ID, Apple, GitLab, LinkedIn, Discord, Okta, Auth0), Active Directory, hardware security keys, phones as passkeys,
  SCIM clients of other vendors, managed PostgreSQL. They are built from documentation, and tested with stand-ins.
- It has not run in production anywhere. [Measurements](performance.md) come from single machines.
- The name was [searched, not cleared](project/renaming-decision.md) by a lawyer.

## Access

- **A signed access token works until it expires**, 5 minutes by default, for everybody who only checks its signature. `check`, introspection and Wardreeve's own API refuse it in the next
  request after its session ended. [Who learns it when](adr/033-ends-reach-everybody.md).
- An [agent](deployment/agent.md#what-it-can-and-cannot-guarantee) is never as fresh as the server. When it is cut off it uses its copy until the maximum age, 60 seconds by default, and
  does not hear of ended sessions or suspended people in that time. Without a copy it refuses.
- Wardreeve cannot see whether an application enforces an answer or carries out an obligation, and trusts the attributes of objects that it sends.
- The role `owner` includes the data of all applications. Use `admin` for people who manage only Wardreeve.
- If a group managed by SCIM has a role, the other system decides who gets it.
- Networks bind administration and API tokens, not the sign-in to applications ([why](adr/046-networks-for-administration.md)).
- Emergency access is recorded and reviewed, not prevented.
- **The holder of the action that a model names for approvals chooses the approvers** by giving it to others ([approvals](authorization/policies.md#approvals)).
- An approval for certain values is not seen by lists: they leave such objects out.
- Roles cannot begin in the future, be given by a rule about attributes, or need approvals in several stages. What to do instead: [matrix](security-evolution/AUTHORIZATION-CAPABILITY-MATRIX.md).
- AuthZEN: attributes of the subject and of the action are accepted and not used. The answer names them.

## Signing in

- **With pages of its own, an application's server sees the passwords typed there.** Whoever breaks into it can read them while they are in it. That is why only an owner can allow it, for applications of the
  organization itself; passkeys are safe also then. [What it costs](authentication/own-pages.md).
- Applications with pages of their own do not share a sign-in: the browser holds no cookie of Wardreeve. Those that use the hosted pages do.
- Passkeys on the pages of an application on *another* domain work only in browsers that know related origins, and only if the tenant has a host name of its own. What the server answers is tested; no
  browser was tried.
- Browsers and password managers may ignore that a passkey was removed, and go on offering it. It does not work any more. For a deleted account they are not told.
- Second factors and passkeys of another system cannot be imported.
- Requests for access, delegations and API tokens have no methods of their own in the libraries: use `do`. API tokens can be made only on the hosted account page.
- An account has one address for notices. Whoever controls that mailbox reads them too.
- Level 2 is the highest level. Attestation of keys is not checked.
- SMS and mail codes are as weak as phone numbers and mailboxes. They are off by default.
- Without a mail server people cannot change their own address. Administrators can.
- Whoever knows an address can use up its three messages, after which codes and recovery links for it wait up to 15 minutes. Passwords and
  passkeys are not affected.
- Where a tenant uses LDAP, wrong passwords are answered on full seconds. If the directory needs longer than a second, how many seconds it took can still tell a known name from an
  unknown one.
- A provider that gives an address away again gives the account to the next person only if you use the address as the SAML name: use a lasting ID.
- Signing out of Wardreeve does not sign out of the provider that somebody came from. The other way round works where an OpenID provider sends back-channel logout messages, not through the SAML bridge.
  Without them a session here goes on until it ends by itself, also of somebody who was locked out there: use SCIM or short sessions for that.
- [Six of the seven languages](languages.md) were translated by a machine and checked by nobody who speaks them. The command line, the logs, the errors of OAuth and SCIM, and this documentation are in English.
- Whoever delegates must know the other person's exact username or address. There is no search, on purpose; whoever is signed in
  can still try one name after the other.

## Tenants

- The limit of requests is counted by each server for itself: with two servers a tenant can send twice as many. It protects the neighbours and is no measure to bill by.
- Tenants on one host name share a browser origin. Give tenants that do not trust each other their own host names.
- All tenants share one database. If they must not, run several installations.

## Running it

- PostgreSQL is the single point whose failure stops sign-in and central decisions, for as long as it takes to promote a standby: half a minute [with Patroni](deployment/high-availability.md)
  in our test. Setting it up and watching it is the operator's job.
- Only PostgreSQL 18 and newer. One writable region.
- After a migration old servers keep running, but do not start again ([ADR-026](adr/026-exact-schema-version.md)).
- After a restore, roles, suspensions and client secrets are as they were at the time of the backup. The command and the console say so and how many there are; only an audit log or receiver
  outside knows which were changed later.
- Copies for [recovery to a moment](administration/operations.md#to-a-moment) are made with PostgreSQL's tools and not encrypted by Wardreeve.
- One instance of `wardreeve-saml`, and a restart that forgets used assertions, unless you give it a [database](deployment/README.md#the-saml-bridge).
- Traces: the caller's trace is in the logs and passed on. There are no spans.
- No Helm chart. No KMS or HSM: the master key is a file or variable that your platform supplies.

## OpenID Connect

- No `claims` parameter, `address` scope, request objects, or pairwise subject identifiers. Discovery says so.
- Registration of clients needs a token. Programs that describe themselves ([MCP](integrations/mcp.md)) need none, where an application lets them in; that part follows a draft and can change with it.

[Why these were left out](adr/035-what-was-examined-and-left-out.md), and when to look again.

## Client libraries

- The libraries for C# and PHP are in no registry; install the files of the release. Two builds of the C# packages have the same content, but not the same bytes: `dotnet pack` writes the time into the archive.
- The PHP library fetches keys and a token for every request unless it is given a cache.
- No library for browsers and mobile applications, except for the passkey dialog in the browser: they use a certified OpenID Connect library, or the application's own server.
- The TypeScript library is not in npm; install the file of the [release](https://github.com/bloopdex/wardreeve/releases).
- An error while renewing a token is not the end of the session. Only `invalid_grant` is; with any other, such as `server_error`, keep the session and try again.

## Known shortcuts in the code

`git grep "shortcut:"` lists them, each with the limit and when to do better.
