# Limitations

What this version does not do, does only partly, or does in a way that may surprise. Status of every protocol and product:
[compatibility](compatibility.md).

## Assurance

- **Nobody outside the project has examined it.** No penetration test, no audit, no certification. This is why it is a beta.
- Never tried with real accounts or devices: Entra ID, Okta, Google, GitHub, Active Directory, hardware security keys, phones as passkeys,
  SCIM clients of other vendors, managed PostgreSQL. They are built from documentation.
- It has not run in production anywhere. [Measurements](performance.md) come from one machine.
- The name was [searched, not cleared](project/renaming-decision.md) by a lawyer. The libraries are attached to releases, and in no public registry.

## Access

- Signed access tokens work until they expire, 5 minutes by default, whatever happens to the session or person.
- An [agent](deployment/agent.md#what-it-can-and-cannot-guarantee) is never as fresh as the server, and uses its copy until the maximum age when it is cut off. It does
  not notice that a session ended before its access token does. It has no disk cache and no TLS.
- Wardreeve cannot see whether an application enforces an answer or carries out an obligation, and trusts the attributes that it sends.
- The role `owner` includes the data of all applications. Use `admin` for people who manage only Wardreeve.
- If a group managed by SCIM has a role, the other system decides who gets it.
- Whoever may change users can change attributes that policies read.
- "Someone else must approve" compares with the last editor of a policy version, not with everybody who ever changed it.
- Emergency access is recorded and reviewed, not prevented.
- AuthZEN: attributes of the subject and of the action are accepted and not used. The answer names them.

## Signing in

- Level 2 is the highest level. Attestation of keys is not checked.
- SMS and mail codes are as weak as phone numbers and mailboxes. They are off by default.
- Whoever knows an address can use up its three messages, after which codes and recovery links for it wait up to 15 minutes. Passwords and
  passkeys are not affected.
- With LDAP, the duration of an answer can reveal whether a local account exists.
- A provider that gives an address away again gives the account to the next person only if you use the address as the SAML name: use a lasting ID.
- Signing out of Wardreeve does not sign out of the provider that somebody came from.
- A session that ends for lack of use, unlike one that is ended, takes nothing with it: applications are not told, and their refresh tokens go
  on until their own end. Use the settings of the client to limit those.
- There is one language, English, for pages and mail.
- Ordinary people cannot search for others when they delegate; they need the ID.

## Tenants

- There are no quotas per tenant. One busy tenant can slow the others.
- Tenants on one host name share a browser origin. Give tenants that do not trust each other their own host names.
- The logo of a tenant loads from the address that its administrator gave, which sees the visitors of the sign-in page.
- No fact is cached, so each request reads the tenant from the database.

## Running it

- PostgreSQL is the single point whose failure stops sign-in and central decisions. High availability is your PostgreSQL's job; [what was tested
  and how long it takes](reliability.md). No tool that promotes a standby by itself was tried.
- Only PostgreSQL 18 and newer. One writable region.
- After a migration old servers keep running, but do not start again ([ADR-026](adr/026-exact-schema-version.md)).
- A restore brings back what was removed since the backup: API tokens, client secrets, roles, suspended people, used recovery codes.
  Applications are not told that sessions ended, and people who were invited need a new link.
- One instance of `wardreeve-saml`; it forgets used assertions when it restarts, and they stay valid for a few minutes.
- Private certificate authorities for outgoing calls only through the trust store of the system.
- No traces, no Helm chart, no KMS or HSM.
- `wardreeve backup` writes one file at one moment. For a loss of minutes at most you need archiving by a tool of PostgreSQL.

## OpenID Connect

- No `claims` parameter, `address` scope, request objects, or pairwise subject identifiers. Discovery says so.
- Registration of clients needs a token.

## Known shortcuts in the code

`git grep "shortcut:"` lists them, each with the limit and when to do better.
