# Administration

What administrators do in the console, and where to find it. Everything here can also be done with the [API](../api/README.md), and most of it with
the [command line](../cli/README.md). Running the server itself is in [operations](operations.md).

The console is at `https://id.example.com/t/TENANT/console/`. It is for those who manage something, and you see what your roles allow. Everybody's own account, with password, passkeys and sessions,
is another page: [`/account/`](../authentication/own-pages.md#hosted-pages), or a page of your application.

## Finding your way

![The overview: figures and charts of the last 14 days, what needs attention, recent activity](../images/console/overview.jpg)

- **Ctrl K** finds people, groups, applications, roles and pages from anywhere, and begins things, such as *Add a user*. **Ctrl B** narrows the sidebar to icons.
- **Your menu** at the bottom left has your account, the light or dark theme, and *Sign out*.
- **Things have names, not IDs.** Wherever you choose a person, a group, a role or a document, type a part of the name. Arrow keys and Enter choose, Backspace takes back.
- **Longer tasks go in steps**, such as connecting a provider or making a role. Nothing is saved before the last one, which shows what will happen. If you leave earlier, you are asked first.
- **What is dangerous asks before it happens**, and sensitive changes ask you to confirm that it is you if your sign-in is more than an hour old.
- Lists have a search, columns that sort, boxes to change several rows at once, and a menu **⋯** in each row with everything that can be done with it. Filters stand in the address, so a view can be sent to somebody.
- **For developers:** *Developers*, *ID lookup* shows IDs and raw data beside the names until you load the page again, and says what an ID from a log belongs to.

## What is where

| Area | What you do there |
|---|---|
| **Overview** | Sign-ins and decisions of the last 7 to 90 days, what needs attention, first steps in a new tenant |
| **Applications** | [Applications](#applications), their clients, policies, relationships and decisions |
| **Directory** | [Users](#people), groups, service accounts, sessions |
| **Access** | [Access explorer](explorer.md); [roles](../authorization/roles.md) and who has them; *Governance*: requests, [access reviews](#reviews), insights |
| **Authentication** | *Sign-in rules*, with the signing keys; [identity providers](../authentication/providers.md) |
| **Build** | *Developers*: steps to connect code, examples in four languages, the token inspector, every operation of the API, ID lookup; [webhooks](../api/webhooks.md) |
| **Operate** | [Audit log](#audit-log), [system status](#status), *Settings* with name, look, host names and export; *Tenants*, only in the tenant `system`: create, suspend and activate [tenants](#tenants) |

Why it is ordered like this: [information architecture](../design/information-architecture.md).

## Tenants

A tenant is a separate organization: nothing is shared between two. Use one for production and one for tests.

```sh
wardreeve tenant create acme --owner olga --email olga@example.com --name "Acme"    # on the server
```

prints or mails an invitation. A suspended tenant answers nothing; its data stays. `wardreeve tenant export` writes everything of one
tenant to a file ([moving a tenant](operations.md#moving-a-tenant)).

**Deleting one** takes two steps. In *Settings*, *Tenants* of the system tenant, or with `wardreeve tenant delete acme --confirm acme`, it is suspended at once and erased after 30 days, or as many as you
say (`--days`). Until then `wardreeve tenant keep acme` keeps it. Afterwards only a backup has it.

Two people should be owners, each with passkeys on two devices.

## People

*Users*, *Add user*: a user name, and an address if you have one. *Send an invitation* is switched on: a link with which they choose a passkey or password. Without a mail server you get
the link and pass it on; it works once, for three days.

**Many at once:** *Import* takes a file from another system or a spreadsheet, or in a script:

```sh
wardreeve user import people.csv --dry-run    # says what is wrong with whom, and makes nobody
wardreeve user import people.csv
```

The first line of the CSV names the columns: `username`, and if you like `name`, `email`, `email_verified`, `phone`, `status`, `external_id`, `must_change`, `password_hash` and `attributes.department` for any attribute. JSON with the same names works too. Who exists already is refused, so a corrected file can be sent
again. **People keep their passwords** if the old system gives their hashes: Argon2id, bcrypt, scrypt (`$scrypt$ln=15,r=8,p=1$salt$key`) or PBKDF2 (`$pbkdf2-sha256$i=600000$salt$key`), within [limits](../security/README.md#signing-in). Older formats such as MD5 or SHA-1 are refused: send those people an invitation. Mark an address
as verified only if the old system proved it. Nobody gets a mail.

The page of a person has tabs for their profile and sign-in methods, access and where it comes from, sessions, and activity. *Everything they can access* leads to the explorer.

| Somebody | Do |
|---|---|
| leaves | *Suspend*. All sessions, tokens and rights end in the same moment. Delete later: that erases names and addresses, also from the audit log |
| lost their devices | Make sure who it is, outside of Wardreeve. *Manage*, *Remove passkeys and second factors*, then *Send a recovery link* |
| needs something for today | A role with an end: *Assign role*, *Ends on*, or `wardreeve role assign ROLE USER --for 8h` |
| is here for a while | *Manage*, *Set an end date*, or `wardreeve user until USER 2027-06-30`. From that moment nothing of the account works |
| wants to know what is stored | On their account page, *Your data*, they download it themselves |
| has too much | *Overview* and *Governance*, *Insights* list unused and dangerous rights |

*Settings*, *Accounts and records* has rules for everybody: suspend accounts that were not used for some time (their owners get a mail a week before; the last owner and accounts managed by a directory are left alone), let people delete
their own account, and erase names and addresses from old audit records.

*Networks for administration* on the same page says from where the organization can be managed, such as `203.0.113.0/24`. Signing in to applications and one's own account are not affected. The network that you are in has to be among them. If nobody can get in any more, `wardreeve tenant anywhere acme` on the
server lifts it. [API tokens](../cli/README.md) can be bound in the same way, when they are made. [What this protects against, and what not](../adr/046-networks-for-administration.md).

If somebody else changed the same thing while your form was open, saving says so: load the page again, and make your change to what is there now.

Put people into **groups** and give roles to groups. If SCIM manages a group, the other system decides who is in it, and so who has its roles.

## Applications

One entry for each thing whose access you control. In it:

- **Clients:** the programs, each with its own secret. *Connect* has the values and code for it. *Credentials*, *New secret* changes the secret without a pause: the old one works for as long as you say.
- **Policies:** the versions of model and rules. [Working on policies](../authorization/policies.md) explains testing, trying and publishing.
- **Relationships:** who has what relation to which object. Usually your code writes these.
- **Decisions:** what was denied, and why. Allowed ones are recorded only if you turn that on, because it is a record of what people do.

## Roles

[Roles and permissions](../authorization/roles.md) explains how to make, give and review them.

| Role | For |
|---|---|
| `owner` | Everything, **including the data of all applications**. Few people |
| `admin` | Everything in Wardreeve, not the data of applications |
| `user_admin` | People and groups |
| `app_admin` | Applications and their policies; can be given for one application |
| `auditor` | Reads everything, changes nothing |

Nobody can give what they do not have. Make roles of your own from permissions such as `docs.document:read`; let them be requested, with
approvals, for a limited time, or in emergencies. A **separation of duties** says that nobody may hold two certain roles at once.

## Why may somebody do this?

The [explorer](explorer.md) answers with the same engine that answers your applications: whether somebody may, through which path, who else can, what one person has, and what would change if.

## Reviews

*Governance*, *Access reviews*, *Start review*: say until when, and if you like only one role, one group, or people who have been away. Whoever reviews keeps or revokes each entry. What nobody answered is kept,
unless you chose otherwise at the start.

## Audit log

[Every event](../api/events.md) that matters for security, with who, what, when and from where. Filter by kind and time, and under *More filters* by event, who did it, what it affected, and the ID of a request:
the answer to each request carries it in `X-Request-Id`, and so do error messages of the client libraries.
What somebody did with an API token or through an application is recorded as theirs, and names it (`with`). If a token was stolen, *Show everything done with it* in the details of an event, or `actor=api_token:ID`, lists what it was used for.

*Verify integrity* proves that nothing was changed since the last seal. To prove it against somebody with full access to the database, keep
[checkpoints](../security/README.md#audit) in another place. Send events to your own systems with [webhooks](../api/webhooks.md).

## Status

Database, background work, mail and webhooks that wait, the last backup made with `wardreeve backup`, and agents with the age of their
copies. For alarms use [metrics](operations.md#what-to-watch), not this page.
