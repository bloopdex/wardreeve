# Administration

What administrators do in the console, and where to find it. Everything here can also be done with the [API](../api/README.md), and most of it with
the [command line](../cli/README.md). Running the server itself is in [operations](operations.md).

The console is at `https://id.example.com/t/TENANT/console/`. It is for those who manage something, and you see what your roles allow. Everybody's own account, with password, passkeys and sessions,
is another page: [`/account/`](../authentication/own-pages.md#hosted-pages), or a page of your application.

## Finding your way

- **Ctrl K** finds pages, people, groups, applications and roles from anywhere.
- **Things have names, not IDs.** Wherever you choose a person, a group, a role or a document, type a part of the name. Arrow keys and Enter choose, Backspace takes back.
- **Longer tasks go in steps**, such as connecting a provider or making a role. Nothing is saved before the last one, which shows what will happen. If you leave earlier, you are asked first.
- **What is dangerous asks before it happens**, and sensitive changes ask you to confirm that it is you if your sign-in is more than an hour old.
- Lists have a search, columns that sort, and boxes to change several rows at once.
- **For developers:** *Developers*, *Identifiers* shows IDs and technical details beside the names until you load the page again, and says what an ID from a log belongs to.

## What is where

| Area | What you do there |
|---|---|
| **Overview** | Sign-ins and refusals of the last days, what waits for you, and what looks unsafe |
| **Identity** | [People](#people), groups, service accounts, sessions |
| **Applications** | [Applications](#applications), their clients, policies, relationships and refused questions |
| **Developers** | Steps to connect code, examples in four languages, the token inspector, every operation of the API, identifiers |
| **Authorization** | [Explorer](explorer.md), [roles](../authorization/roles.md), assignments, requests, [reviews](#reviews), analysis |
| **Authentication** | How people sign in, [identity providers](../authentication/providers.md), signing keys |
| **Organization** | Name and look, host names, [audit log](#audit-log), [webhooks](../api/webhooks.md), [status](#status) |
| **Tenants** | Only in the tenant `system`: make, suspend and resume [tenants](#tenants) |

## Tenants

A tenant is a separate organization: nothing is shared between two. Use one for production and one for tests.

```sh
wardreeve tenant create acme --owner olga --email olga@example.com --name "Acme"    # on the server
```

prints or mails an invitation. A suspended tenant answers nothing; its data stays. `wardreeve tenant export` writes everything of one
tenant to a file ([moving a tenant](operations.md#moving-a-tenant)).

Two people should be owners, each with passkeys on two devices.

## People

*Users*, *New user*: a user name, and an address if you have one. Then *Send a link*, with which they choose a passkey or password. Without a mail server you get
the link and pass it on; it works once, for three days.

On the page of a person: profile, sign-in methods, roles and where these come from, sessions and activity. *Everything they have access to* leads to the explorer.

| Somebody | Do |
|---|---|
| leaves | *Suspend*. All sessions, tokens and rights end in the same moment. Delete later: that erases names and addresses, also from the audit log |
| lost their devices | Make sure who it is, outside of Wardreeve. *Remove passkeys and second factors*, then send a link |
| needs something for today | A role with an end: *Assignments*, or `wardreeve role assign ROLE USER --for 8h` |
| has too much | *Overview* and *Analysis* list unused and dangerous rights |

Put people into **groups** and give roles to groups. If SCIM manages a group, the other system decides who is in it, and so who has its roles.

## Applications

One entry for each thing whose access you control. In it:

- **Clients:** the programs, each with its own secret. To change a secret without a pause: add a second, change the program, remove the first.
- **Policies:** the versions of model and rules. [Working on policies](../authorization/policies.md) explains testing, trying and publishing.
- **Relationships:** who has what relation to which object. Usually your code writes these.
- **Decisions:** what was refused, and why. Permits are recorded only if you turn that on, because it is a record of what people do.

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

*Reviews*, *New review*: choose roles, say who looks at them and until when. The reviewer keeps or takes away each one. What nobody answered is kept,
unless you chose otherwise at the start.

## Audit log

[Every event](../api/events.md) that matters for security, with who, what, when and from where. Filter by what happened, who did it, to what, and time; in the technical view also by the ID of a request:
the answer to each request carries it in `X-Request-Id`, and so do error messages of the client libraries.

*Verify* proves that nothing was changed since the last seal. To prove it against somebody with full access to the database, keep
[checkpoints](../security/README.md#audit) in another place. Send events to your own systems with [webhooks](../api/webhooks.md).

## Status

Database, background work, mail and webhooks that wait, the last backup made with `wardreeve backup`, and agents with the age of their
copies. For alarms use [metrics](operations.md#what-to-watch), not this page.
