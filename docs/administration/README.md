# Administration

What administrators do in the console, and where to find it. Everything here can also be done with the [API](../api/README.md), and most of it with
the [command line](../cli/README.md). Running the server itself is in [operations](operations.md).

The console is at `https://id.example.com/t/TENANT/console/`. You see what your roles allow. **Ctrl K** finds pages, people, groups
and applications.

| Area | What you do there |
|---|---|
| **Overview** | Sign-ins and refusals of the last days, what waits for you, and what looks unsafe |
| **Identity** | [People](#people), groups, service accounts, sessions |
| **Applications** | [Applications](#applications), their clients, policies, relationships and refused questions |
| **Developers** | Steps to connect code, examples in four languages, the token inspector, every operation of the API |
| **Authorization** | [Explorer](#why-may-somebody-do-this), [roles](#roles), requests, [reviews](#reviews), analysis |
| **Authentication** | How people sign in, other identity providers, signing keys |
| **Organization** | Name and look, host names, [audit log](#audit-log), webhooks, [status](#status) |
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

On the page of a person: their rights and where these come from, sign-in methods, sessions and tokens.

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

*Explorer* answers four questions with the same engine that answers your applications:

| | |
|---|---|
| **Why?** | May Ada do this, through which path, and what would have to change |
| **Who can?** | Everybody who may do something to one object |
| **What can they do?** | All objects of a type for one person |
| **What if?** | Who would lose or gain access if a relationship or role went away or came. Nothing is changed |

## Reviews

*Reviews*, *New review*: choose roles, say who looks at them and until when. The reviewer keeps or takes away each one. What nobody answered is kept,
unless you chose otherwise at the start.

## Audit log

Every change that matters for security, with who, what, when and from where. Filter by person, kind, time, or the ID of a request:
the answer to each request carries it in `X-Request-Id`, and so do error messages of the client libraries.

*Verify* proves that nothing was changed since the last seal. To prove it against somebody with full access to the database, keep
[checkpoints](../security/README.md#audit) in another place. Send events to your own systems with **webhooks**.

## Status

Database, background work, mail and webhooks that wait, the last backup made with `wardreeve backup`, and agents with the age of their
copies. For alarms use [metrics](operations.md#what-to-watch), not this page.
