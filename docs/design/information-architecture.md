# Information architecture

Where things are in the console, and by which rule. The decision is [ADR-041](../adr/041-navigation-by-task.md).

## Navigation

```text
Overview
Applications            overview · clients · policies · relationships · decisions · settings
Directory
  Users                 profile · access · sessions · activity
  Groups
  Service accounts
  Sessions
Access
  Access explorer       check · who has access · what they can access · all access of a person · simulate · graph
  Roles                 roles · assignments
  Governance            requests · access reviews · insights
Authentication
  Sign-in rules         sign-in rules · signing keys
  Identity providers
Build
  Developers            quickstart · libraries · command line · API reference · token inspector · webhooks · errors · ID lookup
  Webhooks
Operate
  Audit log
  System status
  Settings
  Tenants               only in the tenant "system"
```

Fourteen entries instead of twenty-one, all visible on a laptop without scrolling.

## Rules

1. **Grouped by what one is doing**, not by the part of the server behind it. Who exists: *Directory*. What they may do: *Access*. How they prove who they are: *Authentication*. Connecting code: *Build*. Keeping it running: *Operate*.
2. **Pages that answer one question together are tabs of one entry.** A role and who has it. Requests, reviews and insights: all of them ask whether access is still right.
3. **An entry is there only if its page has something for this person.** The rights of an entry are in [`places.ts`](../../console/src/places.ts). A group without entries is not shown.
4. **Three levels at most**: entry, thing, tab. Below that, a drawer or a dialog.
5. **Everything has an address.** Tabs, filters and the time range stand in it: a view can be sent to a colleague, and Back does what one expects.
6. **Old addresses stay.** The redesign moved entries, not pages. `#assignments`, `#analysis` or `#keys` lead where they led.

## Where am I?

- The organization stands at the top of the sidebar, always, with the product below it. Changing the tenant is another address and another sign-in, so there is no switch that would suggest otherwise.
- Within an application, its name and mark are the title of every tab, with the way back above it.
- The current entry is marked with color, weight and `aria-current`.

## Finding

`Ctrl K` (`⌘ K`) finds, in this order: users, groups, applications and roles by name; then actions, such as *Add a user* or *Connect an identity provider*; then pages, also by other words for them (`sso`, `jwks`, `what if`). It offers
only what the person may do. `Ctrl B` narrows the sidebar to icons.

## Words

The same thing has the same name everywhere. The ones that were most often mixed before:

| Word | Means |
|---|---|
| User | An account of a person. In sentences, *person* |
| Service account | An account of a program |
| Application | What is protected: has policies, relationships, clients |
| Client | A program that connects for an application |
| Assign, remove | A role to or from somebody |
| Add, remove | A member, a relationship, a webhook |
| Create, delete | Something with a life of its own: a role, a group, an account |
| Enable, disable | What can be switched back on: a client, a provider, a webhook |
| Suspend, activate | An account or a tenant |
| Allowed, Denied, No decision | The three answers of the engine |
| Simulate | Ask the engine about a change that is not made |
