# Trying roles and permissions

In the [local environment](local-full-stack-environment.md). Use two browsers, or a window for private browsing, to be two people at once. The strip *What Wardreeve decided* at the
bottom of each page shows the real answers to the last request, with their reasons.

## Seven things to see

| Do | See |
|---|---|
| Sign in as `vera`, open a document | It can be read; there is no button to change it. The server refuses too: hidden buttons are only a courtesy |
| As `olivia`, make `ethan` a viewer while he is signed in | His next click is decided by the new role. Nobody has to sign in again |
| As `ethan`, open *Members* by its address | Refused, and why |
| As `gus`, look around | Three documents and nothing else, not even the names of the projects |
| As `olivia`, share a document with `vera` for changing, then end it | It opens for changing, and closes with the next click |
| As `olivia`, open "Salary bands 2027" | Fieldnote asks for a second factor first, because Wardreeve's answer says so |
| As `maya`, open "Who leads after Maya" | Refused although she is a manager: a prohibition beats every role |

## Ask why

*Playground* asks Wardreeve any question: who, what, which object. It shows the answer, the path that led to it, and the policies that spoke. Site operators (`olivia`) can ask about others,
everybody else about themselves.

The administrator has the same in the console, as sentences: *Access explorer*, with people and documents chosen by name, *Who has access?* and *What if?* ([guide](../administration/explorer.md)).
From a terminal, with an API token of the administrator, it works by IDs:

```sh
export WARDREEVE_ISSUER=http://localhost:8080/t/fieldnote WARDREEVE_API_TOKEN=agt_...
wardreeve check --explain USER-ID read fieldnote.document:DOCUMENT-ID
```

## Change a role

In the console: *Roles*, *New role*. Give it a name, choose permissions from the list with their descriptions, look at the summary, make it, and assign it to somebody by name
([guide](../authorization/roles.md)). Fieldnote's next click is decided by it.

## Change the rules

1. <http://localhost:8080/t/fieldnote/console/>, *Applications*, *fieldnote*, *Policies*, *New version from the active one*.
2. Change a rule. The page checks it while you type and runs the 253 scenarios. A version whose scenarios fail cannot be published.
3. *Show the effect on real questions* compares it with what was asked lately. Then publish. The next click in Fieldnote is decided by it.
4. To go back, publish the earlier version again.

Or change files: `policy/` in Fieldnote's folder, tested without a server by `wardreeve policy test fieldnote ./policy`.

## The four kinds of administrator

| | May | May not | Try with |
|---|---|---|---|
| Operator of the installation: whoever has the tenant `system` | Make, suspend, limit tenants | Read accounts of a tenant; enter it without that tenant's owner | `wardreeve tenant list` on the server |
| Owner or `admin` of a tenant | Accounts, roles, policies, clients of that tenant. An owner also holds all rights in its applications | Reach another tenant | `admin` in the console |
| `app_admin` of one application | Its policies, roles and clients | Other applications; accounts | `wardreeve role assign app_admin vera --on application:fieldnote`, then sign in to the console as `vera` |
| Administrator in the application | What the application's model says, here members and projects of a workspace | Anything in Wardreeve's console | `adam` |

That none of them can go further is tested: `TestTwoTenants` calls every route with another tenant's rights, `TestCallerRules` and `TestApplicationRules` try the borders between the others.
