# Audit of the console before the redesign

State of 2026-12-30, before the [redesign](../project/redesign-report.md): commit `c68f439`, looked at in a browser with the data of [Fieldnote](../testing/local-full-stack-environment.md), at 1440 × 900, 1280 × 900 and 390 × 844, and
page by page in the source. It lists what was wrong, what was done about it, and what had to stay.

## Everywhere

| Finding | Consequence | Done |
|---|---|---|
| Twenty-one entries in one list, by parts of the server. *Webhooks* and *Status* were below the edge at 900 px | One had to know that a role, who has it and who asks for it are three places | Fourteen entries in five groups; what belongs together became tabs |
| Everything in white boxes on grey, tables in boxes in boxes | Three borders between the eye and the data; everything equally important | No boxes: a white page, headings, hairlines |
| The buttons had the color of the tenant. In Fieldnote each main button was red | *New user* looked like *Delete* | The console has colors of its own |
| Two to seven buttons of the same weight in a head or a row, often red | A table of sessions was a column of red buttons | One main button; the rest in menus, the destructive one last |
| Words of its own: *Give a role*, *Take away*, *Look*, *Kept up by hand*, *Drawing*, *Withdraw* | One had to translate from every other product | The usual words, the same everywhere ([list](information-architecture.md#words)) |
| Empty places said *There are none.* | A dead end at the moment when somebody begins | What it is for, and the button that begins |
| The color theme was a list with the entry *As the system* in the bar at the top | Three controls beside the search that nobody needs daily | In the menu of the person |
| Settings in three columns, with one *Save* in the middle or at the end | Reading order unclear; one did not see what was unsaved | One column with the heading at the left; a bar that appears with the first change |
| No menus, no drawers, no way to look at an entry without leaving the list | Every detail was a page or was unfolded inside a table | Menus for rows and things, drawer for entries |

## Page by page

*For*: who mostly uses it. *Stays*: what the new page had to be able to do.

| Page | For, and to do what | What was wrong | Now | Stays |
|---|---|---|---|---|
| **Overview** | Administrator, daily: is all well? | Fixed to 14 days, and one part to 30. Eight events as a table of six columns. The hint had one word, *Look*. Failed sign-ins only in the chart. A new tenant saw zeros | Range of 7, 14, 30 or 90 days for everything. Hints say what to do and lead there. Six figures that lead to their source. First steps for a new tenant | Notices, figures, both charts with tables, methods, events |
| **Applications** | Developer: find one | Five columns of text; no way to do anything from the list | Mark, name, state of the policies; menu in the row | Creating, sorting |
| **One application** | Developer: is it set up? | Began with the list of clients; one had to look through six tabs to see that no policy was published | Overview with what is missing, clients, policies, last decisions | All tabs |
| **Client** | Developer: connect code | A dialog with some twenty settings of OAuth to create one; settings, secrets and examples in one long column | Creating asks for name, kind and addresses. Tabs *Connect* (values and code), *Settings*, *Credentials* | Every setting, also as JSON |
| **Policies, studio** | Developer: write and publish | Seven buttons in the head; 250 scenarios that passed pushed the one that failed out of sight; no sign of the way to publication | The way as four steps; passed ones folded; comparing and trying in one section *Before you publish* | Editor, suggestions, all checks, comparison, trial, review by a second person |
| **Relationships** | Support, developer | Form in a dialog without an example of what comes out | Sentences, filter by object, menu to simulate removing | Creating, removing, end dates |
| **Decisions** | Support: why was it refused? | Reason only after unfolding inside the table | Verdict in the row, details in the drawer, *Explain* | Filter, explanation |
| **Users** | Administrator: find a person | Name, username and address in three columns; no filter by state; actions only on the page | One column to recognize them, filter by state in the address, menu in the row | Search, creating, invitation |
| **One user** | Support | Nine sections below each other and seven buttons in the head | Tabs *Overview*, *Access*, *Sessions*, *Activity*; everything about signing in behind *Manage* | Every action |
| **Groups**, **one group** | Administrator | Table without actions; members and roles hard to tell apart | Members and roles as two sections, several members at once | Nested groups, end dates, SCIM |
| **Service accounts** | Developer | Two columns with the same name | State, created, menu; tokens on the page | Tokens, suspending |
| **Sessions** | Security: end one | Fifty red buttons; methods as four labels per row, two lines high | Quiet *End*, methods as text, what is unusual marked | Ending, more pages |
| **Access explorer** | Support, security: may they, and why? | The question beside an empty box; the answer began with *Yes* and a page of details | Question in one line above the answer. *Allowed* or *Denied* large, the reason below, the path as a chain, raw data folded | All six questions, simulation with everything it can do, the graph with its list |
| **Roles** | Administrator | Numbers of permissions as up to seven labels per role | Type, number and areas in one line, how often assigned; assignments as a tab | Separation of duties |
| **One role**, **new role** | Administrator: what does it allow? | Permissions as a wall of text; the steps looked like headings | By area, each to unfold for its technical name; steps at the side with a check for what is done | Steps, warnings, copying, history, on request, emergency |
| **Assignments** | Administrator: who has what? | Three filters above each other; two actions per row, one of them red | Two filters by name, selection, menu | Bulk removal, simulation |
| **Requests**, **reviews**, **analysis** | Approver, auditor | Three entries for one duty; findings with a term as their name | *Governance* with three tabs; each finding says what to do | All |
| **Signing in** | Security | Twelve fields in three columns | Methods, protection, passwords, sessions, own pages: one column | Every setting |
| **Identity providers** | Administrator: connect Google | Good steps; the catalog had Facebook, which cannot be chosen, between those that can; labels *Not tried with the real service* | Search, kinds, what is not available apart; short labels, explained on the next page | Steps, checking before saving, honest status |
| **Signing keys** | Operator | Three buttons to rotate, six to withdraw | Below *Sign-in rules*; one menu | Rotating, revoking |
| **Developers** | Developer: first request | The best page; 10,000 px of operations in the reference | Operations by area with a search; endpoints beside the code | Real values, four languages, inspector, errors, IDs |
| **Webhooks** | Developer: is it received? | States *waiting after 1 try*, *given up* | Pending, retrying, delivered, failed; details of the request in the drawer | Catalog of events, test, resend, rotation of the secret |
| **Audit log** | Auditor, support | Eleven chips, a form with five fields, then a table in which every row looked alike; 37 times *Relationships changed* | Kind and time at once, the rest on demand; by day; the same event again and again becomes one entry | Every filter, checking the seals, export |
| **Status** | Operator | A list that had to be read to the end to know whether all is well | One sentence at the top; agents, decisions and errors below | All checks |
| **Organization** | Owner | Logo, host names and export below the *Save* of other things | *Settings*, sections that save by themselves where they are separate | All |
| **Tenants** | Operator | Limits in a dialog without what is used | Table with menu | All |
| **Account page** | Everybody | Same look as the console with boxes | Settings with heading at the left; the color of the organization | All |
| **Sign-in pages** | Everybody | A thick red line on top of the card | The mark of the organization, one card, one type | Works without scripts, except passkeys |

## What was good and stayed

Names instead of IDs, the field that searches, checks before saving, explanations by the engine itself, tables for charts, honest status of providers, and that nothing works without the server saying so.
