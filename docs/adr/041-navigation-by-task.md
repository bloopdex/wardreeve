# ADR-041: The console is ordered by tasks, and addresses stay

- Status: **Accepted.**
- Date: 2026-12-30

**Context.** The navigation had twenty-one entries, named and ordered like the packages of the server. The last ones were not visible on a laptop. Answering "is this access still right?" needed four of them.

**Requirements.** All entries visible at 900 px. Nobody sees an entry that leads nowhere for them. Links in documents, tickets and bookmarks go on working. No capability is lost.

**Alternatives.**

| Option | For | Against |
|---|---|---|
| Groups that unfold | Room for everything | What is folded is not found; one more click each time |
| Everything below an application | Clear context | People, roles and records belong to the organization, not to an application |
| Fewer entries, what belongs together as tabs | Short; related things side by side | Some pages are one level lower |
| A second bar at the top | Usual in large suites | Two places to look; nothing left for small screens |

**Evaluation criteria.** Entries without scrolling; steps for the ten most frequent tasks; whether old addresses work.

**Evidence.** Fourteen entries need 700 px. `TestConsole` opens each of the old addresses. The [audit](../design/ux-audit.md) has the pages before and after.

**Decision.** Five groups by task: *Directory*, *Access*, *Authentication*, *Build*, *Operate*, and above them *Overview* and *Applications*. Roles and assignments, requests, reviews and insights, and sign-in rules and signing keys are tabs of
one entry each. The [information architecture](../design/information-architecture.md) has the rules and the words. **Addresses are not renamed**: `#assignments` shows the tab *Assignments* of *Roles*. The command search finds every page by its name, also those that are tabs.

**Consequences.** Names of entries and buttons in older guides and screenshots are different. The guides of this repository were changed with it.

**Compatibility.** The interface got two additions: `days` for `GET /api/v1/overview`, and `builtin` in its count of applications. The titles of events in `GET /api/v1/events` use the same words as the console now; their types, which programs use, are unchanged.

**Security.** What is shown still follows from rights that the server tells and checks again.

**Reconsider when** an entry gets more than six tabs, or people look for something in the wrong group again and again.
