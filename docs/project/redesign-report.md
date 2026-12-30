# Report: the console designed anew

What the redesign of 2026-12-30 changed, how it was checked, and what is left. **Not published:** the newest release is still 1.0.0-beta.3.

| Before | After |
|---|---|
| ![The overview before: boxes on grey, a flat list of entries, red buttons](../images/console/before-overview.jpg) | ![The overview now: hairlines, groups by task, a time range](../images/console/overview.jpg) |
| ![The audit log before: chips, a form and a uniform table](../images/console/before-audit.jpg) | ![The audit log now: by day, the same event collapsed](../images/console/audit-log.jpg) |

## In short

- **Order:** fourteen entries in five groups by task instead of twenty-one by parts of the server. What answers one question stands together ([information architecture](../design/information-architecture.md)).
- **Look:** a [design system](../design/README.md) with its own colors, two embedded fonts, one filled button per page and no boxes. Light and dark are both designed, not one derived from the other.
- **Work:** menus in rows, drawers, first steps, a range of time, actions in the command search, filters in the address, a bar for unsaved changes, usual words.
- **The same:** every address, every right, every operation. The requests of the old and the new console were compared in the source: none is missing.

The [audit](../design/ux-audit.md) has it page by page.

## Pictures

| | |
|---|---|
| Overview | [light](../images/console/overview.jpg), [dark](../images/console/overview-dark.jpg), [tablet](../images/console/overview-tablet.jpg), [phone](../images/console/overview-mobile.jpg) |
| Applications | [list](../images/console/applications.jpg), [one](../images/console/application.jpg), [client](../images/console/client.jpg) |
| Users | [list](../images/console/users.jpg), [dark](../images/console/users-dark.jpg), [phone](../images/console/users-mobile.jpg), [one person's access](../images/console/user.jpg) |
| Roles | [list](../images/console/roles.jpg) ([before](../images/console/before-roles.jpg)), [one](../images/console/role.jpg), [creating one](../images/console/role-creation.jpg) |
| Identity providers | [catalog](../images/console/provider-catalog.jpg), [setting one up](../images/console/provider-configuration.jpg) |
| Webhooks | [choosing events](../images/console/webhook-configuration.jpg) |
| Access explorer | [an answer](../images/console/access-explorer.jpg), [graph](../images/console/graph.jpg) |
| Policy studio | [light](../images/console/policy-studio.jpg), [dark](../images/console/policy-studio-dark.jpg) |
| Audit log | [desktop](../images/console/audit-log.jpg), [tablet](../images/console/audit-log-tablet.jpg) |
| Developers | [quickstart](../images/console/developer-tools.jpg) |
| Others | [status](../images/console/status.jpg), [settings](../images/console/settings.jpg), [command search](../images/console/command-search.jpg) |

The data is that of Fieldnote, made up and on one machine.

## Changes of the interface

| Change | Why | Compatible? |
|---|---|---|
| `days` (1 to 90) for `GET /api/v1/overview` | One range of time for the whole page | Yes. Without it 14 and 30 days, as before |
| `applications.builtin` in its answer | A new tenant already has the application of the command line, and the first steps looked done | Yes, an addition |
| Titles of events | "A role was given" beside a button *Assign role* | Types are the same. Only who compares titles notices |
| `font-src 'self'` in the content security policy | Fonts from the same server | Yes. See [upgrading](../deployment/upgrading.md#from-100-beta3) if a proxy replaces the header |

No migration, no change of the libraries or the command line.

## Two reviews

After the first version was finished, every page was looked at in a browser, twice, in light and dark, at 1440, 1280, 820 and 390 pixels. Worth naming, because no test had found it:

| Found | Now |
|---|---|
| Several questions *Leave without saving?* on top of each other | One |
| 250 passed scenarios above the one that failed | Failed ones first, passed ones folded |
| The reference of the interface was 10,000 pixels long | By area, with a search |
| A new tenant had two of four first steps done, because of the built-in application | None |
| *disabled* as the reason of a denied answer | "The account is not active, so nothing is allowed." |
| "14 hours ago" for access that is known only by the day | "Today" |
| The command search repeated results, because two entries had the same key | One each, with a test |
| On a phone the box for choosing covered the end of long names | Room for it |
| *Saved, and never shown* for a secret before anything was saved | *Entered.* |

## Tests

| | Result |
|---|---|
| Go: `go vet`, `staticcheck`, all packages with PostgreSQL | pass |
| Browser: `TestConsole`, `TestConsoleTrouble`, `TestConsoleWizards` | pass. No check was removed; new are menus, the settings and credentials of a client, 19 more pages on a phone, 9 on a tablet, more ranges of time |
| Accessibility: axe-core, WCAG 2.2 A and AA and best practices, both themes | no finding on any page these tests open |
| Console: types against `openapi.json`, unit tests, built files equal the source | pass |
| [Fieldnote](../testing/local-full-stack-environment.md), 48 tests with the new build | pass |

The words that tests look for were changed with the words of the pages, and nothing else in them.

## What is left

- **Nobody outside has used it.** The reviews were by whoever built it. Five people doing ten tasks would find more than a third review.
- Tested in Chromium only. Firefox and Safari have what is used since the versions named in [ADR-040](../adr/040-design-language.md), but nobody looked.
- Screen readers were not tried by hand; axe-core finds perhaps half of what matters.
- People are shown by their username where they are referred to, not by the name they chose: that one is not unique, and anybody can change theirs.
- The console is in English only, like the sign-in pages.
