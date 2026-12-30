# ADR-040: A design language of its own, and the console keeps its colors

- Status: **Accepted.** Continues [ADR-028](028-react-console.md); the rule that few packages run in the browser stays.
- Date: 2026-12-30

**Context.** The console worked, but looked like any administration template: boxes in boxes, one weight for everything, the red of a tenant on every button ([audit](../design/ux-audit.md)). New pages were made by copying old ones,
because nowhere stood what is used when.

**Requirements.** Recognizable, quiet, dense enough for daily work. Light and dark of equal quality. WCAG 2.2 AA. The strict content security policy stays, no server but Wardreeve is asked for anything, and no
package is added to what runs with the rights of an administrator.

**Alternatives.**

| Option | For | Against |
|---|---|---|
| A component library (Radix, shadcn, MUI) | Menus, dialogs and lists are finished | 30 to 100 packages in the browser; the look of everybody else; several set styles inline, which the policy forbids |
| Tailwind | Fast to write | A second language in every line; the values would still have to be decided |
| Tokens and components of our own | Fits, small, no package | Menus, hints and drawers have to be written and tested |
| The system's font | Nothing to load | Looks different on every system; figures of unequal width |

**Evaluation criteria.** Code that runs in an administrator's browser; the policy; whether a new page can be made without new styles; accessibility that can be tested.

**Evidence.** The browser offers what libraries were needed for: `popover`, `dialog`, `light-dark()`, container queries, `:has()`. The menu took 40 lines. All pages pass axe-core in both themes and three widths
(`TestConsole`). The script grew from 489 to 539 kB, the style sheet has 44 kB, the fonts 94 kB together, once.

**Decision.**

- Colors, type, space and corners are custom properties; every color is a pair for light and dark. The [design system](../design/README.md) says what they are and which component is for what.
- No boxes: sections are separated by space and hairlines. One filled button per page, in the color of ink. Color is for states and links.
- **A tenant's color is used where its people are**, on the sign-in and account pages, and no longer in the console.
- Hanken Grotesk and JetBrains Mono (SIL Open Font License) are embedded in the program. The policy allows fonts from the same origin only: `font-src 'self'`.
- The browser may remember a second choice besides the theme: that the sidebar is narrow. Neither says anything about a person.

**Consequences.** There is a place to look before one invents something. Whoever set a color for the console sees it only on the pages of their people now.

**Compatibility.** Nothing in the interface changed for this. Browsers from Chrome 124, Firefox 125 and Safari 17.5 on, as built.

**Security.** `font-src 'self'` permits what was forbidden before, but only from Wardreeve itself. Fonts are parsed by the browser; these two come from the packages of Fontsource, with exact versions and hashes in `package-lock.json`.

**Risks.** Own menus and drawers can have mistakes that a library has already made. Hence the tests with a keyboard and axe.

**Reconsider when** a second program needs the components, or tenants ask for a console in their own colors.
