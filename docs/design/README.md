# Design system

How the console, the account page and the sign-in pages look and behave, and which component is used when. The values are in [`app.css`](../../internal/web/static/app.css) (colors, type, elements; also
used by the sign-in pages) and [`console.css`](../../console/src/console.css) (frame and components). Why it is made like this: [ADR-040](../adr/040-design-language.md).

Also: [information architecture](information-architecture.md), [component inventory](components.md), [audit of the console before the redesign](ux-audit.md), [report](../project/redesign-report.md).

## Principles

1. **Answer first.** A page begins with what somebody came for: the state, the list, the result. Explanations stand beside it, short, once.
2. **Quiet until something is wrong.** Neutral surfaces. Color means a state or a link, never decoration.
3. **Lines, not boxes.** Sections are divided by space and one hairline. A border all around is for things one can choose (a provider, an option), for code, and for empty places.
4. **One main action.** A page has at most one filled button. What is done rarely is in a menu, what destroys is last in it.
5. **Never color alone.** A state has a shape and a word: ● good, ◆ look at it, ■ bad.
6. **Say what happened.** Results, errors and limits in words of the task. No codes, no stack traces, no made-up numbers.
7. **Everything by keyboard.** What the mouse can do, the keyboard can, and the focus is always visible.

## Color

Every color is a pair, light and dark, in one custom property. Nothing in the components names a color directly. Dark is not the light one turned around: surfaces become lighter the nearer they are, and the
colors of states are paler and less saturated, so that they neither glow nor disappear.

| Property | Light | Dark | For |
|---|---|---|---|
| `--canvas` | `#f5f6f8` | `#0a0c0f` | Sidebar, behind a sign-in form |
| `--bg` | `#ffffff` | `#0f1216` | Page |
| `--sunken` | `#f3f4f7` | `#171b21` | Code, chosen segment, disabled field |
| `--raised` | `#ffffff` | `#1a1f26` | Menus, dialogs, messages |
| `--hover`, `--press` | 4.5 %, 8 % ink | 5.5 %, 10 % ink | Under the pointer, pressed |
| `--text`, `--soft`, `--muted` | `#14181f`, `#3b4350`, `#5a6270` | `#e7eaef`, `#c0c6d0`, `#98a1af` | Text, second, third. All three reach 4.5 : 1 on every surface they are used on |
| `--line`, `--edge`, `--field` | `#e5e8ed`, `#d3d8e0`, `#868e9c` | `#232830`, `#343b46`, `#6d7686` | Hairline, border of a button, border of a field (3 : 1) |
| `--accent` | `#2b4bc9` | `#9db2ff` | Links, focus, what is chosen |
| `--good`, `--warn`, `--bad` | each with `-mark` for the shape and `-wash` for a surface | | States |
| `--danger` | `#b8261e` | `#c23a32` | The button that destroys |
| `--brand`, `--on-brand` | `#1a1f29` on white | `#e9ecf1` on ink | The filled button |
| `--a`, `--b`, `--c` | blue, red, amber | paler | Series of a chart: allowed or succeeded, denied or failed, undecided |

**Whose color?** A tenant chooses the color of its buttons. It is used where its people are: on the sign-in pages and the account page. The console belongs to administrators and keeps its own, so that a red
brand does not make every button look dangerous.

## Type

[Hanken Grotesk](https://github.com/marcologous/hanken-grotesk) for text, [JetBrains Mono](https://github.com/JetBrains/JetBrainsMono) for code, addresses and keys. Both under the SIL Open Font License, served by
Wardreeve itself: no other server learns who opens the page. Until they are there, or if they are not, the system's font is used.

| | Size | Weight |
|---|---|---|
| Title of a page | 1.375 rem | 640 |
| Title of a section, of a dialog | 1 rem, 1.0625 rem | 640 |
| Heading within a section | 0.875 rem | 640 |
| Text, table, field | 0.875 rem | 400; what a row is about, heavier |
| Note, label of a fact | 0.8125 rem | 400, `--muted` |
| Large figure | 1.5 rem | 600, figures of equal width |
| Answer of the explorer, step of a wizard | 1.125 rem | 640 |

No capitals for emphasis.

## Space and size

- Steps of 0.25 rem. 0.5 between things that belong together, 1 inside a section, 2 between sections.
- A control is 2 rem high, 2.5 rem where a finger is the pointer. Fields there have 1 rem text, so that phones do not zoom.
- Corners: 4 px on small marks, 6 px on controls, 10 px on dialogs and choices.
- A shadow only on what floats: menu, dialog, message.

| Width | What changes |
|---|---|
| Wide | Sidebar of 14.75 rem, page up to 74 rem, settings with their heading at the left |
| Up to 72 rem | Six figures stand in two rows |
| Up to 60 rem (tablet) | The sidebar becomes a drawer behind a button in a bar at the top; what stood at the side of a page goes below |
| Up to 48 rem | Settings, steps and forms in one column |
| Up to 40 rem (of the table, not of the window) | Each row of a table is a small list with the headings as labels |

A note is at most 44 rem wide, a form 34 rem, a step 38 rem, a dialog 32 rem or 46 rem if it is `wide`, a drawer 30 rem. Nothing but code and drawings scrolls sideways, and those within themselves.

## Which one when

| Need | Use | Not |
|---|---|---|
| A few fields, or a decision | Dialog | A page |
| To look at one entry of a list | Drawer (`inspect`): the list stays where it is | A dialog in the middle |
| More than one screen of fields, made once | Steps (`Wizard`): nothing is saved before the last, and going back loses nothing | One long form |
| Settings that are changed now and then | `Sheet`: sections, and a bar for saving that appears with the first change | A button at the end of a long page |
| To choose one of up to five, seen at once | `Segments` for a view, `Radios` for a decision with an explanation | A list to unfold |
| To choose one of many | `Select`: searches on the server | A native list with hundreds of entries |
| Actions of one row or thing | `Menu` | A row of buttons |
| Something succeeded | Message at the corner | A dialog |
| Something failed | A sentence where it failed, and what one can do | A message that goes away |
| Something is destroyed, or many lose access | `sure`: what happens, in one sentence, and a button that names it | "OK" |

## Forms

- The label is above the field and stays there. Required fields have a red mark; if only some are optional they say *(optional)*.
- Help stands below the field, before one makes the mistake.
- Checked when it is sent, then at every change. The error is below its field, connected to it with `aria-describedby`, and the first one gets the focus.
- What was typed is kept when the server refuses. Leaving with unsaved work asks once.
- The server decides. The browser only checks what saves a round trip.

## States of a page

| State | Shown |
|---|---|
| Loading | Grey lines in the place of the content; the frame and the title stay |
| Empty | What would be here, why one wants it, and the button that makes the first one |
| Nothing found | What was searched, and how to undo the filter |
| Failed | The reason in a sentence, *Try again*, and the ID of the request in the technical view |
| Not allowed | The entry is not in the navigation; its address says that nothing is there |

## Motion

100 to 200 ms, only where it says where something came from: a drawer from its side, a menu from its button, a message from its corner. No motion for lists, numbers or charts. With *reduce motion* in the system
there is none at all.

## Accessibility

Every page is checked with axe-core for WCAG 2.2 A and AA and the best practices, in both themes, on a wide window, a tablet and a phone (`TestConsole`). By design:

- One `h1`; the navigation, the page and dialogs are landmarks with names; tables are tables also when they look like lists.
- Menus follow the pattern of the ARIA guide: arrows, Home, End, first letters, Escape back to the button.
- The focus is a ring of 2 px in `--accent`, and is never under a bar.
- Charts have the same numbers as a table below them.
- With forced colors (Windows high contrast) states keep their shapes.

## Changing it

A new color or size belongs in `:root`, with both themes, and in the tables above. A new component belongs in [`ui.tsx`](../../console/src/ui.tsx) if two pages need it. Look first whether one of the
[existing ones](components.md) does it. After a change run `npm run check && npm test && npm run build` in `console/`, then `go test ./cmd/wardreeve -run TestConsole`; with `WARDREEVE_TEST_SHOTS` it saves a picture of every page.
