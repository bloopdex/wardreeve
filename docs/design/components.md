# Component inventory

Every component of the console, where it is and what it is for. They are Wardreeve's own; the browser gets React and nothing else ([ADR-028](../adr/028-react-console.md)). When to use which: [design system](README.md#which-one-when).

## Frame: `shell.tsx`

| Component | For |
|---|---|
| `Frame` | Sidebar, bar on narrow windows, menu of the person with theme and signing out, place for the page |
| `useShell` | The address, who is signed in, and moving the focus and the title with the page |

## Structure: `ui.tsx`

| Component | For |
|---|---|
| `Head` | Title, state, sentence, way back, actions and tabs of a page |
| `Panel` | Section with title, note and actions |
| `Tabs`, `Segments` | Parts of a thing; views of the same list or time ranges |
| `Setting` | Heading at the left, control at the right |
| `Facts` | Names and values |
| `Figure` | Number with label, explanation, and a link to where it comes from |
| `Lead` | First cell of a row: mark, name, second line |
| `Row`, `More` | Things side by side; details to unfold |

## Actions

| Component | For |
|---|---|
| `Button` | Tones: `primary` (one per page), none, `quiet`, `danger`; waits by itself while its work runs |
| `Go`, `Link`, `Out` | Button that leads to a page; link within the console; link to elsewhere |
| `Menu` | Actions of a thing or a row, the person's menu; groups, choices, reasons why one is not possible |
| `Copyable` | Code or a value with a button to copy |
| `Tips` | What an icon alone means, on hover and focus |
| `Finder` (`main.tsx`) | Search and actions with `Ctrl K` |

## Entering

| Component | For |
|---|---|
| `Form`, `Fields` | Fields from a description: text, number with unit, choices, lines, date and time, JSON, searched things, or one of its own |
| `Wizard` | Steps with review |
| `Sheet` | Settings with a bar for unsaved changes |
| `Radios` | A decision with an explanation for each |
| `Search` | Search field that asks the server while typing |
| `Select` (`select.tsx`) | One or several people, groups, roles, applications, events or objects, by name |
| `Where` | What a role applies to |
| `Attributes`, `Facets`, `Pairs` | Values by the model of an application, and free ones |
| `useUnsaved` | Asks before unsaved work is lost |

## Asking and telling

| Function | For |
|---|---|
| `ask`, `askThen` | Dialog with a form |
| `sure`, `sureThen` | Confirmation of something with consequences |
| `inspect` | Drawer at the side |
| `reveal` | A secret that is shown once |
| `toast` | Something succeeded |
| `act`, `attempt` | Do something, and say what came of it; confirm the sign-in again if the server asks |

## Showing

| Component | For |
|---|---|
| `Table`, `Pages` | List that filters, sorts, selects several, has a menu for each row, and becomes a list of cards without cards on a phone; `Pages` fetches more |
| `Tag`, `State`, `Tags` | Word with a shape: neutral, good, warn, bad |
| `Avatar` | Round for people, square for things; the color comes from the name |
| `Named`, `Thing`, `Party`, `RoleName`, `Scope`, `Readable` (`names.tsx`) | Things by their name, never by their ID |
| `When`, `Ago`, `Day` | Time, exact, relative, and by the day where no more is known |
| `Days` (`charts.tsx`) | Columns by day, with keyboard, legend and table |
| `Feed` (`events.tsx`) | What happened, by day; the same again and again becomes one entry |
| `Technical`, `Json`, `ID` | Identifiers and raw data, in the technical view only |

## Waiting, nothing, failure

`Load` and `Wait` (loading, failure, content), `Empty`, `Failure`.
