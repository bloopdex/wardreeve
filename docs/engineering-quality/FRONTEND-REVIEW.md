# Console and pages

React without a router, a library of components or one for state ([ADR-028](../adr/028-react-console.md)); pages for signing in come from the server and work without the console.

## Findings

Seventeen, all corrected: UX-1 to UX-17 in the [audit](CODE-QUALITY-AUDIT.md#console-and-pages). Four of them share one cause each:

| Cause | Showed as | Where it is solved |
|---|---|---|
| A field of our own that looks like one of the browser, but tells nobody that it changed | UX-1 | `Value` in `select.tsx` sends the event that a field of the browser would |
| What was typed is read into an object, and what cannot be read is dropped | UX-6 | `Invalid` keeps what it could not read, and the wizard puts it back |
| The answer to an old question arrives after the next was asked | UX-4, UX-16 | Results know which words, and which texts, they belong to |
| *Not known* and *does not exist* are the same value | UX-8 | `unsure` beside the name |

## Proof

`TestConsoleKeeps` drives a browser through these. Four of the defects were put back, one after the other, and each time it failed.
`TestConsole`, `TestConsoleTrouble`, `TestConsoleTogether`, `TestConsoleWizards`, `TestConsoleLanguages` and `TestSignInPages` stayed as they were and pass.

## Accessibility

Each page in each language goes through axe-core without a finding of any weight. Beyond that: the focus no longer gets lost when the button that had it disappears (UX-17), *More filters* says whether it is open, and a word that is still being composed (Japanese, Chinese) is not searched for.
**Not tried:** a screen reader with a person who uses one.

## Languages

Two keys of the navigation were translated by mistake, so that in every language but English an entry was missing for people who may see only the second of its pages (UX-9). The type checker refuses that now: a key is one of the pages, and a translated text is not. New texts are in all seven, [not verified by speakers](../languages.md).

## Security

No HTML from text, trusted types, no address from data that is not checked, no token where a script could read it. Nothing found.

## Left as it is

`ui.tsx` is long ([AR-6](ARCHITECTURE-REVIEW.md#what-costs)). No tests of single components: what matters is what a person sees, and that is tested in a browser.
