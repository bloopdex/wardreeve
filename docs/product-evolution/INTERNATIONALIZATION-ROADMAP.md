# Internationalization

What is there is described in [languages](../languages.md); the design is [ADR-049](../adr/049-languages.md). This page says what is covered, what proves it, and what is missing.

## Coverage

| Surface | Languages | Proof |
|---|---|---|
| Sign-in, second factors, registration, recovery, invitation, consent, device codes, sign-out, errors | 7 | `TestLanguages` goes through them in each |
| Account page, console | 7 | `TestConsoleLanguages`: every page, each language, two widths, with axe-core. `TestConsoleWizards` adds a long dialog in Arabic and German |
| Mails, text messages | 7, and texts of the organization's own per language | `TestLanguages`, `TestTexts` |
| `detail` and `fields` of the API | 7, by `Accept-Language` or the account | `TestLanguages` |
| Claims, discovery, `ui_locales`, SCIM, import, providers | The language travels with the person | `TestLanguages` and the tests of each |
| Command line, logs, documentation, `code` and `title`, errors of the protocols | English on purpose | [Why](../languages.md#what-stays-english) |

About 3,300 sentences for each language: one third pages, mails and reasons, two thirds console. `TestTexts` reads the sources and fails if one is missing, left over, or has lost a value or a form of a number.

## Arabic, from right to left

The direction comes with the language, on every page. The style sheets name sides as *start* and *end*, so that there is one style sheet and not two. Codes, addresses, keys and program text stay from left to right inside Arabic sentences.
Names that people chose are isolated: a name with a hidden sign for the direction cannot turn the sentence around it (`TestLanguages` checks the subjects of mails). Looked at as pictures: sign-in, account, console, dialogs, at desktop and phone width.

**Not verified:** no person who reads Arabic has used it, and no screen reader has read it aloud.

## Quality of the translations

| Language | Made by | Checked by a person who speaks it |
|---|---|---|
| English | The authors | It is the original |
| Arabic, French, German, Japanese, Portuguese (Brazil), Spanish | A machine | **Nobody** |

The console says so where languages are offered (`Reviewed` in `i18n.go`), and so does the documentation. Tests cannot say that a warning still warns.

## Next, in this order

1. **Somebody who speaks it reads each language**: signing in, recovery, consent, the mails that warn, the dialogs that delete. About 200 sentences come first. It needs people, not code.
2. A language that somebody asks for and can check: [what each would need](../languages.md#adding-a-language).
3. Documentation in another language: only with somebody who keeps it up. A wrong guide to security is worse than an English one.
4. Moments in mails in the reader's time zone: Wardreeve does not know it. UTC is written out until then.
