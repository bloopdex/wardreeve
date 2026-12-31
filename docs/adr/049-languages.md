# ADR-049: Seven languages, with the English text as the key

- Status: **Accepted.**
- Date: 2026-12-31

**Context.** Pages, mails and the console were in English only. People who sign in to an application do not choose Wardreeve; a page that they cannot read is one that they cannot judge, and that helps whoever builds a false one.

**Requirements.** Arabic, French, German, Japanese, Portuguese, Spanish and English for whatever a person reads: hosted pages, account page, console, mails, text messages, reasons of a refusal. Arabic from right to left. The language can be
chosen before signing in and in the middle of it, and nothing is lost. Nothing that a program relies on changes with a language. A missing text is found before a release, and never breaks a page.

**Alternatives.**

| Option | For | Against |
|---|---|---|
| Keys such as `login.password.wrong`, texts in files of their own | Usual; English can change without the others | Code that nobody can read without the file; a missing key is shown to people. Every one of 3200 sentences needs a name |
| **The English sentence is the key** | The code stays readable; what is missing falls back to a right sentence by itself; a changed sentence is a new one, so its old translation cannot be wrong unnoticed | Correcting a comma means touching each file; one English word with two meanings needs two wordings |
| A library such as FormatJS or i18next, and another in Go | Much is there already | Two formats or a build step more; 15 to 40 KB for each reader; the console has two dependencies so far ([ADR-028](028-react-console.md)) |
| A service for translations | Comfort for translators | Texts and names of an identity server go to somebody else |

**Evaluation criteria.** What somebody sees when a text is missing; whether tests can prove that nothing is; what has to be loaded; how hard it is to add a language.

**Evidence.** `TestTexts` reads all sources and compares them with all files. `TestLanguages` signs in, in every language. `TestConsoleLanguages` opens every page of the console in a real browser, in every language and at two widths. It found names of events, roles and kinds of groups that no reading of the sources had found.

**Decision.**

1. One file per language for the server and one for the console: English sentence, translation. Values are `{0}`, `{1}`, so that a language can put them in its own order. Numbers use the plural forms of ICU, with all forms that the language has by the data of Unicode (CLDR): six in Arabic, one in Japanese. Dates, numbers and lists come from the browser's own `Intl`.
2. **Who decides**, first to last: the language of the account; what was chosen in this browser; `ui_locales` of the application; the browser; the default of the organization. An organization can offer fewer languages; none of these can lead beyond them.
3. Errors are written and logged in English and translated where a person reads them. In the API only `detail`, `fields` and the words of the catalogs follow the reader. `code`, `title`, names of fields and the errors of OAuth, OpenID Connect and SCIM never change.
4. Mails are in the language of who gets them, not of who caused them. A text that an organization wrote for one language comes before one for all, and that before ours.
5. Moments in mails stay in UTC, written year first. Moments that decide something are never read back from a localized text.
6. All translations but the original were made by a machine. The console says so where languages are offered, and [Languages](../languages.md) says how one is checked.

**Consequences.** Every new sentence needs six translations before the tests pass. The program grew by 1.7 MB. A browser loads one language, about 50 KB compressed, once per version.

**Compatibility.** Additions: `language` of a user, `languages` of an organization, `locale` and `ui_locales_supported`. Migration 13 adds two columns. Who asked the API for a reason and compared `detail` with an English sentence gets English as long as nothing asks for another language; programs should compare `code`.

**Security.** Threats T101 and T102 in the [threat model](../security/threat-model.md). Translations are part of the program, not of an organization, and are escaped like all else. Names that people chose are isolated, so that a name in Arabic or with a hidden direction cannot reorder the sentence around it. The link in a mail stands outside of that and on a line of its own.

**Reconsider when** somebody wants to contribute translations without Git, a language needs the gender of the reader or cases that a value cannot take, or the texts of one language reach 100 KB compressed.
