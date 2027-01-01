# Languages

Wardreeve speaks English, Arabic (العربية), French, German, Japanese, Portuguese and Spanish: the pages for signing in, the account page, the console, mails, text messages, and the reasons that the API gives.
How it is built, and why, is in [ADR-049](adr/049-languages.md).

> **English is the original. The other six were translated by a machine, and nobody who speaks them has checked them yet.** Tests prove that nothing is missing, that values are in their places and that pages work.
> They cannot prove that a sentence sounds right. If a wrong word would matter where you work, have somebody read the pages first, or offer only what you checked.

## Which language somebody reads

The first of these that says something, and that the organization offers:

1. the language of the account (*Account*, *Profile*, or set by an administrator, an import, SCIM or a provider),
2. what was chosen in this browser, at the foot of each page, also before signing in and in the middle of it,
3. `ui_locales`, which an application can send when it starts the sign-in,
4. what the browser asks for (`Accept-Language`),
5. the default of the organization.

Who chose a language at the foot of a page and then signs in to an account that has none keeps it as the language of the account.

*Settings*, *Organization*, *Languages* says which languages are offered, and what those get whose language is none of them. In [setup files](cli/README.md#common-tasks) and in the API these are `languages.offered` and `languages.default`.
Each organization has its own; what is chosen in one does not follow anybody to another.

## For applications

| You want to | Use |
|---|---|
| Open the sign-in in the language of your application | `ui_locales=fr` in the authorization request. What a person chose themselves comes first |
| Know what your user reads | The claim `locale`, with the scope `profile`, if the account has a language |
| Know which languages there are | `ui_locales_supported` in the metadata |
| Give reasons in the language of the reader on [pages of your own](authentication/own-pages.md) | `Accept-Language` in your call. Show `detail`, decide by `code` |
| Bring languages with you | `language` in an [import](authentication/README.md) or `POST /api/v1/users`, `preferredLanguage` in SCIM, `locale` from an OpenID provider |

A region is accepted and led to the language: `pt-BR` and `pt-PT` both read Portuguese, in the wording of Brazil. By the data of Unicode, somebody whose language is missing gets one that most speakers of it read too, such as Spanish for Basque.

## Mails

They are in the language of who reads them, not of the administrator who caused them. An organization can write each mail [in its own words](authentication/README.md#mails), for all languages or for one.
Text messages are at most 70 characters in every language, so that they stay one message also in Arabic and Japanese.

## What stays English

- What programs read: `code`, `title` and names of fields in the API, errors of OAuth, OpenID Connect and SCIM, types of events.
- Logs, the command line, messages about the configuration, this documentation, and the one-line descriptions of calls under *Developers*, *API*, which come from [openapi.json](openapi.json).
- What people named themselves: applications, roles, groups, policies, types and actions of applications. The application *Command line* counts as one.
- Moments in mails: `2027-01-31 12:00 UTC`, so that nobody mistakes a day for a month.

## Checking or changing a translation

The texts are in [`internal/i18n/texts`](../internal/i18n/texts): `fr.json` for pages, mails and reasons, `fr.console.json` for the console and the account page. On the left is the English sentence, on the right the translation.

1. Change the right side only. Keep `{0}`, `{name}` and the like, in whatever order the language wants, and all forms of a number: `{n, plural, one {# jour} other {# jours}}`.
2. `go test ./internal/i18n` says what is missing, left over, or has lost a value.
3. `go test ./cmd/wardreeve -run Languages` opens every page. With `WARDREEVE_TEST_SHOTS=some/directory` it leaves pictures to look at.
4. When somebody who speaks the language has read all of it, say so with `Reviewed` in [`i18n.go`](../internal/i18n/i18n.go), and name them in the change if they agree.

What to look at first, because a mistake there costs most: signing in, recovery, consent, the mails that warn, and the dialogs that delete something.

Whoever writes a new English sentence in the code gets a failing test until all languages have it: `UPDATE_TEXTS=1 go test ./internal/i18n` adds the empty places. A sentence without a translation is shown in English, never as a key or a hole.

## Adding a language

Add it to `Languages` in `i18n.go`, with its direction, run the command above, and fill the two files. Nothing else in the code names a language. The fonts cover Latin letters; others use those of the system.

Eight more were considered on 2026-12-31. None was added: with nobody to check them, each would add 3200 sentences that nobody vouches for. The order is by what it would take, not by who would like it.

| Language | What it needs besides texts | Worth it when |
|---|---|---|
| Italian, Dutch | Nothing | Somebody who speaks it checks it |
| Indonesian | Nothing; one form for all numbers | The same |
| Turkish | Care with capitals: *i* and *I* are two letters there. Names of accounts are compared without the language already | The same |
| Chinese | Two of them, `zh-Hans` and `zh-Hant`, which are not each other's fallback. A line may break between any two letters, as in Japanese | The same, for each of the two |
| Korean | Lines that break between words, `word-break: keep-all` | The same |
| Russian | Four forms of a number. Longer words, as in German | The same |
| Hindi | Taller letters: heights of lines have to be looked at | The same |
