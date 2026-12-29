# The name: from Aegis to Wardreeve

Decided on 2026-12-29. **This was a search, not a legal opinion.** Nobody has cleared the name as a trademark.

| | |
|---|---|
| Old name | Aegis, a working name used up to 1.0.0-beta.1 |
| New name | **Wardreeve**, spoken *WARD-reev* |
| Meaning | A *reeve* was an officer who kept order on behalf of others. A *ward* is what is guarded, and the part of a lock that keeps the wrong key out |

## Why Aegis had to go

It is the name of many security products, among them an authenticator app for Android with a large public, and of thousands of repositories. A search for
it finds everything except this project, and somebody else may own the mark.

## What was searched

On 2026-12-29, for 41 candidates: repositories on GitHub with the name in theirs, accounts on GitHub, npm, PyPI, crates.io, organizations on Docker
Hub, and the registries of `.com`, `.dev` and `.io`. For those that were left: the web, results of trademark databases on the web, code on GitHub,
Maven Central and the Go module proxy.

| Candidate | Repositories | Registries of packages | `.com` / `.dev` / `.io` | Judgement |
|---|---|---|---|---|
| **Wardreeve** | 0, and 0 in code | all free | all free | **Chosen.** Nothing found with this name. Says guard and officer; short enough to type |
| Gatereeve | 2 | all free | all free | Rejected: an active development tool of 2026 has this name and is distributed by Homebrew |
| Lockreeve | 0 | all free | all free | Second choice. Sounds like a product for doors |
| Authreeve | 0 | all free | all free | "Auth" is in the name of half the field, and says only half of what it does |
| Idenward | 0 | all free | all free | Hard to say and to spell after hearing it |
| Keyhallow | 0 | all free | all free | Suggests keys or a game, not access |
| Permward | 0 | all free | `.com` taken | Suggests permissions only |
| Claviger, Ostiary, Chatelaine, Clavis, Sallyport | 15 to 602 | several taken | mostly taken | Fine old words for keepers of keys and gates; all in use, some for security |
| Grantwell, Vouchwell, Keystead, Gatewright, Doorward | 2 to 20 | some taken | `.com` taken | In use by others |

## Criteria

In this order: no product with the name, above all none in security; free in the registries that the libraries need; can be spelled after hearing it
once; says something about the product; works as a command.

## Risks that remain

- **No lawyer has looked at it.** Searches on the web do not show every mark, nor marks that sound alike in every country. *Ward* and *Reeve* are
  family names, and companies are called so.
- No domain was bought and no account was reserved in any registry, because this costs money or needs the owner's accounts. Somebody else can take them.
- The name is longer than the old one: nine letters.

## What changed, and what did not

The [upgrade guide](../deployment/upgrading.md) says what an installation of beta.1 must do. In short:

| Changed | Kept |
|---|---|
| Repository, Go module, programs, image, libraries and their packages | What is stored: accounts, sessions, tokens, keys, policies, audit log |
| Settings: `WARDREEVE_…`. The old `AEGIS_…` are still accepted, with a warning, until 1.0.0 | The API: every address, field and code |
| The role in PostgreSQL that the server works under. The old one stays until you remove it | Issuer addresses, client IDs and secrets |
| Names of metrics, and of the DNS record that proves a host name | Prefixes of tokens and secrets (`ags_…` and others) |

History keeps the old name: the release 1.0.0-beta.1 and its files, its entry in the changelog, the decision records up to 026, the research and the
experiments.
