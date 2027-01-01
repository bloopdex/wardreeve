# Edge case register

Those that are new with this cycle. The [catalogue](../product-completion/EDGE-CASE-CATALOG.md) of the last one still holds.

| Case | What happens | Test |
|---|---|---|
| Somebody changes the language after the password was right and before the code | The sign-in goes on in the new language | `TestLanguages` |
| The browser asks for a language that is not there, for nonsense, or with 5,000 letters | The organization's default | `TestLanguages` |
| The form for the language is sent from another site, or names a place elsewhere to return to | Refused; the own sign-in page | `TestLanguages` |
| A sentence has no translation | English, never a key or a hole. Tests fail before a release | `TestTexts` |
| An administrator causes a mail to somebody who reads another language | The language of the reader | `TestLanguages` |
| A longer or a right-to-left text in a dialog, on a phone | Nothing is cut off or wider than the window | `TestConsoleLanguages`, `TestConsoleWizards` |
| The audit log is shortened, and somebody removes more than the rule allows | The database refuses; a hole is found | `TestShorten` |
| The rule is set shorter than a year | Refused, by the server and by the database | `TestShorten` |
| A provider does not take the issuer as audience of a key | One second try with its token endpoint, only on `invalid_client` | `TestKeyInsteadOfSecret` |
| The key of a provider is asked for by somebody else | The address shows the public half, which is all that a provider needs | `TestKeyInsteadOfSecret` |
| The secret's last day is no day, or before the year 2000 | Refused | `TestKeyInsteadOfSecret`, `TestStrangeInput` |
| A repository at GitHub is renamed, or its name taken by somebody else | Subjects with IDs do not fit any more, and the log says why | `TestClientAuthentication`, `TestGitHubActions` |
| A program had a secret and gets a way without one | The secrets stop at once, and the dialog says so before | `TestConsoleWizards` |
| An answer of a provider comes back through the address of another | Refused, and the code goes nowhere | `TestOwnPagesProvider` |
| Somebody sends the address of a provider to another person, to connect that person's account to their own | The application takes the attempt from the cookie of this browser, as the guide says | Guide; `TestOwnPagesProvider` for our side |
| A person has no access to an application any more | It is gone from their list at once | `TestNames` |
| An administrator changes somebody's address | The old one gets a mail | `TestOwnAccount` |
| Somebody comes through a provider for the first time and gets a new account | No mail: there is nobody to warn | `TestLinking` |
| Two of many tokens end on the same day | One mail for each, once | `TestRemind` |
| Every route, also those for own pages, with what nobody expects | An answer that says what is wrong; none of 26,000 requests got a 5xx | `TestStrangeInput` |
| A client library gets an answer without a verdict, a timeout, half an answer | An error, never a permit | Shared cases in all six |
