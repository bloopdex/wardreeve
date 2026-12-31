# ADR-045: How accounts arrive: import and registration

- Status: **Accepted.**
- Date: 2026-12-31

**Context.** Whoever moves here from another system has thousands of accounts with passwords in the format of that system; there was only one call for each account, with Argon2id and bcrypt. A hash names its own cost, so a hostile or careless one could occupy the server at every sign-in.
Registration made the account when the link in the mail was opened. So somebody could register with another person's address and a password of their own; if that person clicked the link, they had confirmed an account that a stranger could open.

**Requirements.** People keep their passwords. A file with mistakes tells all of them before anything is made. No hash can cost more than a known amount. Whoever registers with another's address gains nothing, whatever that person clicks.

**Alternatives.**

| Question | Chosen | Against the other way |
|---|---|---|
| Many accounts | Up to 200 in one call, with an answer for each; the command and the console split a file | A job that takes a file and reports later (Auth0): a queue, a state and a storage for one use |
| One account is wrong | The others are made | All or nothing: one odd address stops a thousand people |
| Formats | Argon2id, bcrypt, scrypt, PBKDF2 with SHA-256 or SHA-512 | MD5, SHA-1 or plain SHA-2: a copy of them is as good as the passwords. Those people get a link |
| Cost of a hash | Limits, refused at the import | Limits when signing in: the person learns it, not whoever imports |
| When registration makes the account | When its password is typed in the browser that opened the link | At the click (before); or choosing the password only after the click: every application with pages of its own would have to be changed |

**Evaluation criteria.** What a stranger can do with somebody's address; the most memory and time one sign-in can take; what an administrator does after a refusal.

**Evidence.** `TestImportUsers`, `TestManageFromScripts`, `TestHashes`, `FuzzHash`, `TestInviteAndSignUp`, `TestSignUpWithoutPasswords`.

**Decision.** As in the table. New hashes stay Argon2id; an imported one is replaced at the first sign-in. At most 128 MiB for one hash, and memory for hashing is shared out by size, not by number. Where passwords are off, the link makes the account and leads to a passkey, and no password is asked
at registration. New passwords can also be compared with a list of those known from break-ins (`WARDREEVE_BREACHED_PASSWORDS_URL`), without telling it the password; if the list does not answer, the password is accepted and the log says so. It is off until the operator names a list, because it is a request to somebody else.

**Consequences.** One more step for people who register: typing the password again. Second factors are not imported: people set them up anew.

**Compatibility.** Applications with sign-in pages of their own get a `stage` after opening a registration's link, as before, but the account exists only once it is answered.

**Security.** T78 to T80 in the [threat model](../security/threat-model.md).

**Reconsider when** somebody has to move more accounts than calls can carry in a night, or needs a format that is not here.
