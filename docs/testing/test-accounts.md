# Test accounts

Of the [local environment](local-full-stack-environment.md). **They exist only there**, are made by its seed, and everybody can read their password. The seed refuses every address
but `localhost`. Never make them elsewhere, and never use the password for anything else. Wardreeve itself has no default accounts.

Password of every account: `fieldnote-local-only`

## In the application, <http://localhost:3000>

| Username | Who | Cannot |
|---|---|---|
| `olivia` | Owner of the workspace *Northlight Studio*; site operator | Open "Salary bands 2027" without a second factor; see the other workspace |
| `adam` | Administrator | Delete the workspace; make or remove owners and administrators |
| `maya` | Manager | Remove members; delete projects. One document is closed to her by name |
| `ethan` | Editor, and in the Design team | See or invite members; share or delete what others made |
| `vera` | Viewer | Change anything |
| `gus` | Guest: one document to change for seven days, one to read, one on behalf of Olivia | See anything else |
| `tess` | Editor for seven days | Anything, once they are over |
| `nora` | Owner of the workspace *Harbor Books*; in the Design team | See other projects of *Northlight Studio* than the team's |
| `sasha` | Viewer, suspended | Sign in, although the password is right |

Nobody has a passkey or a second factor at first.

## In the console, <http://localhost:8080/t/fieldnote/console/>

`admin`, with the same password and a code from <http://localhost:3000/local>. The code changes every 30 seconds and works once.

This account manages Wardreeve and has no access in the application: administering accounts is not the same as reading documents.

## Forgotten, or used up

*Forgot your password?* sends mail to `NAME@fieldnote.test`, which arrives on <http://localhost:3000/local>. To remove one person's passkeys and second factor: console, *Users*, the
person, *Remove passkeys and second factors*. To begin again with everything: `.\reset.ps1`.
