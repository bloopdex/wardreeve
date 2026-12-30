# A whole application on your own machine

**Fieldnote** is a small application for documents, projects and workspaces that uses Wardreeve for everything about people and permissions: registration, passwords,
passkeys, second factors, sessions, roles, sharing, delegation. **All of these pages are Fieldnote's own**: it is the complete
example for [pages of your own](../authentication/own-pages.md), and nobody who uses it meets a page of Wardreeve. It has no stand-ins: three programs run, with two real databases, and Fieldnote uses the
[TypeScript library](../../sdk/typescript) as any other application would. It is a repository of its own, not part of the product. With the owner of this project it is in
`A:\test`; the commands below are given in its folder.

```
browser ── localhost:3000 ── Fieldnote ── database "fieldnote"     documents, workspaces, encrypted tokens
   │                            │
   └────── localhost:8080 ── Wardreeve ── database "wardreeve"     accounts, passkeys, sessions, roles, shares, log
```

## What you need

Windows 10 or 11 with Node.js 22.18 or newer. Nothing is installed: the start fetches PostgreSQL 18.7 and Wardreeve into the folder, and compares their checksums. Or
[Podman](../deployment/podman.md), on any system.

## Start, look, stop

```powershell
.\start.ps1        # the first time a minute or two, later seconds
.\status.ps1       # what runs, whether it is well, how much memory it takes
.\logs.ps1         # the last lines; .\logs.ps1 wardreeve -Follow goes on
.\stop.ps1         # stops all of it; everything is kept
```

| | |
|---|---|
| Fieldnote | <http://localhost:3000> |
| Console of Wardreeve, for its administrator only | <http://localhost:8080/t/fieldnote/console/> |
| Mail that would have been sent, test accounts, codes for the console's administrator | <http://localhost:3000/local> |

All ports are open on this machine only. Use `localhost` and not `127.0.0.1`: passkeys belong to a name.

Then: [who can sign in](test-accounts.md), [passkeys](passkey-testing.md), [roles and permissions](role-and-permission-testing.md).

## Begin again, or remove

| | Programs | Accounts and documents | What was fetched |
|---|---|---|---|
| `.\reset.ps1` asks, then | run again | made anew | stays |
| `.\cleanup.ps1 -Data` | stop | deleted | stays |
| `.\cleanup.ps1 -Tools` | stop | stay | deleted |
| `.\cleanup.ps1 -All` | stop | deleted | deleted |

The scripts end only processes that they started, and delete only inside the folder. Passkeys stay in your browser or device; remove them there.

Fieldnote with pages of its own needs a Wardreeve that is newer than 1.0.0-beta.3. Until the next release it is on the branch `own-pages` of its repository, with a program built from here; `main` uses beta.3 and the
hosted pages.

## Tests

`.\test.ps1` runs about 50 tests against the running environment: registration, sign-in, roles, sharing, sessions and attacks over HTTP; the same tasks in a real browser with a
virtual passkey, where the address bar must never leave Fieldnote, on a phone's screen and with the keyboard; and what happens when Wardreeve, Fieldnote or PostgreSQL stop in the middle. They take three minutes and clean up after
themselves.

## What it takes

Measured on Windows 11 when idle after use: PostgreSQL 88 MB, Wardreeve 76 MB, Fieldnote 150 MB. In Podman on Linux: PostgreSQL 26 MB, Wardreeve 113 MB, Fieldnote 35 MB, and
on Windows also the memory of Podman's virtual machine.

## If something does not work

| What you see | What helps |
|---|---|
| Windows refuses to run scripts | `powershell -ExecutionPolicy Bypass -File .\start.ps1` |
| "Port 3000 is used by another program" | Stop that program. The ports are part of the sign-in and cannot be changed in one place |
| "Too many attempts" | Wardreeve slows down guessing, also here. Wait as long as it says, or `.\reset.ps1` |
| Mail does not arrive | It never leaves the machine: <http://localhost:3000/local> |
| The passkey is not offered | Open `http://localhost:3000`, not `127.0.0.1`. After `reset.ps1` old passkeys are worth nothing |
| Anything else | `.\status.ps1`, then `.\logs.ps1`. The number on an error page is in both logs. [Troubleshooting](../troubleshooting/README.md) |

**Never put this on a server.** Its passwords are public, it runs without TLS, and `/local` shows everybody's mail. The seed and `/local` work only for `localhost`.
