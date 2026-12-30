# ADR-038: The management console and the account page are two things

- Status: **Accepted.** Amends [ADR-028](028-react-console.md), which put both into one program.
- Date: 2026-12-30

**Context.** The console held the page *My account*. Everybody who wanted to change their password at Wardreeve came to the console for administrators, with most of it hidden. Whoever registered
without an application ended there too. To the people it looked like the wrong place; to the application's owner, like somebody else's product.

**Requirements.** Whoever manages nothing never meets the console. The hosted account page carries the look of the tenant. Old addresses keep working. No second code base.

**Alternatives.**

| Option | For | Against |
|---|---|---|
| Hide more of the console | Nothing to move | Still the console, its name and its address |
| Leave out the hosted account page | Less to keep | Applications without a server of their own need one; so do the people of the tenant itself |
| Server-rendered account pages | One way to draw pages for people | Everything written twice: passkeys, sessions, delegations, requests |
| A second small program from the same source | Same components, own address, own bundle | Two files to build |

**Evaluation criteria.** What somebody without rights sees; the size of what is loaded; how much code is there twice.

**Evidence.** `TestConsole` and `TestConsoleTrouble` walk both; the bundle of the account page is a bit more than half of the console's.

**Decision.** `/account/` is a page of its own, built from the console's source (`console/src/hosted.tsx`), with the name, colour and logo of the tenant, and the way back to the application from
`?from=CLIENT`. The console links to it, and it shows a way to the console only to those who may see something there. Sign-in without an application ends at `/account/`; so does
`/console/` for people without any right to manage. `/console/#account…` goes on to it. `accountURL` of the libraries leads to it.

**Consequences.** `accountURL` of a new library needs a server of the same version or newer. Two bundles are built and kept in the repository; the check in CI compares both.

**Compatibility.** Old links and bookmarks work. Nothing changed in the API.

**Security.** The same cookie, the same headers and content security policy, the same endpoints. A page is not a protection: the server checks every request as before.

**Reconsider when** the account page needs something that the console's components cannot do well.
