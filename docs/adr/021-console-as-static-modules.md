# ADR-021: The console is static JavaScript modules on the public API

- Status: **Accepted, amended by [ADR-028](028-react-console.md):** the console is now built with React. Amends [ADR-014](014-server-rendered-pages.md): sign-in pages stay rendered by the server; the console is not.
- Date: 2026-12-29

**Context.** The console needs a policy editor, an access explorer and tables that are filtered and changed in place. Pages from the server would need a second set of handlers with the same permission checks as the API.

**Requirements.** AD-02; strict content security policy; nothing from npm in the product; whatever the console can do, the API can.

**Alternatives.**

| Option | For | Against |
|---|---|---|
| Pages from the server for everything | No JavaScript | Every permission checked in two places |
| React, Vue or Svelte with a build | Familiar | Hundreds of packages in a security product, and a build step |
| Plain modules embedded in the program | No build, no packages; uses only the public API | We write small helpers ourselves |

**Evaluation criteria.** Packages that run with administrator rights; whether the console could get around the API.

**Evidence.** About 1100 lines of JavaScript. `TestConsole` runs the main tasks in a real browser and checks every page with axe-core for WCAG 2.2 AA.

**Decision.** Plain ES modules, embedded in the binary, with `script-src 'self'` and no inline code. The console signs in through a cookie session and calls the same API as everybody else, with a header that other origins cannot send.

**Consequences.** The API is complete by construction. The console needs JavaScript; signing in does not, except for passkeys.

**Risks.** Own helpers instead of a framework's: values are only ever set as text, never as HTML.

**Reconsider when** the console outgrows this, seen by repeated bugs in rendering.
