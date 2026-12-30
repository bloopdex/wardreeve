# ADR-028: The console is written in React and TypeScript

- Status: **Accepted.** Amends [ADR-021](021-console-as-static-modules.md): the console stays a static program on the public API, but is no longer written by hand without a build. [ADR-014](014-server-rendered-pages.md) still holds for the sign-in pages. Amended by [ADR-038](038-two-kinds-of-pages.md): the account page is a program of its own. Look and components: [ADR-040](040-design-language.md).
- Date: 2026-12-29

**Context.** The console grows from forms and tables to an overview, a policy studio with suggestions, comparisons of access, a portal for developers and the state of the system. The owner of the product asked for React and TypeScript. ADR-021 rejected a framework because of the hundreds of packages it usually brings into a program that administrators use.

**Requirements.** The strict content security policy stays: no inline code or style, Trusted Types. Nothing secret in the browser's storage. Building Wardreeve needs Go and nothing else. As few packages as possible.

**Alternatives.**

| Option | For | Against |
|---|---|---|
| Stay with plain modules | No packages | No types between the API and the console; every partial update written by hand; not what was asked for |
| React with a component library, a router, a query library and Vite | Fast to begin with | Several hundred packages; looks like everybody else's; most of it unused |
| React alone, types from OpenAPI, bundled by esbuild, own components | Three packages in the browser, two tools to build | Own code for address, loading, dialogs and charts: a few hundred lines |

**Evaluation criteria.** Packages that run with administrator rights; whether the types notice a changed API; the security policy; what somebody needs to build the program.

**Evidence.** In the browser run `react`, `react-dom` and `scheduler`, all MIT, 384 kB together with the console (123 kB compressed). `npm audit` finds nothing. The security policy did not change by a character. `TestConsole` and `TestConsoleTrouble` go through the main tasks and through what can go wrong in a real browser, and check every page with axe-core for WCAG 2.2 AA in light, dark and on a narrow screen.

**Decision.** `console/` holds the source. `console/build.mjs` makes the types from `docs/openapi.json` and bundles everything into `internal/web/static/console.js` and `console.css`. These two files are committed and embedded in the program. The pipeline builds them again and fails if they differ, so what is committed is what the source says. Versions of packages are exact.

**Consequences.** A change of the API that breaks the console fails `npm run check`. Changes of the console bring a large difference in one generated file; reviewers read the source, and the pipeline vouches for the rest.

**Compatibility.** Addresses inside the console are the same. The console belongs to its server: both come from one program.

**Security.** React sets text as text; `dangerouslySetInnerHTML` is not used, and Trusted Types would stop it. The session stays in an `HttpOnly` cookie. The browser keeps the choice of colors and, since [ADR-040](040-design-language.md), whether the sidebar is narrow. The console has no rights of its own; the server checks each request.

**Risks.** A flaw in React reaches administrators. Dependabot reports new versions; the three packages are the whole surface.

**Reconsider when** React's size or a flaw becomes a problem, or when a second program needs the same components.
