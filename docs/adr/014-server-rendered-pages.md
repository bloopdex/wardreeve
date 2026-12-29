# ADR-014: Render sign-in and administration pages on the server

- Status: **Accepted, amended** by [ADR-021](021-console-as-static-modules.md). Depends on ADR-002.
- Date: 2026-12-29

**Problem.** What technology for the sign-in pages and the administration dashboard?

**Context.** Sign-in pages need to be tiny and work without JavaScript, except for passkeys. The dashboard needs forms, tables, a policy text editor, preview results and an access explorer. The owner wants one language.

**Options.**

| Option | For | Against |
|---|---|---|
| **Go templates, small own scripts** | One language, no npm, strict CSP, one build | Rich interaction is harder |
| Go templates with htmx | Partial updates | One outside script; `eval` must be switched off |
| React or Vue single-page app | Best components for complex screens | TypeScript, npm supply chain, second build |
| Next.js | Popular | 84 advisories, 51 in 2026; needs its own server |

**Proposed direction.** Go templates for both. Own JavaScript only for passkeys and small conveniences. Access paths are drawn as SVG on the server.

**Why.** npm had repeated worm campaigns in 2025 and 2026, and the issuer's origin is the worst place for foreign code. A security console is mostly forms, lists and explanations.

**Assessment.** Security: `script-src 'self'`, no inline code. Performance: no bundle. Operations: pages inside the binary. Compatibility: works in any current browser. Cost: accessible components must be built once; no visual policy editor in 1.0.

**Trade-offs.** Less fluid than an app; full page loads on many actions.

**Consequences.** Everything the dashboard does goes through the public API's permissions.

**Revisit when** usability tests of preview or access explorer fail. Then a static React or Vue app for the dashboard **only**; the sign-in pages stay as they are.

**As built (2026-12-29).** The sign-in pages are rendered by the server and work without JavaScript, except passkeys.
