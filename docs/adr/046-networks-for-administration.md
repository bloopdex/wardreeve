# ADR-046: Networks bind administration and tokens, not sign-in

- Status: **Accepted.**
- Date: 2026-12-31

**Context.** An API token is a long-lived secret that works from anywhere, and so did the console. Okta, Entra and others let an organization name its networks.

**Requirements.** A stolen token or administrator's session is of no use elsewhere. Nobody locks the organization out by a typing mistake. Honest about what an address proves.

**Alternatives.**

| Option | For | Against |
|---|---|---|
| Networks for administration, and for each API token | Covers what does the most damage; both have an owner who knows the addresses | Does not cover ordinary sign-in |
| Networks for every sign-in | What "network zones" elsewhere do | People work from trains and homes; NIST SP 800-207 warns of trusting a network, and a passkey says more |
| The address in policies | Free for every application | An application's server asks, so it would have to pass the address on, and could pass any. It can do that already as `context` that the model declares |
| Leave it to a proxy | No code | The same address serves sign-in and administration, and a proxy knows no tokens |

**Evaluation criteria.** What a stolen credential can do; the way back after a mistake; how much an administrator has to know.

**Evidence.** `TestAdministrationNetworks`, `TestTokenNetworks`.

**Decision.** `administration.networks` of the tenant and `networks` of an API token hold addresses and ranges. Whoever sets the first has to be inside it. `wardreeve tenant anywhere SLUG` on the server lifts it. A refusal is 403 `wrong_network`; for a token it is also an event, once an hour, because a known token from an unknown place is probably stolen.
Behind proxies the address is the one from the list of trusted ones, as everywhere.

**Consequences.** Reading one's own account and signing in to applications go on from anywhere. Agents and SCIM use tokens, so they can be bound in the same way.

**Compatibility.** Migration 7. Nothing changes until somebody sets one.

**Security.** T81 in the [threat model](../security/threat-model.md). An address is a second lock and not a proof: whoever is in the network has it too.

**Reconsider when** organizations ask to bind sign-in for an application of their own to a network and cannot use the level or a policy for it.
