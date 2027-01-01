# ADR-043: Clients that describe themselves, let in by an application

- Status: **Accepted.** Built on a draft, see *Reconsider when*.
- Date: 2026-12-31

**Context.** Assistants connect to an API (an MCP server) that they have never seen, for people of organizations they do not know. No administrator registers them. The MCP specification of 2026-07-28 prefers Client ID Metadata Documents and calls dynamic
registration deprecated; Keycloak supports the former since 26.6. Wardreeve had only registration with a token, so such a program could not be used without work by an administrator for each.

**Requirements.** Off by default. An application decides for itself, not for its neighbours. Nobody can pass for another program without the person being able to see it. Wardreeve cannot be made to call addresses inside a network, nor to call others endlessly.

**Alternatives.**

| Option | For | Against |
|---|---|---|
| Open dynamic registration | Every older assistant knows it | Anybody writes any name into our database, and every installation of a program is another client. [ADR-035](035-what-was-examined-and-left-out.md) refused it for that |
| Documents, for the whole tenant | One switch | Every application would be open to them, also those that never meant to |
| Documents, for each application | The owner of the API decides, and names the scopes | Which application a request is for has to be known before anything else: from `resource` |
| Only documents that an administrator entered | Known programs only | It is registration again. `hosts` gives nearly the same with less work |

**Evaluation criteria.** What a stranger can reach; what a person sees before agreeing; what happens when the document changes.

**Evidence.** `TestPublishedClient`, `TestPublishedClientRefusals`, `TestPublishedClientChanges`, `TestPublishedClientsAPI`. The draft and the MCP specification were read in full ([sources](../product-completion/RESEARCH-SOURCES.md)).

**Decision.** The application lists hosts and scopes. A client is stored when it first asks, under its address, and removed after a day if nobody agreed. `resource` decides which application counts; the same client can serve several. The page of consent is shown every time and names
the host. The name of the program is cut to 24 characters and cleaned. Return addresses must be on the document's host or the person's device, which is stricter than the draft demands. Scopes of Wardreeve itself cannot be given.

**Consequences.** Pushing the consent page every time costs a click at each new connection; renewals do not ask. The client appears under the application that let it in first, and goes with it if that application is deleted. Discovery needs one read of the database.

**Compatibility.** Nothing changes for tenants that do not use it. Clients that Wardreeve registers have IDs that never begin with `https://`.

**Security.** T72 to T74 in the [threat model](../security/threat-model.md).

**Reconsider when** the draft becomes a standard or changes; when an assistant that matters cannot do it.
