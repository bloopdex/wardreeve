# ADR-035: What was examined and left out

- Status: **Accepted.**
- Date: 2026-12-30

**Context.** The [list of limitations](../limitations.md) was gone through one by one. Some of them stay, because the change would add risk or work without a user who needs it. This record says which and why, so that nobody has to find out again.

**Requirements.** Each has a reason that somebody can disagree with, and a condition for looking again.

**Alternatives.** For each: build it, or say no.

**Evaluation criteria.** Who is protected or helped by it; what can go wrong with it; what people can do today.

**Evidence.** Discovery says what is missing, and the conformance suite passes without it ([results](../security/conformance.md)).

**Decision.**

| Left out | Why | Today | Reconsider when |
|---|---|---|---|
| OpenID Connect: `claims` parameter | Optional. Every use we know has a simpler way, and it would be a second language for deciding who learns what | Scopes; `acr_values` and `max_age` for the level of sign-in | An application that cannot be changed needs it |
| Scope `address` | Wardreeve does not want to hold postal addresses. What is not stored cannot leak | An attribute, if you must | Nobody has asked |
| Request objects (`request`, `request_uri` of the client) | Pushed requests (PAR) give the same protection without fetching an address that a client names, which is a known source of attacks | PAR, with PKCE | The FAPI 2.0 profile with signed messages |
| Pairwise subject identifiers | Applications ask `check` about the subject of the token, and relationships name it. One name per application would break that | One stable ID without meaning; do not give the scope `email` to applications that must not compare people | An application that only signs people in needs it |
| Registration of clients without a token | Everybody could then show a sign-in page with a name of their choice | An initial access token | – |
| Attestation of passkeys, a third level | It proves a make of key, against a list that must be fetched and trusted, and shuts out most phones. A wrong "genuine" is worse than none | Two levels, and `require_aal 2` | An organization must allow only certain keys |
| Signing out of the provider that somebody came from | It would sign people out of their mail and everything else, which nobody expects of a button in one application | They sign out there | A company that owns both asks for it |
| Attributes of the subject in AuthZEN | A caller could make its people whatever a policy wants to see | Attributes are kept in Wardreeve; the answer names those that were ignored | – |
| Encrypted copy on the agent's disk | An agent that starts without a server would answer from data of unknown age, and the disk would hold the relationships of all people | It refuses until it has a copy | An application must start during an outage |
| A cache of tenants or facts in the server | One indexed read per request is not what takes the time ([measured](../performance.md)), and a cache can say yes after a no | – | Measurements say otherwise |
| Signing and master keys in a KMS or HSM | Any store that can put a secret into a file works today. A signature per token from a remote device adds a second dependency to each sign-in | `WARDREEVE_MASTER_KEYS_FILE` from the store of your platform | Rules demand keys that cannot be exported |
| A Helm chart | [`kubernetes.yaml`](../../deploy/kubernetes.yaml) is one file that the pipeline applies to a real cluster. A chart would be a second description of the same thing | `kubectl apply`, or Kustomize over the file | Somebody runs many installations |
| Spans for OpenTelemetry | It would bring a large library into a program that handles keys | The ID of the caller's trace is in each log line and is passed on ([configuration](../deployment/configuration.md)) | Somebody must see where the time goes inside |
| Several writable regions | Two regions that both accept changes can both be right for a while. For permissions that means: withdrawn here, valid there | One region that writes, standbys elsewhere, agents near the applications | – |
| PostgreSQL 17 and older | The tables use `uuidv7()`, which came with 18. Supporting more versions means testing each failure with each | 18 and newer | A provider that matters does not offer it |
| More languages for pages and mail | A decision about the product: who translates and keeps it right, above all in messages about security | English | **The owner decides** |

**Consequences.** The limitations document names all of them.

**Compatibility.** None.

**Security.** Several of these would make the surface larger that a first outside examination has to cover.

**Reconsider when** the condition in the row is met.
