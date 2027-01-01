# For examiners

Everything that somebody outside needs to examine Wardreeve, in one place. **Nobody has done so yet.** What the authors tested is listed as what it is: their own work.

## Scope

| In | Out |
|---|---|
| `cmd/wardreeve`: server, command line, agent; `internal/`; the pages and the console | `experiments/`: measurements of Phase 0, not part of any release |
| `cmd/wardreeve-saml`: the bridge | PostgreSQL, your proxy, your mail server |
| `client/`, `sdk/`: libraries for six languages | Fieldnote, the application used for tests |
| `Dockerfile`, `deploy/`, `.github/workflows/`: how it is built and run | |

About 1.0.0-beta.5, which is published, or a newer commit: say which one you read. What `main` has beyond it, such as approvals for exact values, is under *Unreleased* in the changelog, and is the youngest and least tried. The [changelog](../../CHANGELOG.md) names every defect in security that was corrected since, so that you need not find them again.

## To get it running

- With containers: [development setup](../deployment/docker.md#development). One command, a mailbox, an invitation.
- Without: Go 1.27 and PostgreSQL 18, then [getting started](../getting-started/README.md).
- A whole application with nine accounts of different rights: [local environment](../testing/local-full-stack-environment.md).
- A second organization, to try to cross from one into the other: `wardreeve tenant create other --owner eve`.

**Attack only what is yours.** There is no public installation.

## To read first

1. [Threat model](threat-model.md): each threat, what is done, and the test that fails if it is no longer done.
2. [Security](README.md): sessions, tokens, keys, tenants, outgoing requests.
3. [Limitations](../limitations.md) and [decisions](../adr/INDEX.md): what is known and was accepted.
4. [Where to begin](../project/security-readiness.md#where-an-examiner-should-begin), by damage.

## Work packages

Each can be done alone. The questions are those that we would ask; yours may be better.

| Package | Where | Questions |
|---|---|---|
| Penetration test | A running server | Can a stranger, a member, an administrator of one tenant get what they should not? Can the administrator of one tenant stop the server for the others? Second factor, recovery, invitation, step-up, linking, device codes |
| Threat model | `threat-model.md` | Which threat is missing? Which test proves less than it says? |
| Approvals | `internal/governance/requests.go` | Can somebody get an approval that the approvers did not mean: other values, another object, a second time, from somebody who may not? |
| Authorization | `internal/authz` | Can a denial be lost: by limits, missing attributes, deadlines, expired relationships, revisions? Do lists say what checks say? |
| OpenID Connect, OAuth | `internal/oauth`, `internal/federation` | Mix-up, codes, refresh rotation, exchange, DPoP, PAR, back-channel logout, client keys at addresses |
| WebAuthn | `internal/authn` | User verification, counters, related origins, passkeys on pages of applications |
| Cryptography | `internal/secret`, `internal/keys`, the audit chain in `internal/audit` | Derivation, nonces, what is bound to what, rotation, what a stolen database gives |
| SAML | `cmd/wardreeve-saml` | Signature wrapping, comments in names, replay, audience |
| Libraries | `client/`, `sdk/` | Is there an answer, an error or a timeout that lets somebody in? The [shared cases](../../internal/contract/contract.go) are what we thought of |
| Accessibility | All pages, seven languages, right to left | axe-core finds nothing; no person with a screen reader has tried it. Is it usable, not only correct? |
| Translations | `internal/i18n/texts` | [Six languages by a machine](../languages.md): is a warning still a warning? |
| Build and release | `.github/workflows` | Can somebody without rights get code into a release? |

## Evidence that is there

Attacks that were tried, with what stopped them: [scenarios](../security-evolution/ATTACK-SCENARIO-CATALOG.md). Results of each kind of test with date and version: [1.0.0-beta.5](../product-evolution/TEST-EVIDENCE.md), [since then](../security-evolution/SECURITY-TEST-EVIDENCE.md). What we know and did not solve: [deferred](../security-evolution/DEFERRED-SECURITY-FINDINGS.md). Conformance: [record](conformance.md). Every claim there can be run again with the commands in [testing](../testing.md).

## Tell us

Defects: privately, as [SECURITY.md](../../SECURITY.md) says. For each we need who can do it, what they get, and how to repeat it; a severity after [the examples here](incident-response.md) helps.
Your report is yours. If you agree, we publish it as it is, with what we did about each finding, also those we did not agree with. Until there is one, no document of this project says "audited".
