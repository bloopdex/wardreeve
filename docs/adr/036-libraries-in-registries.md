# ADR-036: Libraries reach the registries from a release, never from a machine

- Status: **Accepted.**
- Date: 2026-12-30

**Context.** The libraries were attached to releases. People expect `pip install` and a dependency in Maven. A package under a known name is also what an attacker wants to replace.

**Requirements.** What a registry offers is what the release contains. No password for PyPI. Nobody publishes from their own computer.

**Alternatives.**

| Option | For | Against |
|---|---|---|
| Publish as a step of each release | One action | A release that fails its check afterwards is in the registries for good |
| From a computer, with tokens | Quick | The state of that computer is part of the product |
| A workflow of its own, by hand, for a release that was published and tried | Can be repeated for one registry; takes the files of the release | One more click |

**Evaluation criteria.** What somebody must break into to publish a false version.

**Evidence.** Runs of [`publish.yml`](../../.github/workflows/publish.yml), whose last job installs from the registries on a new machine ([release record](../project/HANDOFF.md#release-record)).

**Decision.** `publish.yml` downloads the files of a release and checks their hashes and GitHub's statement that they were built from the tag. PyPI gets those files through Trusted Publishing, so there is no password. For Maven Central the tag is built again; the program and its sources must be the same bytes as in the release, and are then signed. The credentials for Maven Central and the signing key are secrets of a GitHub environment that only this workflow uses.

**Consequences.** A version can never be replaced, only followed by another one. The TypeScript library stays with the releases until there is an account at npm; its name there is free.

**Compatibility.** Names do not change: `wardreeve-client`, and `io.github.bloopdex:wardreeve-client`.

**Security.** Whoever can change the workflow on `main` and start it can publish. The account needs two factors.

**Reconsider when** Maven Central accepts publishing without a stored password.
