# Evolution plan

The work after the [product completion](../product-completion/COMPLETION-ASSESSMENT.md): more languages, more libraries, and another search for what is missing. This page says where it began, how it was done and what it must not do.

## Where it began

| | On 2026-12-31 |
|---|---|
| Published | 1.0.0-beta.4: Go module, Python (PyPI), Java (Maven Central), TypeScript as a file of the release, images |
| Branch before | `product-completion`, commit `7787a63`, [pull request 10](https://github.com/bloopdex/wardreeve/pull/10), open; 28 passes of its authors, none by others |
| This branch | `product-evolution`, from `7787a63`, [pull request 11](https://github.com/bloopdex/wardreeve/pull/11), a draft |
| Languages | English |
| Libraries | Go, TypeScript, Python, Java |
| Known gaps | Hosted pages in one language; an audit log that could not be shortened; nobody outside has examined it |

Nothing of this cycle is in a published version. Where a document says "new", it means the version after beta.4.

## How

1. **Look**, each time from another side: what comparable products do, standards, published mistakes, people who run or examine it, amounts, strange input, the code itself. Every pass is in the [implementation log](IMPLEMENTATION-LOG.md#passes).
2. **Prove** that the gap is real, by a failing test or a measurement, before anything is built.
3. **Order**: security and lost data, then reliability, then what sign-in and decisions need, then what saves people work, then comfort. Within one class, what costs least to keep goes first.
4. **Build** the smallest whole version, with tests, documents and translations in the same commit.
5. **Look again.** It ends when three passes in a row, of different kinds, find nothing of high or medium weight after the last substantial change.

## What it does not do

No merge, no release, no published package, no advisory, no dismissed alert, no change to the baseline: these wait for the owner. No version is replaced. No existing test was weakened or removed. No cryptography of our own.
What a stand-in or a machine did is called that.

## The parts

| Part | Where |
|---|---|
| What was found and what became of it | [Features](FEATURE-DISCOVERY-REGISTER.md), [capabilities](CAPABILITY-GAP-REGISTER.md), [security and reliability](SECURITY-AND-RELIABILITY-REGISTER.md), [edge cases](EDGE-CASE-REGISTER.md) |
| Languages, libraries | [Internationalization](INTERNATIONALIZATION-ROADMAP.md), [libraries and integrations](SDK-AND-INTEGRATION-ROADMAP.md) |
| What was done, when, with which commit | [Implementation log](IMPLEMENTATION-LOG.md) |
| What was not done, and why | [Deferred and rejected](DEFERRED-AND-REJECTED.md) |
| Results of tests | [Test evidence](TEST-EVIDENCE.md) |
| Where it stands | [Completion assessment](COMPLETION-ASSESSMENT.md) |
