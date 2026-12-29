# Security policy

## Reporting a vulnerability

Report privately through GitHub: **Security → Report a vulnerability** in this repository. Please do
not open a public issue. You get an answer within 7 days. Fixes are released as soon as they are
ready, with credit unless you prefer otherwise.

| Version | Fixes |
|---|---|
| Newest beta | yes |
| Older ones | no |

## Assurance, honestly

**No external party has examined this product.** There has been no penetration test and no
certification. It is a beta for that reason, and it stays one until that has happened. What has been
done, with evidence:

- a [threat model](docs/threat-model.md), with the test for each threat;
- the OpenID Foundation's conformance suite, run by us ([results](docs/conformance.md));
- tests that attack: parallel use of every one-time credential, two tenants against each other, forged
  tokens and assertions, fuzzing of every parser of foreign input, and switched-off guards to see
  whether a test notices ([testing](docs/testing.md));
- scans for known vulnerabilities in every build.

The security architecture is in [docs/security.md](docs/security.md), and what the product does not
protect against in [docs/limitations.md](docs/limitations.md).
