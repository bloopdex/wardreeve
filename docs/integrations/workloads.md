# Programs without a secret

A nightly job, a deployment, a service in a cluster: they need to prove who they are, and a secret that lies in their settings can be copied. Many platforms already sign a short token for each program they run. Wardreeve accepts that token instead of a secret.

In the console: open the client, *Credentials*, *Sign in without a secret*. From then on its secrets no longer work, also if you go back: *Use a secret* makes a new one and ends all trust in one step.

| Where the program runs | What you enter | What the token must say, exactly | Tested |
|---|---|---|---|
| GitHub Actions | Repository, branch or environment, IDs | `sub` is `repo:acme/shop:ref:refs/heads/main`, or with IDs `repo:acme@1234/shop@5678:…` | With GitHub itself, `TestGitHubActions` |
| GitLab CI | Project, branch, project ID | `sub` is `project_path:acme/shop:ref_type:branch:ref:main`, and `project_id` | Not with GitLab: only from [its documentation](https://docs.gitlab.com/ci/secrets/id_token_authentication/) |
| Kubernetes | Namespace, service account, issuer and address of the keys of the cluster | `sub` is `system:serviceaccount:shop:api` | Not in a cluster |
| Another platform, such as SPIFFE (JWT-SVID) | Subject, issuer, address of the keys | What you enter | With a stand-in, `TestClientAuthentication` |
| Anywhere, with a key of its own | The public key, or its address | A token that the program signs for each request ([RFC 7523](https://www.rfc-editor.org/rfc/rfc7523)): `iss` and `sub` the client ID, `aud` the address of the organization, `jti`, `exp` | `TestClientAuthentication` |
| Anywhere, with a certificate | The name in it | An authority in `WARDREEVE_CLIENT_CA` signed it | `TestMutualTLS` |

A client can trust several platforms, such as two repositories, and one key besides. A certificate excludes everything else; the console says what would stop working. There are no patterns: a subject with `*` is refused, because a branch that anybody can push would fit too.

In every case the token has to be for this organization: its audience is the address of the organization, `https://id.example.com/t/acme`. Do not take the audience that a platform uses for itself, or a token that was meant for another service would work here.

## GitHub Actions

```yaml
permissions:
  id-token: write
  contents: read
jobs:
  deploy:
    runs-on: ubuntu-24.04
    environment: production
    env:
      ISSUER: https://id.example.com/t/acme
      CLIENT_ID: 16d032ee-7b0d-4d3f-8cc7-2d5fb497bfa2   # not a secret
    steps:
      - run: |
          assertion=$(curl -sSf -H "Authorization: Bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=$ISSUER" | jq -r .value)
          token=$(curl -sSf "$ISSUER/oauth/token" -d grant_type=client_credentials -d client_id=$CLIENT_ID \
            -d client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer -d client_assertion=$assertion | jq -r .access_token)
          echo "::add-mask::$token"
```

Prefer an environment to a branch, and let GitHub ask somebody before a job may use it.

**The two IDs.** Repositories made, renamed or moved after 15 July 2026 have the IDs of the owner and of the repository in their subject ([GitHub](https://docs.github.com/en/actions/reference/security/oidc)); older ones can turn that on. Without IDs, somebody who later gets the name `acme` gets your access too.
`gh api repos/acme/shop --jq '"\(.owner.id)/\(.id)"'` prints them as the console wants them.

## GitLab CI

```yaml
deploy:
  id_tokens:
    ASSERTION: { aud: https://id.example.com/t/acme }
  script:
    - curl -sSf https://id.example.com/t/acme/oauth/token -d grant_type=client_credentials -d client_id=$CLIENT_ID
        -d client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer -d client_assertion=$ASSERTION
```

## Kubernetes

```yaml
spec:
  serviceAccountName: api
  volumes:
    - name: wardreeve
      projected:
        sources:
          - serviceAccountToken: { audience: https://id.example.com/t/acme, expirationSeconds: 3600, path: token }
```

The program reads the file again for each request to `/oauth/token`: the cluster replaces it before it ends. Wardreeve has to reach the address of the keys. Inside a private network that needs [`WARDREEVE_OUTBOUND_ALLOW`](../deployment/configuration.md);
if the cluster shows its keys only to those who sign in, publish them somewhere yourself, or give the program a key of its own.

## When it is refused

The program sees only `invalid_client`. The [audit log](../administration/README.md) says why, under *client.authentication_failed*, and if the signature was right, what the token said:

> a token of "https://token.actions.githubusercontent.com" with the subject "repo:acme/shop:pull_request" for "https://id.example.com/t/acme" matches no trusted workload

Copy the subject from there only if you know that it is yours. For a public issuer such as GitHub, anybody can have a rightly signed token of their own arrive there.

## What this does not do

- **A platform's token can be shown again until it ends.** Platforms do not promise that each is used once, so Wardreeve does not ask for it. Whoever reads it from the log of a job can use it for some minutes: take the shortest life that the platform offers. A token that the program signs itself works once.
- **Certificates are not looked up in lists of withdrawn ones.** They count until they expire or the client is changed or switched off. Use short ones.
- A client that nobody uses any more is still a way in. *Applications* shows when each was last used, and *Insights* names those that were not for a long time.

## In the API

`workloads` in the settings of the client, with `"token_endpoint_auth_method": "private_key_jwt"`; also in [files](../cli/README.md#common-tasks):

```json
{ "issuer": "https://gitlab.com", "jwks_uri": "https://gitlab.com/oauth/discovery/keys", "audience": "https://id.example.com/t/acme",
  "subject": "project_path:acme/shop:ref_type:branch:ref:main", "claims": { "project_id": "5678" } }
```
