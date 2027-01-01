# Command line

One program, `wardreeve`, does two jobs. **For operators** it is the server and its administration on the machine where the settings are:
`serve`, `migrate`, `doctor`, `backup`. **For everybody else** it is a client for a server anywhere: `init`, `user`, `policy`, `check`.
[Every command with its options](reference.md); `wardreeve COMMAND --help` prints the same.

## Installation

Download the archive for your system from the [releases](https://github.com/bloopdex/wardreeve/releases), and put `wardreeve` into a directory of your `PATH`.
In the container image it is `/wardreeve`, so on a server: `docker compose exec wardreeve /wardreeve doctor`.

Completion of commands and options in your shell:

```sh
echo 'source <(wardreeve completion bash)' >> ~/.bashrc                       # bash
wardreeve completion zsh > "${fpath[1]}/_wardreeve"                           # zsh
wardreeve completion fish > ~/.config/fish/completions/wardreeve.fish         # fish
```

```powershell
wardreeve completion powershell | Out-String | Invoke-Expression              # PowerShell; put it into $PROFILE
```

## Signing in

```sh
wardreeve login https://id.example.com/t/acme     # shows an address and a code; allow it in the browser
wardreeve whoami
```

The login is kept in a file that only you can read, and renews itself. You can do what your roles allow, as in the console.

**In scripts**, set two variables instead. The token comes from the console, under your name, *API tokens*; give it only the scope it needs and, if the script has a fixed address, its network, or
better, make a service account with its own.

```sh
export WARDREEVE_ISSUER=https://id.example.com/t/acme
export WARDREEVE_API_TOKEN=agt_...
```

**What counts, if there are several:** both variables together, then the login. The server's commands read only variables (or files named by
`..._FILE`), never the login.

## Common tasks

**Connect a project.** Makes the application, a client and a first policy, and writes `.env`
([walk-through](../getting-started/README.md#connect-your-project)):

```sh
wardreeve init docs
```

**More clients.** The kinds are those of the console: `web` (default), `spa`, `device`, `service`, `agent`:

```sh
wardreeve client create docs "Website" --return-to https://docs.example.com/callback
wardreeve client create docs "Nightly job" --kind service --env > job.env    # settings for your code, with the secret
wardreeve client secret docs CLIENT                                          # one more secret, to change it without a pause
```

**People and roles.** A person can be named by user name, address or ID:

```sh
wardreeve user create ada --name "Ada L." --email ada@example.com
wardreeve user invite ada
wardreeve user import people.csv --dry-run    # many, with their password hashes
wardreeve role assign auditor ada --for 8h
wardreeve role assign app_admin ada --on application:docs
wardreeve role unassign app_admin ada --on application:docs
wardreeve user show ada                       # rights, sign-in methods and sessions
wardreeve user suspend ada                    # ends all sessions and tokens at once
```

**Sessions and tokens:**

```sh
wardreeve session list
wardreeve session end ada all
wardreeve session end --everybody             # all but yourself; with --api-tokens those of programs too
wardreeve token inspect < token.txt           # never as an argument: those stay in the history of the shell
```

**Policies in version control:**

```sh
wardreeve policy pull docs ./policy
wardreeve policy validate docs ./policy       # the same as test; needs no server
wardreeve policy push docs ./policy           # a draft
wardreeve policy simulate docs 4 ada write docs.document:7      # version 4 beside the active one
wardreeve policy push docs ./policy --activate --note "Editors may export"
```

**A whole organization in version control:** settings, applications with clients and policies, roles, groups, providers, webhooks, and which groups and services have which role. No people.

```sh
wardreeve state pull acme.json                # what it is now, with policies in directories beside it
wardreeve state plan acme.json                # what would change; ends with 3 if anything would
wardreeve state apply acme.json
wardreeve state apply acme.json --delete      # also remove what the file does not name
```

```json
{
  "settings": {"login": {"mfa": "all"}, "session": {"idle_minutes": 60}},
  "applications": {
    "docs": {
      "name": "Documents",
      "policy": "policies/docs",
      "clients": {"Web": {"grant_types": ["authorization_code"], "token_endpoint_auth_method": "client_secret_basic",
        "scopes": ["openid", "email"], "redirect_uris": ["https://docs.example.com/back"]}}
    }
  },
  "roles": {"writer": {"permissions": ["docs.document:read", "docs.document:write"]}},
  "groups": {"Editors": {"kind": "team"}},
  "connections": {"corp": {"kind": "oidc", "settings": {"issuer": "https://login.example.com", "client_id": "x"}, "secret": {"env": "CORP_SECRET"}}},
  "assignments": [{"role": "writer", "group": "Editors"}, {"role": "auditor", "client": "docs/Web", "on": "application:docs"}]
}
```

- Each entry has the fields of the [API](../api/README.md). What it leaves out stays as it is, and `null` takes a value away.
- Things are found by name. A new name in the file makes a new thing, and the old one is reported as not in the file.
- `--delete` works only within the parts that the file has: a file without `groups` never touches a group. What comes with Wardreeve and what SCIM manages is never removed.
- Secrets are named by the variable that holds them. The secret of a new client or webhook is not shown; `apply` says how to make one.
- `apply` stops at the first refusal and names it. Run it again when it is put right.

[Why files and not Terraform](../adr/048-setup-in-files.md).

**Ask and search:**

```sh
wardreeve check --explain ada read docs.document:7
wardreeve audit query --actor ada --since 24h
wardreeve audit query --request 5f0c3a...     # everything that one request did
```

**Anything else in the API:**

```sh
wardreeve api GET overview
wardreeve api PATCH tenant '{"settings": {"login": {"mfa": "all"}}}'
```

## Automation

- **Exit codes:** 0 done; 1 failed; 2 wrong use; 3 the answer is no. So `wardreeve check ... && deploy` does what it says, and a pipeline can tell
  a refusal from a breakdown.
- **Output:** results go to standard output, everything about failures to standard error.
- **JSON:** `check`, `api` and everything about a single thing print JSON. Lists print a table, or with `--json` an array with all pages.
- Nothing asks a question and waits, except `login`.

A pipeline that publishes a policy when it is merged:

```yaml
- run: wardreeve policy test docs ./policy
- if: github.ref == 'refs/heads/main'
  run: wardreeve policy push docs ./policy --activate --note "$GITHUB_SHA"
  env:
    WARDREEVE_ISSUER: https://id.example.com/t/acme
    WARDREEVE_API_TOKEN: ${{ secrets.WARDREEVE_API_TOKEN }}
```

## Diagnostics

```sh
wardreeve doctor             # on the server: settings, database, clocks, keys, mail
wardreeve migrate status     # do the tables fit this program?
wardreeve diagnostics        # both, with versions and the names of the settings, for a report
```

`diagnostics` prints names of settings and never their values. Names of tenants and of the database's machine can appear in it.

## Problems

| What you see | What helps |
|---|---|
| `not signed in` | `wardreeve login ADDRESS`, or both variables above |
| `forbidden`, 403 | The message names the permission. Your role, or the scope of the token, lacks it |
| `invalid_token`, 401 | The token has ended or was revoked. A login: sign in again |
| `is not an https address` | Plain HTTP is accepted for `localhost` only |
| `wardreeve` prints usage and ends with 2 | An argument is missing or misspelled; nothing was sent |
