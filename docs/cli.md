# Command line reference

Made from the program by `go test ./cmd/wardreeve -run TestDocuments`. One program, `wardreeve`, is the server,
its administration, the agent, and a client for people and scripts.

| Exit code | Meaning |
|---|---|
| 0 | Done |
| 1 | Failed; the reason is on standard error |
| 2 | Wrong use |
| 3 | The answer is no: `check`, `policy test`, `audit verify`, `doctor` |

## For operators: read the server's settings

**`wardreeve serve`**  
Run the server.

**`wardreeve agent`**  
Run beside an application and answer its questions from a copy of the state; needs WARDREEVE_ISSUER and the WARDREEVE_AGENT_* settings.

**`wardreeve setup --owner NAME [--email ADDRESS] [--tenant SLUG [--name NAME]]`**  
Create the tables, the platform tenant and its owner, and a first tenant.

**`wardreeve migrate`**  
Bring the tables to this version.

**`wardreeve doctor`**  
Check the configuration, the database and the keys.

**`wardreeve healthcheck`**  
Ask the running server whether it is ready, for containers.

**`wardreeve config`**  
List every setting.

**`wardreeve genkey`**  
Make a master key.

**`wardreeve rekey`**  
Encrypt all secrets under the first master key.

**`wardreeve restored`**  
Must run after restoring a backup: ends sessions, tokens, links and remote copies from before it.

**`wardreeve tenant list | create SLUG --owner NAME [--email ADDRESS] [--name NAME] | owner SLUG NAME [ADDRESS] | suspend SLUG | resume SLUG | export SLUG [--secrets] | import`**  
Manage tenants on this server.

**`wardreeve audit verify SLUG [--checkpoint FILE]`**  
Prove that nobody changed the audit log.

**`wardreeve version`**  
Print the version.


## For people and scripts: talk to a server

**`wardreeve login ADDRESS`**  
Sign in, for the commands below. ADDRESS is the tenant's, such as https://id.example.com/t/acme.

**`wardreeve logout`**  
Sign out.

**`wardreeve whoami`**  
Show who is signed in.

**`wardreeve api METHOD PATH [JSON | @FILE | -]`**  
Send any request of the API.

**`wardreeve check [--explain] [--context JSON] [--attributes JSON] PRINCIPAL ACTION TYPE:ID`**  
Ask for a decision.

**`wardreeve relations add|remove APPLICATION TUPLE...`**  
Change relationships, written as docs.document:1#viewer@user:ID.

**`wardreeve policy test APPLICATION DIR | push APPLICATION DIR [--submit] [--activate] [--note TEXT] | pull APPLICATION DIR [VERSION]`**  
Work with a model and policies in files.

`wardreeve login` uses the device flow: it prints an address and a code, and you allow it in the browser.
Scripts set `WARDREEVE_ISSUER` and `WARDREEVE_API_TOKEN` instead; make the token in the console under Account.

`wardreeve policy` works on a directory with `model.json`, `policies.cedar` and `scenarios.json`, so that a policy
lives in version control and `wardreeve policy test` runs in your pipeline.
