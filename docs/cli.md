# Command line reference

Made from the program by `go test ./cmd/aegis -run TestDocuments`. One program, `aegis`, is the server,
its administration, the agent, and a client for people and scripts.

| Exit code | Meaning |
|---|---|
| 0 | Done |
| 1 | Failed; the reason is on standard error |
| 2 | Wrong use |
| 3 | The answer is no: `check`, `policy test`, `audit verify`, `doctor` |

## For operators: read the server's settings

**`aegis serve`**  
Run the server.

**`aegis agent`**  
Run beside an application and answer its questions from a copy of the state; needs AEGIS_ISSUER and the AEGIS_AGENT_* settings.

**`aegis setup --owner NAME [--email ADDRESS] [--tenant SLUG [--name NAME]]`**  
Create the tables, the platform tenant and its owner, and a first tenant.

**`aegis migrate`**  
Bring the tables to this version.

**`aegis doctor`**  
Check the configuration, the database and the keys.

**`aegis healthcheck`**  
Ask the running server whether it is ready, for containers.

**`aegis config`**  
List every setting.

**`aegis genkey`**  
Make a master key.

**`aegis rekey`**  
Encrypt all secrets under the first master key.

**`aegis restored`**  
Must run after restoring a backup: ends sessions, tokens, links and remote copies from before it.

**`aegis tenant list | create SLUG --owner NAME [--email ADDRESS] [--name NAME] | owner SLUG NAME [ADDRESS] | suspend SLUG | resume SLUG | export SLUG [--secrets] | import`**  
Manage tenants on this server.

**`aegis audit verify SLUG [--checkpoint FILE]`**  
Prove that nobody changed the audit log.

**`aegis version`**  
Print the version.


## For people and scripts: talk to a server

**`aegis login ADDRESS`**  
Sign in, for the commands below. ADDRESS is the tenant's, such as https://id.example.com/t/acme.

**`aegis logout`**  
Sign out.

**`aegis whoami`**  
Show who is signed in.

**`aegis api METHOD PATH [JSON | @FILE | -]`**  
Send any request of the API.

**`aegis check [--explain] [--context JSON] [--attributes JSON] PRINCIPAL ACTION TYPE:ID`**  
Ask for a decision.

**`aegis relations add|remove APPLICATION TUPLE...`**  
Change relationships, written as docs.document:1#viewer@user:ID.

**`aegis policy test APPLICATION DIR | push APPLICATION DIR [--submit] [--activate] [--note TEXT] | pull APPLICATION DIR [VERSION]`**  
Work with a model and policies in files.

`aegis login` uses the device flow: it prints an address and a code, and you allow it in the browser.
Scripts set `AEGIS_ISSUER` and `AEGIS_API_TOKEN` instead; make the token in the console under Account.

`aegis policy` works on a directory with `model.json`, `policies.cedar` and `scenarios.json`, so that a policy
lives in version control and `aegis policy test` runs in your pipeline.
