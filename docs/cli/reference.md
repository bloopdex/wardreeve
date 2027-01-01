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

**`wardreeve migrate [status]`**  
Bring the tables to this version, or only say whether they are.

**`wardreeve doctor`**  
Check the configuration, the database and the keys.

**`wardreeve diagnostics`**  
Print what a report of a problem needs: versions, names of settings, and what doctor says; no secrets.

**`wardreeve backup FILE [--plain] | DIRECTORY [--keep NUMBER] [--plain] | --check FILE [--plain] | --seal | --open [--plain] | --record BYTES`**  
Write an encrypted backup with pg_dump, check it, and note the time for the status page. --keep deletes all but the newest in the directory. --seal encrypts a dump from standard input, --open does the reverse; --record notes a backup that another tool made.

**`wardreeve restore FILE [--nothing-lost] [--plain]`**  
Put a backup into an empty database, end what must not come back to life, and say what to look at. --plain takes one that is not encrypted, as which nobody can vouch for it. --nothing-lost keeps API tokens and recovery codes: only if nothing changed after the backup.

**`wardreeve restored [--nothing-lost]`**  
Must run after restoring a backup with another tool than wardreeve restore: ends sessions, tokens, recovery codes, links and remote copies from before it.

**`wardreeve healthcheck`**  
Ask the running server whether it is ready, for containers.

**`wardreeve config`**  
List every setting.

**`wardreeve genkey`**  
Make a master key.

**`wardreeve rekey`**  
Encrypt all secrets under the first master key.

**`wardreeve tenant list | create SLUG --owner NAME [--email ADDRESS] [--name NAME] | owner SLUG NAME [ADDRESS] | suspend SLUG | resume SLUG | anywhere SLUG | limits SLUG [--requests N] [--users N] [--applications N] [--relationships N] | export SLUG [--secrets] | import | delete SLUG --confirm SLUG [--days N] | keep SLUG`**  
Manage tenants on this server. limits changes the limits that are named and shows all; 0 takes one away. delete suspends the tenant and erases it after 30 days, or --days; with 0 at once. Until then keep cancels it. anywhere lets people administer from every network again, if a setting shut them all out.

**`wardreeve version`**  
Print the version.

**`wardreeve completion bash|zsh|fish|powershell`**  
Print a script that completes commands in your shell.


## For people and scripts: talk to a server

**`wardreeve login ADDRESS`**  
Sign in, for the commands below. ADDRESS is the tenant's, such as https://id.example.com/t/acme.

**`wardreeve logout`**  
Sign out.

**`wardreeve whoami`**  
Show who is signed in.

**`wardreeve init APPLICATION [DIR] [--name NAME] [--return-to ADDRESS]`**  
Connect a project: make the application, a client and a first policy, and write the settings to .env.

**`wardreeve app list [--json] | show APPLICATION | create APPLICATION [--name NAME]`**  
Manage applications.

**`wardreeve client list APPLICATION [--json] | show APPLICATION CLIENT | create APPLICATION NAME [--kind web|own|spa|device|service|agent] [--return-to ADDRESS]... [--env] | secret APPLICATION CLIENT | env APPLICATION CLIENT`**  
Manage the programs that sign people in or ask for decisions. secret makes one more; env prints settings for your code.

**`wardreeve user list [SEARCH] [--json] | show USER | create USERNAME [--name NAME] [--email ADDRESS] | invite USER | suspend USER | activate USER | until USER TIME|never | import FILE [--dry-run]`**  
Manage people. USER is an ID, a user name or an address. until gives an account an end, such as 2027-06-30. import brings accounts from a CSV or JSON file, with the hashes of their passwords; - reads standard input.

**`wardreeve role list [--json] | show ROLE | assign ROLE USER [--on TYPE:ID] [--for DURATION] | unassign ROLE USER [--on TYPE:ID]`**  
Manage roles. Without --on they apply to the whole organization.

**`wardreeve permission list [--json]`**  
List what roles can contain.

**`wardreeve session list [USER] [--json] | end USER SESSION|all | end --everybody [--api-tokens]`**  
See who is signed in, and end it. all also ends the person's tokens. --everybody signs out all but yourself.

**`wardreeve token inspect`**  
Explain a token from standard input.

**`wardreeve audit query [--type TYPE] [--actor USER] [--target USER|TYPE:ID] [--since TIME|DURATION] [--until TIME] [--request ID] [--limit N] [--json] | verify TENANT [--checkpoint FILE]`**  
Search the audit log, or prove on the server that nobody changed it.

**`wardreeve check [--explain] [--context JSON] [--attributes JSON] USER ACTION TYPE:ID`**  
Ask for a decision.

**`wardreeve relations add|remove APPLICATION TUPLE...`**  
Change relationships, written as docs.document:1#viewer@user:ID.

**`wardreeve policy test|validate APPLICATION DIR | push APPLICATION DIR [--submit] [--activate] [--note TEXT] | pull APPLICATION DIR [VERSION] | simulate APPLICATION VERSION USER ACTION TYPE:ID`**  
Work with a model and policies in files. simulate asks a version that is not active.

**`wardreeve state pull FILE | plan FILE | apply FILE [--delete]`**  
Keep the setup of an organization in files: settings, applications with clients and policies, roles, groups, providers, webhooks and who has which role, but no people. plan says what is different and ends with 3 if something is. --delete also removes what the file does not name.

**`wardreeve api METHOD PATH [JSON | @FILE | -]`**  
Send any request of the API.

`wardreeve login` uses the device flow: it prints an address and a code, and you allow it in the browser.
Scripts set `WARDREEVE_ISSUER` and `WARDREEVE_API_TOKEN` instead; make the token in the console under Account.

`wardreeve policy` works on a directory with `model.json`, `policies.cedar` and `scenarios.json`, so that a policy
lives in version control and `wardreeve policy test` runs in your pipeline.
