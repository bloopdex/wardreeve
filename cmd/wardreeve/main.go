// Command wardreeve is the server, its administration and the command line for people, in one program.
package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/bloopdex/wardreeve/internal/agent"
	"github.com/bloopdex/wardreeve/internal/audit"
	"github.com/bloopdex/wardreeve/internal/authz"
	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/bloopdex/wardreeve/internal/ops"
	"github.com/bloopdex/wardreeve/internal/secret"
	"github.com/bloopdex/wardreeve/internal/server"
	"github.com/bloopdex/wardreeve/internal/tenant"
	"github.com/jackc/pgx/v5"
)

// version is set by the release build.
var version = ""

func versionText() string {
	if version != "" {
		return version
	}
	if i, ok := debug.ReadBuildInfo(); ok && i.Main.Version != "" {
		return i.Main.Version
	}
	return "devel"
}

// Exit codes: 0 done, 1 failed, 2 wrong use, 3 the answer is no (check, policy test, audit verify).
var (
	errUsage = errors.New("wrong use")
	errNo    = errors.New("no")
)

type command struct {
	args, help string
	run        func(ctx context.Context, args []string) error
}

var commands map[string]command

func init() {
	commands = map[string]command{
		"serve":       {"", "Run the server", serve},
		"agent":       {"", "Run beside an application and answer its questions from a copy of the state; needs WARDREEVE_ISSUER and the WARDREEVE_AGENT_* settings", runAgent},
		"setup":       {"--owner NAME [--email ADDRESS] [--tenant SLUG [--name NAME]]", "Create the tables, the platform tenant and its owner, and a first tenant", setup},
		"migrate":     {"[status]", "Bring the tables to this version, or only say whether they are", migrate},
		"backup":      {"FILE [--plain] | DIRECTORY [--keep NUMBER] [--plain] | --check FILE [--plain] | --seal | --open [--plain] | --record BYTES", "Write an encrypted backup with pg_dump, check it, and note the time for the status page. --keep deletes all but the newest in the directory. --seal encrypts a dump from standard input, --open does the reverse; --record notes a backup that another tool made", backup},
		"restore":     {"FILE [--nothing-lost] [--plain]", "Put a backup into an empty database, end what must not come back to life, and say what to look at. --plain takes one that is not encrypted, as which nobody can vouch for it. --nothing-lost keeps API tokens and recovery codes: only if nothing changed after the backup", restore},
		"doctor":      {"", "Check the configuration, the database and the keys", doctor},
		"diagnostics": {"", "Print what a report of a problem needs: versions, names of settings, and what doctor says; no secrets", diagnostics},
		"healthcheck": {"", "Ask the running server whether it is ready, for containers", healthcheck},
		"config":      {"", "List every setting", printSettings},
		"genkey":      {"", "Make a master key", func(context.Context, []string) error { fmt.Println(secret.NewKey()); return nil }},
		"rekey":       {"", "Encrypt all secrets under the first master key", rekey},
		"restored":    {"[--nothing-lost]", "Must run after restoring a backup with another tool than wardreeve restore: ends sessions, tokens, recovery codes, links and remote copies from before it", restored},
		"tenant":      {"list | create SLUG --owner NAME [--email ADDRESS] [--name NAME] | owner SLUG NAME [ADDRESS] | suspend SLUG | resume SLUG | anywhere SLUG | limits SLUG [--requests N] [--users N] [--applications N] [--relationships N] | export SLUG [--secrets] | import | delete SLUG --confirm SLUG [--days N] | keep SLUG", "Manage tenants on this server. limits changes the limits that are named and shows all; 0 takes one away. delete suspends the tenant and erases it after 30 days, or --days; with 0 at once. Until then keep cancels it. anywhere lets people administer from every network again, if a setting shut them all out", tenants},
		"version":     {"", "Print the version", func(context.Context, []string) error { fmt.Println(versionText()); return nil }},

		"completion": {"bash|zsh|fish|powershell", "Print a script that completes commands in your shell", completion},

		"login":      {"ADDRESS", "Sign in, for the commands below. ADDRESS is the tenant's, such as https://id.example.com/t/acme", login},
		"logout":     {"", "Sign out", logout},
		"whoami":     {"", "Show who is signed in", whoami},
		"api":        {"METHOD PATH [JSON | @FILE | -]", "Send any request of the API", callAPI},
		"check":      {"[--explain] [--context JSON] [--attributes JSON] USER ACTION TYPE:ID", "Ask for a decision", check},
		"relations":  {"add|remove APPLICATION TUPLE...", "Change relationships, written as docs.document:1#viewer@user:ID", relations},
		"init":       {"APPLICATION [DIR] [--name NAME] [--return-to ADDRESS]", "Connect a project: make the application, a client and a first policy, and write the settings to .env", initProject},
		"app":        {"list [--json] | show APPLICATION | create APPLICATION [--name NAME]", "Manage applications", app},
		"client":     {"list APPLICATION [--json] | show APPLICATION CLIENT | create APPLICATION NAME [--kind web|own|spa|device|service|agent] [--return-to ADDRESS]... [--env] | secret APPLICATION CLIENT | env APPLICATION CLIENT", "Manage the programs that sign people in or ask for decisions. secret makes one more; env prints settings for your code", clients},
		"user":       {"list [SEARCH] [--json] | show USER | create USERNAME [--name NAME] [--email ADDRESS] | invite USER | suspend USER | activate USER | until USER TIME|never | import FILE [--dry-run]", "Manage people. USER is an ID, a user name or an address. until gives an account an end, such as 2027-06-30. import brings accounts from a CSV or JSON file, with the hashes of their passwords; - reads standard input", users},
		"role":       {"list [--json] | show ROLE | assign ROLE USER [--on TYPE:ID] [--for DURATION] | unassign ROLE USER [--on TYPE:ID]", "Manage roles. Without --on they apply to the whole organization", roles},
		"permission": {"list [--json]", "List what roles can contain", permissions},
		"session":    {"list [USER] [--json] | end USER SESSION|all | end --everybody [--api-tokens]", "See who is signed in, and end it. all also ends the person's tokens. --everybody signs out all but yourself", sessions},
		"token":      {"inspect", "Explain a token from standard input", tokens},
		"audit":      {"query [--type TYPE] [--actor USER] [--target USER|TYPE:ID] [--since TIME|DURATION] [--until TIME] [--request ID] [--limit N] [--json] | verify TENANT [--checkpoint FILE]", "Search the audit log, or prove on the server that nobody changed it", auditLog},
		"state":      {"pull FILE | plan FILE | apply FILE [--delete]", "Keep the setup of an organization in files: settings, applications with clients and policies, roles, groups, providers, webhooks and who has which role, but no people. plan says what is different and ends with 3 if something is. --delete also removes what the file does not name", state},
		"policy":     {"test|validate APPLICATION DIR | push APPLICATION DIR [--submit] [--activate] [--note TEXT] | pull APPLICATION DIR [VERSION] | simulate APPLICATION VERSION USER ACTION TYPE:ID", "Work with a model and policies in files. simulate asks a version that is not active", policy},
	}
}

func usage(w io.Writer) {
	fmt.Fprint(w, "Usage: wardreeve COMMAND [ARGUMENTS]\n\n")
	for _, n := range slices.Sorted(maps.Keys(commands)) {
		fmt.Fprintf(w, "  wardreeve %s %s\n        %s\n", n, commands[n].args, commands[n].help)
	}
	fmt.Fprint(w, "\nThe server's commands read WARDREEVE_* settings from the environment; see wardreeve config.\nExit codes: 0 done, 1 failed, 2 wrong use, 3 the answer is no.\n")
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	oldNames()
	os.Exit(run(ctx, os.Args[1:]))
}

// oldNames takes settings under the name that the product had in 1.0.0-beta.1.
func oldNames() {
	var found []string
	for _, kv := range os.Environ() {
		k, v, _ := strings.Cut(kv, "=")
		if name, ok := strings.CutPrefix(k, "AEGIS_"); ok {
			found = append(found, k)
			if _, given := os.LookupEnv("WARDREEVE_" + name); !given {
				os.Setenv("WARDREEVE_"+name, v)
			}
		}
	}
	if len(found) > 0 {
		slices.Sort(found)
		fmt.Fprintf(os.Stderr, "wardreeve: rename these settings from AEGIS_ to WARDREEVE_; the old names stop working in 1.0.0: %s\n", strings.Join(found, ", "))
	}
}

func run(ctx context.Context, args []string) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		usage(os.Stdout)
		return 0
	}
	c, ok := commands[args[0]]
	if !ok {
		usage(os.Stderr)
		return 2
	}
	if len(args) > 1 && slices.Contains([]string{"-h", "--help", "help"}, args[len(args)-1]) && args[1] != "words" {
		fmt.Printf("%s.\n\n", c.help)
		for part := range strings.SplitSeq(c.args, " | ") {
			fmt.Printf("  wardreeve %s %s\n", args[0], part)
		}
		return 0
	}
	switch err := c.run(ctx, args[1:]); {
	case err == nil:
		return 0
	case errors.Is(err, errUsage), errors.Is(err, flag.ErrHelp):
		fmt.Fprintf(os.Stderr, "Usage: wardreeve %s %s\n", args[0], c.args)
		return 2
	case errors.Is(err, errNo):
		return 3
	default:
		fmt.Fprintln(os.Stderr, "wardreeve:", strings.TrimPrefix(err.Error(), "wardreeve: "))
		return 1
	}
}

// parse reads options that may stand before or after the other arguments, and wants min to max of those.
func parse(args []string, min, max int, define func(*flag.FlagSet)) ([]string, error) {
	f := flag.NewFlagSet("", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	if define != nil {
		define(f)
	}
	var rest []string
	for {
		if err := f.Parse(args); err != nil {
			return nil, errUsage
		}
		if args = f.Args(); len(args) == 0 {
			break
		}
		rest, args = append(rest, args[0]), args[1:]
	}
	if len(rest) < min || max >= 0 && len(rest) > max {
		return nil, errUsage
	}
	return rest, nil
}

func config() (server.Config, error) {
	c, err := server.Load(os.Environ())
	if err != nil {
		return c, fmt.Errorf("the configuration is not right:\n%w", err)
	}
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: c.Level})))
	return c, nil
}

// open is for commands beside the server: only warnings are logged.
func open(ctx context.Context) (*server.App, error) {
	c, err := config()
	if err != nil {
		return nil, err
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn})))
	return server.Open(ctx, c, versionText())
}

// system is the context of whoever has the server's configuration in hand.
func system(ctx context.Context) context.Context {
	return authz.AsSystem(audit.WithOrigin(ctx, "operator", "", "wardreeve "+versionText()))
}

func serve(ctx context.Context, args []string) error {
	if _, err := parse(args, 0, 0, nil); err != nil {
		return err
	}
	c, err := config()
	if err != nil {
		return err
	}
	a, err := server.Open(ctx, c, versionText())
	if err != nil {
		return err
	}
	defer a.Close()
	slog.Info("starting", "version", versionText(), "address", c.Public.String(), "dev", c.Dev)
	return a.Run(ctx)
}

func runAgent(ctx context.Context, args []string) error {
	if _, err := parse(args, 0, 0, nil); err != nil {
		return err
	}
	c, err := agent.Load(os.Environ())
	if err != nil {
		return fmt.Errorf("the configuration is not right:\n%w", err)
	}
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, nil)))
	c.Version = versionText()
	a, err := agent.New(c)
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", c.Listen)
	if err != nil {
		return err
	}
	if c.TLSCert != "" {
		t, err := server.TLS([]string{c.TLSCert}, []string{c.TLSKey})
		if err != nil {
			return err
		}
		ln = tls.NewListener(ln, t)
	}
	slog.Info("starting the agent", "version", versionText(), "address", ln.Addr().String(), "application", c.Application)
	return a.Run(ctx, ln)
}

func ownerURL(c server.Config) (string, error) {
	if c.OwnerURL != "" {
		return c.OwnerURL, nil
	}
	if c.Dev {
		return c.DatabaseURL, nil
	}
	return "", errors.New("WARDREEVE_OWNER_DATABASE_URL: is required to create or change tables")
}

func bringUp(ctx context.Context, c server.Config) error {
	owner, err := ownerURL(c)
	if err != nil {
		return err
	}
	from, to, err := db.Migrate(ctx, owner)
	if err != nil {
		return fmt.Errorf("the tables were left as they are: %w", err)
	}
	fmt.Printf("Tables: version %d, was %d.\n", to, from)
	// The server's own login needs the rights that the migration gave to wardreeve_runtime.
	u, err := url.Parse(c.DatabaseURL)
	if err != nil || u.User == nil {
		return nil
	}
	conn, err := pgx.Connect(ctx, owner)
	if err != nil {
		return errors.New("the owner database cannot be reached again")
	}
	defer conn.Close(ctx)
	name := u.User.Username()
	var member bool
	if err := conn.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1 AND pg_has_role(oid, 'wardreeve_runtime', 'MEMBER'))`, name).Scan(&member); err != nil || member {
		return err
	}
	if _, err := conn.Exec(ctx, "GRANT wardreeve_runtime TO "+pgx.Identifier{name}.Sanitize()); err != nil {
		return fmt.Errorf("the role %s needs the rights of the server; run as an administrator of the database: GRANT wardreeve_runtime TO %s: %w", name, pgx.Identifier{name}.Sanitize(), err)
	}
	fmt.Printf("The role %s may now use the tables.\n", name)
	return nil
}

func setup(ctx context.Context, args []string) error {
	in, first := ops.NewTenant{Slug: tenant.System, Name: "Platform"}, ops.NewTenant{}
	if _, err := parse(args, 0, 0, func(f *flag.FlagSet) {
		f.StringVar(&in.Owner.Username, "owner", "", "")
		f.StringVar(&in.Owner.Email, "email", "", "")
		f.StringVar(&first.Slug, "tenant", "", "")
		f.StringVar(&first.Name, "name", "", "")
	}); err != nil || in.Owner.Username == "" {
		return errUsage
	}
	c, err := config()
	if err != nil {
		return err
	}
	if err := bringUp(ctx, c); err != nil {
		return err
	}
	a, err := open(ctx)
	if err != nil {
		return err
	}
	defer a.Close()
	if err := create(ctx, a, in); err != nil {
		return err
	}
	if first.Slug == "" {
		return nil
	}
	first.Owner = in.Owner
	return create(ctx, a, first)
}

func create(ctx context.Context, a *server.App, in ops.NewTenant) error {
	if t, err := tenant.BySlug(ctx, a.DB, in.Slug); err == nil {
		fmt.Printf("Tenant %s exists already at %s\n", t.Slug, a.Site(t).Base)
		return nil
	} else if !errors.Is(err, db.ErrNotFound) {
		return err
	}
	t, err := ops.CreateTenant(system(ctx), a.OAuth, a.Site, in)
	if err != nil {
		return err
	}
	fmt.Printf("Tenant %s: %s\n", t.Slug, t.Issuer)
	invited(in.Owner.Username, in.Owner.Email, t.Link)
	return nil
}

func invited(name, email, link string) {
	if link != "" {
		fmt.Printf("  %s opens this link within three days to choose how to sign in. It works once:\n  %s\n", name, link)
	} else {
		fmt.Printf("  An invitation for %s goes to %s.\n", name, email)
	}
}

func tenants(ctx context.Context, args []string) error {
	var in ops.NewTenant
	limits := map[string]int{}
	secrets, confirm, days := false, "", 30
	rest, err := parse(args, 1, 4, func(f *flag.FlagSet) {
		for _, name := range []string{"requests", "users", "applications", "relationships"} {
			f.Func(name, "", func(s string) error {
				n, err := strconv.Atoi(s)
				limits[name] = n
				return err
			})
		}
		f.StringVar(&in.Owner.Username, "owner", "", "")
		f.StringVar(&in.Owner.Email, "email", "", "")
		f.StringVar(&in.Name, "name", "", "")
		f.BoolVar(&secrets, "secrets", false, "")
		f.StringVar(&confirm, "confirm", "", "")
		f.IntVar(&days, "days", days, "")
	})
	if err != nil {
		return err
	}
	want := map[string]int{"list": 1, "create": 2, "suspend": 2, "resume": 2, "limits": 2, "export": 2, "import": 1, "delete": 2, "keep": 2, "anywhere": 2}[rest[0]]
	if rest[0] == "owner" && (len(rest) == 3 || len(rest) == 4) {
		want = len(rest)
	}
	if want != len(rest) || rest[0] == "create" && in.Owner.Username == "" || days < 0 || days > 365 {
		return errUsage
	}
	a, err := open(ctx)
	if err != nil {
		return err
	}
	defer a.Close()
	switch rest[0] {
	case "list":
		ts, err := tenant.List(ctx, a.DB)
		for _, t := range ts {
			fmt.Printf("%s\t%s\t%s\t%s\n", t.Slug, t.Status, t.ID, t.Name)
		}
		return err
	case "create":
		in.Slug = rest[1]
		return create(ctx, a, in)
	case "import":
		id, err := ops.Import(system(ctx), a.DB, a.Box, os.Stdin)
		if err == nil {
			fmt.Println("Imported", id)
		}
		return err
	}
	t, err := tenant.BySlug(ctx, a.DB, rest[1])
	if err != nil {
		return fmt.Errorf("tenant %s: %w", rest[1], err)
	}
	switch rest[0] {
	case "owner":
		email := ""
		if len(rest) == 4 {
			email = rest[3]
		}
		link, err := ops.AddOwner(system(ctx), a.OAuth, a.Site(t), rest[2], email)
		if err == nil {
			invited(rest[2], email, link)
		}
		return err
	case "anywhere":
		if err := a.DB.InTenant(ctx, t.ID, func(tx *db.Tx) error {
			if err := tx.BumpRevision(ctx); err != nil {
				return err
			}
			now, err := tenant.Get(ctx, tx)
			if err != nil {
				return err
			}
			now.Settings.Administration.Networks = nil
			return tenant.Update(system(ctx), tx, now.Name, now.Settings)
		}); err != nil {
			return err
		}
		fmt.Printf("%s can be administered from every network.\n", t.Slug)
		return nil
	case "limits": // changes those that are named, and shows all
		l := t.Limits
		for name, field := range map[string]*int{"requests": &l.Requests, "users": &l.Users, "applications": &l.Applications, "relationships": &l.Relationships} {
			if n, named := limits[name]; named {
				*field = n
			}
		}
		if len(limits) > 0 {
			if err := tenant.SetLimits(system(ctx), a.DB, t.ID, l); err != nil {
				return err
			}
		}
		fmt.Printf("%s: %d requests per minute and server, %d users, %d applications, %d relationships. 0 means no limit.\n", t.Slug, l.Requests, l.Users, l.Applications, l.Relationships)
		return nil
	case "delete":
		at := time.Now().Add(-time.Minute).AddDate(0, 0, days) // the clock of the database decides
		if t, err = tenant.Delete(system(ctx), a.DB, t.ID, confirm, &at); err != nil {
			return err
		}
		if days > 0 {
			fmt.Printf("%s is suspended, and will be erased after %s. To keep it: wardreeve tenant keep %s\n", t.Slug, at.Format(time.RFC1123), t.Slug)
			return nil
		}
		if err := ops.DeleteTenant(system(ctx), a.DB, t); err != nil {
			return err
		}
		fmt.Printf("%s is erased. Backups made before still hold it.\n", t.Slug)
		return nil
	case "keep":
		if _, err := tenant.Delete(system(ctx), a.DB, t.ID, "", nil); err != nil {
			return err
		}
		fmt.Printf("%s stays. It is suspended; to open it again: wardreeve tenant resume %s\n", t.Slug, t.Slug)
		return nil
	case "suspend":
		return tenant.SetStatus(system(ctx), a.DB, t.ID, "suspended")
	case "resume":
		return tenant.SetStatus(system(ctx), a.DB, t.ID, "active")
	}
	return ops.Export(ctx, a.DB, t.ID, os.Stdout, secrets)
}

func rekey(ctx context.Context, args []string) error {
	if _, err := parse(args, 0, 0, nil); err != nil {
		return err
	}
	a, err := open(ctx)
	if err != nil {
		return err
	}
	defer a.Close()
	ts, err := tenant.List(ctx, a.DB)
	if err != nil {
		return err
	}
	for _, t := range ts {
		n, err := ops.Rekey(ctx, a.DB, a.Box, t.ID)
		if err != nil {
			return fmt.Errorf("%s: %w", t.Slug, err)
		}
		fmt.Printf("%s: %d secrets encrypted again\n", t.Slug, n)
	}
	fmt.Println("Every running server must have the new key before the old one is removed from WARDREEVE_MASTER_KEYS.")
	return nil
}

func restored(ctx context.Context, args []string) error {
	lost := true
	if _, err := parse(args, 0, 0, func(f *flag.FlagSet) { f.BoolFunc("nothing-lost", "", func(string) error { lost = false; return nil }) }); err != nil {
		return err
	}
	return afterRestore(ctx, lost)
}

func afterRestore(ctx context.Context, lost bool) error {
	a, err := open(ctx)
	if err != nil {
		return err
	}
	defer a.Close()
	all, err := ops.Restored(system(ctx), a.DB, lost)
	if err != nil {
		return err
	}
	fmt.Printf("%d tenants: sessions, tokens, links and remote copies from before the backup are no longer accepted. People sign in again.\n", len(all))
	for _, r := range all {
		fmt.Printf("\n%s\n%s", r.Tenant, r)
	}
	return nil
}

func auditLog(ctx context.Context, args []string) error {
	if len(args) > 0 && args[0] == "query" {
		return queryAudit(ctx, args[1:])
	}
	return verifyAudit(ctx, args)
}

func verifyAudit(ctx context.Context, args []string) error {
	file := ""
	rest, err := parse(args, 2, 2, func(f *flag.FlagSet) { f.StringVar(&file, "checkpoint", "", "") })
	if err != nil || rest[0] != "verify" {
		return errUsage
	}
	var outside *audit.Checkpoint
	if file != "" {
		raw, err := os.ReadFile(file)
		if err != nil {
			return err
		}
		if err := json.Unmarshal(raw, &outside); err != nil {
			return fmt.Errorf("%s: %w", file, err)
		}
	}
	a, err := open(ctx)
	if err != nil {
		return err
	}
	defer a.Close()
	t, err := tenant.BySlug(ctx, a.DB, rest[1])
	if err != nil {
		return fmt.Errorf("tenant %s: %w", rest[1], err)
	}
	var r audit.Report
	if err := a.DB.Snapshot(ctx, t.ID, func(tx *db.Tx) (err error) { r, err = audit.Verify(ctx, tx, outside); return err }); err != nil {
		return err
	}
	if err := show(r); err != nil {
		return err
	}
	if !r.OK {
		return errNo
	}
	return nil
}

func show(v any) error {
	e := json.NewEncoder(os.Stdout)
	e.SetEscapeHTML(false)
	e.SetIndent("", "  ")
	return e.Encode(v)
}

func printSettings(context.Context, []string) error {
	for _, s := range append(slices.Clone(server.Settings), agent.Settings...) {
		fmt.Printf("WARDREEVE_%s", s.Name)
		if s.Default != "" {
			fmt.Printf(" (default %s)", s.Default)
		}
		fmt.Printf("\n    %s\n", s.Help)
	}
	fmt.Println("Each one also works with _FILE appended, naming a file that holds the value.")
	return nil
}

func healthcheck(ctx context.Context, _ []string) error {
	c, err := config()
	if err != nil {
		return err
	}
	address := c.Metrics
	if address == "" {
		address = c.Listen
		if len(c.TLSCert) > 0 {
			return errors.New("set WARDREEVE_METRICS_LISTEN to use healthcheck together with TLS")
		}
	}
	if strings.HasPrefix(address, ":") || strings.HasPrefix(address, "0.0.0.0:") {
		address = "127.0.0.1" + address[strings.LastIndexByte(address, ':'):]
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+address+"/readyz", nil)
	if err != nil {
		return err
	}
	a, err := http.DefaultClient.Do(r)
	if err != nil {
		return err
	}
	a.Body.Close()
	if a.StatusCode != http.StatusOK {
		return errors.New("not ready: " + a.Status)
	}
	return nil
}

// doctor tries everything that commonly goes wrong and says what to do about it.
func doctor(ctx context.Context, args []string) error {
	if _, err := parse(args, 0, 0, nil); err != nil {
		return err
	}
	failed := false
	say := func(ok bool, what, more string) {
		mark := "ok  "
		if !ok {
			mark, failed = "FAIL", true
		}
		fmt.Printf("%s %s%s\n", mark, what, more)
	}
	warn := func(what string) { fmt.Println("warn", what) }
	c, err := config()
	if err != nil {
		return err
	}
	say(true, "configuration", "")
	a, err := open(ctx)
	if err != nil {
		say(false, "database: ", err.Error())
		return errNo
	}
	defer a.Close()
	var dbNow time.Time
	before := time.Now()
	err = a.DB.Pool.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&dbNow)
	say(err == nil, "database", "")
	if d := dbNow.Sub(before); err == nil && (d > 2*time.Second || d < -2*time.Second) {
		say(false, "clocks: ", fmt.Sprintf("this machine and the database differ by %v; use the same time service on both", d.Round(time.Millisecond)))
	}
	ts, err := tenant.List(ctx, a.DB)
	say(err == nil, fmt.Sprintf("%d tenants", len(ts)), "")
	if !slices.ContainsFunc(ts, func(t tenant.Tenant) bool { return t.Slug == tenant.System }) {
		warn("there is no platform tenant yet; run wardreeve setup")
	}
	for _, t := range ts {
		err := ops.CheckSecrets(ctx, a.DB, a.Box, t.ID)
		if err != nil {
			say(false, "secrets of "+t.Slug+": ", err.Error()+"; is the master key the right one?")
		}
		err = a.DB.InTenant(ctx, t.ID, func(tx *db.Tx) error {
			_, err := a.OAuth.Keys.Sign(ctx, tx, "RS256", "JWT", map[string]string{"doctor": "test"})
			return err
		})
		if err != nil {
			say(false, "signing key of "+t.Slug+": ", err.Error())
		}
	}
	if !failed {
		say(true, "secrets and signing keys", "")
	}
	if c.SMTP == "" {
		warn("no mail server: invitations, recovery and confirmations wait. Set WARDREEVE_SMTP_URL and WARDREEVE_MAIL_FROM")
	}
	if c.Dev {
		warn("WARDREEVE_DEV is on: only for this machine")
	} else if len(c.TLSCert) == 0 && len(c.Proxies) == 0 {
		warn("without TLS_CERT a reverse proxy has to provide https, and without TRUSTED_PROXIES every caller seems to have the proxy's address")
	}
	if len(c.MasterKeys) > 1 {
		warn("there are older master keys; run wardreeve rekey, then remove them")
	}
	if failed {
		return errNo
	}
	return nil
}
