package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/bloopdex/wardreeve/client"
	"github.com/bloopdex/wardreeve/internal/testkit"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// apart runs a command with something on standard input and keeps its two outputs apart.
func (i *installation) apart(stdin string, args ...string) (out, errs string, code int) {
	i.Helper()
	or, ow, _ := os.Pipe()
	in, iw, _ := os.Pipe()
	before, beforeOut := os.Stdin, os.Stdout
	os.Stdin, os.Stdout = in, ow
	go func() { io.WriteString(iw, stdin); iw.Close() }()
	text := make(chan string)
	go func() { b, _ := io.ReadAll(or); text <- string(b) }()
	er, ew, _ := os.Pipe()
	beforeErr := os.Stderr
	os.Stderr = ew
	wrong := make(chan string)
	go func() { b, _ := io.ReadAll(er); wrong <- string(b) }()
	code = run(i.ctx, args)
	os.Stdin, os.Stdout, os.Stderr = before, beforeOut, beforeErr
	ow.Close()
	ew.Close()
	in.Close()
	return <-text, <-wrong, code
}

// A script connects an application, manages people and looks things up, with a token and no browser.
func TestManageFromScripts(t *testing.T) {
	i, olga := started(t)
	issuer := i.origin + "/t/acme"
	if _, errs, code := i.apart("", "app", "list"); code != 1 || !strings.Contains(errs, "WARDREEVE_API_TOKEN") {
		t.Errorf("without a login: %d %s", code, errs)
	}
	token := func(tenant string, who *person) string {
		var x struct{ Token string }
		who.do(tenant, "POST", "/api/v1/me/tokens", m{"name": "script", "days": 1, "scopes": []string{"admin"}}, &x)
		return x.Token
	}
	t.Setenv("WARDREEVE_ISSUER", issuer)
	owner := token("acme", olga)
	t.Setenv("WARDREEVE_API_TOKEN", owner)
	// What the environment says goes before what login left behind.
	if err := (account{Address: "http://localhost:1/t/other", Access: "old"}).save(); err != nil {
		t.Fatal(err)
	}
	if out := i.must("whoami"); !strings.HasPrefix(out, "olga ") {
		t.Errorf("whoami: %s", out)
	}

	dir := t.TempDir()
	if out := i.must("init", "docs", dir, "--name", "Documents"); !strings.Contains(out, "Next:") {
		t.Error(out)
	}
	if out, code := i.wardreeve("init", "docs", dir); code != 1 || !strings.Contains(out, "exists already") {
		t.Errorf("a second init: %d %s", code, out)
	}
	settings := map[string]string{}
	raw, _ := os.ReadFile(filepath.Join(dir, ".env"))
	for l := range strings.Lines(string(raw)) {
		k, v, _ := strings.Cut(strings.TrimSpace(l), "=")
		settings[k] = v
	}
	if s, _ := os.Stat(filepath.Join(dir, ".env")); s == nil || os.PathSeparator == '/' && s.Mode().Perm() != 0o600 {
		t.Error("others can read .env")
	}
	i.must("policy", "validate", "docs", filepath.Join(dir, "wardreeve"))
	// The settings work as they are.
	app, err := client.New(settings["WARDREEVE_ISSUER"], client.Options{ClientID: settings["WARDREEVE_CLIENT_ID"], ClientSecret: settings["WARDREEVE_CLIENT_SECRET"]})
	if err != nil {
		t.Fatal(err)
	}
	// Accounts from another system, as a spreadsheet writes them.
	table := filepath.Join(dir, "people.csv")
	if err := os.WriteFile(table, []byte("\ufeffusername;name;email;email_verified;attributes.team\r\neve;\"Eve; the first\";eve@acme.example;TRUE;math\r\nolga;;;;\r\nfay;;;;\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, x := range []struct {
		args []string
		says string
	}{{[]string{"--dry-run"}, "2 could be created, 1 refused."}, {nil, "2 created, 1 refused."}, {nil, "0 created, 3 refused."}} {
		if out, errs, code := i.apart("", append([]string{"user", "import", table}, x.args...)...); code != 1 || !strings.Contains(out, x.says) || !strings.Contains(errs, "2: olga: ") {
			t.Errorf("import %v: %d %s %s", x.args, code, out, errs)
		}
	}
	if out := i.must("user", "show", "eve"); !strings.Contains(out, "Eve; the first") || !strings.Contains(out, `"team": "math"`) {
		t.Error(out)
	}
	if out, errs, code := i.apart(`{"username":"gus"} {"username":"hal","status":"suspended"}`, "user", "import", "-"); code != 0 || !strings.Contains(out, "2 created, 0 refused.") {
		t.Errorf("import from standard input: %d %s %s", code, out, errs)
	}
	// Somebody is found behind everybody whose name contains theirs.
	var many strings.Builder
	for n := range 230 {
		fmt.Fprintf(&many, `{"username":"a%03d-zoe"} `, n)
	}
	if out, errs, code := i.apart(many.String()+`{"username":"zoe"}`, "user", "import", "-"); code != 0 {
		t.Fatal(out, errs)
	}
	if out := i.must("user", "show", "zoe"); !strings.Contains(out, `"username": "zoe"`) {
		t.Error(out)
	}
	fields := strings.Fields(i.must("user", "create", "ada"))
	ada := strings.Trim(fields[slices.Index(fields, `"id":`)+1], `",`)
	ask := client.Question{Principal: ada, Action: "read", Resource: client.Resource{Type: "docs.document", ID: "1"}}
	if d, err := app.Check(t.Context(), ask); err != nil || d.Allowed {
		t.Fatalf("the first question: %+v %v", d, err)
	}
	i.must("relations", "add", "docs", "docs.document:1#owner@user:"+ada)
	if d, err := app.Check(t.Context(), client.Question{Principal: settings["WARDREEVE_PERSON"], Action: "read", Resource: ask.Resource}); err != nil || !d.Allowed {
		t.Errorf("the owner of the organization: %+v %v", d, err)
	}
	if d, err := app.Check(t.Context(), ask); err != nil || !d.Allowed {
		t.Fatalf("the second question: %+v %v", d, err)
	}
	// The guide for languages without a library works as it stands there.
	if curl, _ := exec.LookPath("curl"); curl != "" && os.PathSeparator == '/' {
		guide, _ := os.ReadFile("../../docs/integrations/README.md")
		_, block, _ := strings.Cut(string(guide), "## Without a library")
		_, block, _ = strings.Cut(block, "```sh\n")
		block, _, _ = strings.Cut(block, "```")
		out, err := exec.Command("sh", "-c", "set -a; . "+filepath.Join(dir, ".env")+"; set +a\n"+block).CombinedOutput()
		if err != nil || !strings.Contains(string(out), `"allowed":true`) {
			t.Errorf("without a library: %v %s", err, out)
		}
	}
	if out := i.must("policy", "simulate", "docs", "1", "olga", "read", "docs.document:1"); !strings.Contains(out, `"active"`) || !strings.Contains(out, `"version_1"`) {
		t.Error(out)
	}

	// Lists are tables for people and JSON for programs, and nothing else is on standard output.
	if out, errs, code := i.apart("", "app", "list"); code != 0 || errs != "" || !strings.HasPrefix(out, "SLUG") || !strings.Contains(out, "Documents") {
		t.Errorf("app list: %d %q %q", code, out, errs)
	}
	var apps []struct{ Slug string }
	if out, _, _ := i.apart("", "app", "list", "--json"); json.Unmarshal([]byte(out), &apps) != nil || !slices.ContainsFunc(apps, func(a struct{ Slug string }) bool { return a.Slug == "docs" }) {
		t.Errorf("app list --json: %s", out)
	}
	if out, errs, code := i.apart("", "app", "show", "nothing"); code != 1 || out != "" || !strings.HasPrefix(errs, "wardreeve: ") || strings.Count(errs, "wardreeve:") > 1 {
		t.Errorf("an unknown application: %d %q %q", code, out, errs)
	}
	i.must("app", "create", "wiki", "--name", "Wiki")
	i.must("app", "show", "wiki")
	if own := i.must("client", "create", "wiki", "Portal", "--kind", "own", "--return-to", "https://wiki.example.com/back"); !strings.Contains(own, `"https://wiki.example.com"`) || !strings.Contains(own, `"account.manage"`) {
		t.Error("a client with pages of its own:", own)
	}
	made := i.must("client", "create", "wiki", "Worker", "--kind", "service", "--env")
	if !strings.Contains(made, "WARDREEVE_CLIENT_SECRET=") || !strings.Contains(made, "WARDREEVE_ISSUER="+issuer) {
		t.Error(made)
	}
	id := strings.TrimSpace(strings.SplitN(strings.SplitN(made, "CLIENT_ID=", 2)[1], "\n", 2)[0])
	i.must("client", "list", "wiki")
	i.must("client", "show", "wiki", id)
	if out := i.must("client", "env", "wiki", id); !strings.Contains(out, "# WARDREEVE_CLIENT_SECRET") {
		t.Error(out)
	}
	if out := i.must("client", "secret", "wiki", id); !strings.Contains(out, `"client_secret"`) {
		t.Error(out)
	}

	i.must("user", "create", "ulf", "--name", "Ulf\x1b[31m", "--email", "ulf@example.com")
	invitation := links.FindString(i.must("user", "invite", "ulf"))
	if invitation == "" { // sent by mail
		invitation = links.FindString(i.letter("ulf@example.com"))
	}
	if out := i.must("user", "list", "ulf"); !strings.Contains(out, "active") || strings.Contains(out, "\x1b") {
		t.Errorf("user list: %q", out)
	}
	if out, code := i.wardreeve("user", "show", "nobody"); code != 1 || !strings.Contains(out, `no user "nobody"`) {
		t.Errorf("an unknown person: %d %s", code, out)
	}
	i.must("role", "list")
	i.must("permission", "list")
	i.must("role", "assign", "auditor", "ulf@example.com", "--for", "2h")
	if out := i.must("role", "show", "auditor"); !strings.Contains(out, "expires_at") {
		t.Errorf("role show: %s", out)
	}
	if out := i.must("user", "show", "ulf"); !strings.Contains(out, "auditor") {
		t.Errorf("user show: %s", out)
	}

	if out := i.must("session", "list"); !strings.Contains(out, "olga") {
		t.Error(out)
	}
	if out := i.must("session", "list", "olga"); strings.Count(out, "\n") != 2 {
		t.Error(out)
	}
	if out, _, code := i.apart(token("acme", olga)+"\n", "token", "inspect"); code != 0 || !strings.Contains(out, `"active": true`) {
		t.Errorf("token inspect: %d %s", code, out)
	}
	if _, _, code := i.apart("agt_wrong", "token", "inspect"); code != 3 {
		t.Errorf("a wrong token: %d", code)
	}
	if _, errs, code := i.apart("", "token", "inspect"); code != 1 || !strings.Contains(errs, "pipe the token") {
		t.Errorf("no token: %d %s", code, errs)
	}
	if out := i.must("audit", "query", "--type", "user.created", "--since", "1h", "--limit", "1"); strings.Count(out, "\n") != 2 {
		t.Errorf("audit query: %s", out)
	}
	if out := i.must("audit", "query", "--target", "ulf", "--json"); !strings.HasPrefix(out, "[") {
		t.Error(out)
	}

	i.must("role", "unassign", "auditor", "ulf")
	i.must("user", "suspend", "ulf")
	if out := i.must("user", "list", "ulf"); !strings.Contains(out, "suspended") {
		t.Error(out)
	}
	i.must("user", "activate", "ulf")

	// A person without rights, everything of a person ended, and a token that is not one.
	ulf := i.person()
	ulf.accept(invitation)
	ulf.open("/t/acme/login").passkey()
	t.Setenv("WARDREEVE_API_TOKEN", token("acme", ulf))
	if _, errs, code := i.apart("", "app", "create", "mine"); code != 1 || !strings.Contains(errs, "forbidden") {
		t.Errorf("without rights: %d %s", code, errs)
	}
	t.Setenv("WARDREEVE_API_TOKEN", owner)
	i.must("session", "end", "ulf", "all")
	i.must("session", "end", "--everybody")
	i.must("session", "list") // whoever does it stays
	if ulf.call("acme", "GET", "/api/v1/me", nil, nil) != 401 {
		t.Error("the session goes on")
	}
	t.Setenv("WARDREEVE_API_TOKEN", "agt_wrong")
	if _, errs, code := i.apart("", "app", "list"); code != 1 || !strings.Contains(errs, "401") && !strings.Contains(errs, "unauth") {
		t.Errorf("a wrong token: %d %s", code, errs)
	}
}

func TestWrongUse(t *testing.T) {
	i := &installation{T: t, ctx: t.Context()}
	for _, bad := range []string{
		"app", "app nonsense", "app show", "app list x", "app create", "app create a b", "app list --colour",
		"client list", "client create docs", "client create docs web --kind robot", "client show docs",
		"user", "user show", "user create", "user delete ulf", "role assign auditor", "role show", "role assign auditor ulf --for never", "role assign auditor ulf --for -1h",
		"permission", "session end olga", "session end", "session end olga all --everybody", "session list --everybody", "session end olga all --api-tokens", "session", "token", "token inspect agt_x", "audit query --limit 0", "audit query --limit x", "audit read", "audit verify",
		"policy simulate docs x olga read docs.document:1", "policy simulate docs 1 olga read", "init", "init Docs!", "migrate now", "backup", "backup file --record 1", "backup --record -1",
		"restore", "completion", "completion tcsh", "diagnostics now", "doctor now",
	} {
		out, errs, code := i.apart("", strings.Fields(bad)...)
		if code != 2 || out != "" || !strings.HasPrefix(errs, "Usage: wardreeve ") {
			t.Errorf("%s: exit code %d, %q, %q", bad, code, out, errs)
		}
	}
	for name := range commands {
		if out, errs, code := i.apart("", name, "--help"); code != 0 || errs != "" || !strings.Contains(out, "wardreeve "+name) {
			t.Errorf("%s --help: %d %q %q", name, code, out, errs)
		}
	}
}

func TestCompletion(t *testing.T) {
	for words, want := range map[string]string{
		"app":                 "app",
		"user ":               "create",
		"user create ":        "--email",
		"policy push docs . ": "--activate",
		"completion ":         "fish",
		"check ":              "--explain",
	} {
		if got := complete(strings.Split(words, " ")); !slices.Contains(got, want) {
			t.Errorf("after %q: %v lacks %s", words, got, want)
		}
	}
	if got := complete([]string{"user", "suspend", ""}); len(got) != 0 {
		t.Errorf("options of another subcommand: %v", got)
	}
	if got := complete([]string{"nonsense", ""}); len(got) != 0 {
		t.Error(got)
	}
	// The scripts, in the shells that are here. In zsh, compadd leaves out what does not begin with the word.
	dir := filepath.Dir(build(t, "."))
	os.Rename(filepath.Join(dir, "..exe"), filepath.Join(dir, "wardreeve.exe"))
	if os.PathSeparator == '/' {
		os.Rename(filepath.Join(dir, "wardreeve.exe"), filepath.Join(dir, "wardreeve"))
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	for shell, c := range map[string][]string{
		"bash":       {"bash", "-c", shells["bash"] + `COMP_WORDS=(wardreeve user cr); COMP_CWORD=2; _wardreeve; echo "${COMPREPLY[@]}"`},
		"zsh":        {"zsh", "-fc", `compdef() { :; }; compadd() { print -- ${(M)${(P)2}:#cr*}; }; ` + shells["zsh"] + `words=(wardreeve user cr); CURRENT=3; _wardreeve`},
		"fish":       {"fish", "-c", shells["fish"] + `complete -C "wardreeve user cr"`},
		"powershell": {"powershell", "-NoProfile", "-Command", shells["powershell"] + `(TabExpansion2 'wardreeve user cr' 17).CompletionMatches | ForEach-Object CompletionText`},
	} {
		t.Run(shell, func(t *testing.T) {
			path, err := exec.LookPath(c[0])
			if err != nil || strings.Contains(strings.ToLower(path), `system32\bash`) {
				t.Skip(shell, " is not here")
			}
			out, err := exec.Command(path, c[1:]...).CombinedOutput()
			if err != nil || strings.TrimSpace(string(out)) != "create" {
				t.Errorf("%v: %q", err, out)
			}
		})
	}
}

// A backup is taken as the operations guide says, and put into a new database.
func TestBackupAndRestore(t *testing.T) {
	i, olga := started(t)
	have, _ := exec.Command("pg_dump", "--version").Output()
	if !strings.Contains(string(have), " 18.") {
		if os.Getenv("WARDREEVE_TEST_REQUIRE_PG_DUMP") != "" {
			t.Fatalf("pg_dump of PostgreSQL 18 is not here: %q", have)
		}
		t.Skip("pg_dump of PostgreSQL 18 is not here")
	}
	admin, err := pgx.Connect(t.Context(), os.Getenv("WARDREEVE_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close(context.Background())
	name := "wardreeve_restore_" + uuid.NewString()[:8]
	exec1 := func(sql string) {
		t.Helper()
		if _, err := admin.Exec(context.Background(), sql); err != nil {
			t.Fatal(err)
		}
	}
	exec1("CREATE ROLE " + name + " LOGIN PASSWORD 'p%40ss'")
	exec1("CREATE DATABASE " + name + " OWNER " + name)
	defer func() {
		exec1("DROP DATABASE " + name + " WITH (FORCE)")
		exec1("DROP ROLE " + name)
	}()
	owner := func(database string) string {
		u, _ := url.Parse(testkit.URL(database))
		u.User = url.UserPassword(name, "p%40ss")
		return u.String()
	}

	file := filepath.Join(t.TempDir(), "acme.dump")
	old := os.Getenv("WARDREEVE_DATABASE_URL")
	was, _ := url.Parse(old)
	t.Setenv("WARDREEVE_OWNER_DATABASE_URL", owner(strings.TrimPrefix(was.Path, "/")))
	if out, code := i.wardreeve("backup", file); code != 1 || !strings.Contains(out, "BYPASSRLS") {
		t.Errorf("a role that cannot read everything: %d %s", code, out)
	}
	t.Setenv("WARDREEVE_OWNER_DATABASE_URL", "")
	if out, code := i.wardreeve("restore", file); code != 1 || !strings.Contains(out, "not empty") {
		t.Errorf("over data: %d %s", code, out)
	}
	i.must("backup", file)
	if out, code := i.wardreeve("backup", file); code != 1 || !strings.Contains(out, "exists already") {
		t.Errorf("over a backup: %d %s", code, out)
	}
	var status struct{ Backup struct{ Bytes int64 } }
	olga.do("acme", "GET", "/api/v1/status", nil, &status)
	if s, err := os.Stat(file); err != nil || s.Size() != status.Backup.Bytes {
		t.Errorf("the status page says %d bytes: %v", status.Backup.Bytes, err)
	}
	i.must("backup", "--record", "17")
	if left, _ := filepath.Glob(file + ".*"); len(left) > 0 {
		t.Error("left behind: ", left)
	}
	raw, _ := os.ReadFile(file)
	if bytes.Contains(raw, []byte("PGDMP")) || bytes.Contains(raw, []byte("olga")) || !bytes.Contains(raw[:300], []byte(`"tenants":`)) {
		t.Errorf("not encrypted, or without its line: %.300q", raw)
	}
	if out := i.must("backup", "--check", file); !strings.Contains(out, "is complete") {
		t.Error(out)
	}
	// pg_dump that died halfway, in front of --seal or without it.
	dump, _, _ := i.apart(string(raw), "backup", "--open")
	sealed, _, _ := i.apart(dump[:len(dump)-100], "backup", "--seal")
	for _, half := range []string{dump[:len(dump)/2], dump[:len(dump)-100], sealed} {
		cut := filepath.Join(t.TempDir(), "half")
		os.WriteFile(cut, []byte(half), 0o600)
		if out, code := i.wardreeve("backup", "--check", "--plain", cut); code != 1 || strings.Contains(out, "is complete") {
			t.Errorf("a dump of %d bytes, of %d: %d %s", len(half), len(dump), code, out)
		}
	}
	// What is not encrypted may be anybody's. It is restored only if somebody says that it is theirs.
	plain := filepath.Join(t.TempDir(), "plain")
	os.WriteFile(plain, []byte(dump), 0o600)
	if out, code := i.wardreeve("backup", "--check", plain); code != 1 || !strings.Contains(out, "--plain") {
		t.Errorf("checked: %d %s", code, out)
	}
	i.must("backup", "--check", "--plain", plain)
	if out, _, code := i.apart(dump, "backup", "--open"); code == 0 || out != "" {
		t.Error("opened what was never closed")
	}
	if out, _, _ := i.apart(dump, "backup", "--open", "--plain"); out != dump {
		t.Error("a dump of one's own is not passed on")
	}
	// In a directory it names the files itself, and removes only its own.
	kept := t.TempDir()
	for _, name := range []string{"wardreeve-20250101T000000Z.backup", "wardreeve-20250102T000000Z.backup", "wardreeve-20250101T000000Z.backup.txt", "mine.backup"} {
		os.WriteFile(filepath.Join(kept, name), nil, 0o600)
	}
	i.must("backup", "--keep", "2", kept)
	names, _ := os.ReadDir(kept)
	if len(names) != 4 || names[0].Name() != "mine.backup" || names[1].Name() != "wardreeve-20250101T000000Z.backup.txt" || names[2].Name() != "wardreeve-20250102T000000Z.backup" {
		t.Error("kept: ", names)
	}

	t.Setenv("WARDREEVE_DATABASE_URL", testkit.URL(name))
	t.Setenv("WARDREEVE_OWNER_DATABASE_URL", owner(name))
	if out, code := i.wardreeve("migrate", "status"); code != 3 || !strings.Contains(out, "version 0") {
		t.Errorf("an empty database: %d %s", code, out)
	}
	broken := filepath.Join(t.TempDir(), "broken.dump")
	altered := bytes.Clone(raw)
	altered[len(raw)/2] ^= 1
	for _, bad := range [][]byte{[]byte(dump), raw[:len(raw)/50], raw[:len(raw)-1], altered, []byte("hello")} {
		os.WriteFile(broken, bad, 0o600)
		if out, code := i.wardreeve("restore", broken); code != 1 || !strings.Contains(out, "Nothing was changed") {
			t.Errorf("a broken file of %d bytes: %d %s", len(bad), code, out)
		}
	}
	if out := i.must("restore", file); !strings.Contains(out, "People sign in again") || !strings.Contains(out, "were ended, because some may have been withdrawn") {
		t.Error(out)
	}
	i.must("migrate", "status")
	out := i.must("diagnostics")
	if !strings.Contains(out, "WARDREEVE_MASTER_KEYS") || !strings.Contains(out, "ok   secrets and signing keys") {
		t.Error(out)
	}
	for _, secret := range []string{os.Getenv("WARDREEVE_MASTER_KEYS"), "p%40ss", "p@ss", "p%2540ss"} {
		if strings.Contains(out, secret) {
			t.Error("diagnostics print a secret: ", out)
		}
	}
	var sessions int
	conn, err := pgx.Connect(t.Context(), testkit.URL(name))
	if err != nil {
		t.Fatal(err)
	}
	conn.QueryRow(t.Context(), "SELECT count(*) FROM sessions").Scan(&sessions)
	conn.Close(context.Background())
	if sessions != 0 {
		t.Error("sessions from before the backup go on")
	}
}

// The server's login gets its rights in development too, where it can be another one than the owner's.
func TestMigrateGrantsInDevelopment(t *testing.T) {
	i := &installation{T: t, ctx: t.Context(), log: slog.Default()}
	admin, err := pgx.Connect(t.Context(), os.Getenv("WARDREEVE_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close(context.Background())
	name := "wardreeve_dev_" + uuid.NewString()[:8]
	for _, sql := range []string{"CREATE ROLE " + name + " LOGIN PASSWORD 'x'", "CREATE DATABASE " + name} {
		if _, err := admin.Exec(t.Context(), sql); err != nil {
			t.Fatal(err)
		}
	}
	defer func() {
		admin.Exec(context.Background(), "DROP DATABASE "+name+" WITH (FORCE)")
		admin.Exec(context.Background(), "DROP ROLE "+name)
	}()
	u, _ := url.Parse(testkit.URL(name))
	u.User = url.UserPassword(name, "x")
	t.Setenv("WARDREEVE_DEV", "true")
	t.Setenv("WARDREEVE_PUBLIC_URL", "http://localhost:8080")
	t.Setenv("WARDREEVE_MASTER_KEYS", strings.TrimSpace(i.must("genkey")))
	t.Setenv("WARDREEVE_OWNER_DATABASE_URL", testkit.URL(name))
	t.Setenv("WARDREEVE_DATABASE_URL", u.String())
	i.must("migrate")
	var may bool
	if err := admin.QueryRow(t.Context(), "SELECT pg_has_role($1, 'wardreeve_runtime', 'MEMBER')", name).Scan(&may); err != nil || !may {
		t.Error("the login of the server got no rights: ", err)
	}
}
