package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"maps"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"slices"
	"strings"

	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/bloopdex/wardreeve/internal/ops"
	"github.com/bloopdex/wardreeve/internal/server"
	"github.com/bloopdex/wardreeve/internal/tenant"
	"github.com/jackc/pgx/v5"
)

func migrate(ctx context.Context, args []string) error {
	rest, err := parse(args, 0, 1, nil)
	if err != nil || len(rest) == 1 && rest[0] != "status" {
		return errUsage
	}
	c, err := config()
	if err != nil {
		return err
	}
	if len(rest) == 0 {
		return bringUp(ctx, c)
	}
	at := c.OwnerURL
	if at == "" {
		at = c.DatabaseURL
	}
	have, want, err := db.Version(ctx, at)
	if err != nil {
		return err
	}
	fmt.Printf("Tables: version %d. This program: version %d.\n", have, want)
	if have != want {
		return errNo
	}
	return nil
}

// pg prepares one of PostgreSQL's own programs. The password goes through the environment, which other
// users of the machine cannot read, unlike arguments.
func pg(ctx context.Context, name, at string, args ...string) (*exec.Cmd, error) {
	path, err := exec.LookPath(name)
	if err != nil {
		return nil, fmt.Errorf("%s is not installed here. Run it where PostgreSQL is; see the operations guide", name)
	}
	c := exec.CommandContext(ctx, path, args...)
	c.Stderr = os.Stderr
	if at != "" {
		u, err := url.Parse(at)
		if err != nil || u.User == nil {
			return nil, errors.New("WARDREEVE_OWNER_DATABASE_URL: must look like postgres://user:password@host/database")
		}
		if password, ok := u.User.Password(); ok {
			c.Env = append(os.Environ(), "PGPASSWORD="+password)
		}
		u.User = url.User(u.User.Username())
		c.Args = append(c.Args, "--dbname="+u.String())
	}
	return c, nil
}

func backup(ctx context.Context, args []string) error {
	var size int64
	rest, err := parse(args, 0, 1, func(f *flag.FlagSet) { f.Int64Var(&size, "record", 0, "") })
	if err != nil || (len(rest) == 1) == (size != 0) || size < 0 {
		return errUsage
	}
	c, err := config()
	if err != nil {
		return err
	}
	if size == 0 {
		if size, err = dump(ctx, c, rest[0]); err != nil {
			return err
		}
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
		if err := ops.Mark(ctx, a.DB, t.ID, "backup", map[string]any{"Bytes": size}); err != nil {
			return err
		}
	}
	fmt.Printf("Backup of %d tenants, %d bytes. It cannot be read without the master key: keep that in another place.\n", len(ts), size)
	return nil
}

// dump writes file completely or not at all.
func dump(ctx context.Context, c server.Config, file string) (int64, error) {
	at, err := ownerURL(c)
	if err != nil {
		return 0, err
	}
	if _, err := os.Lstat(file); err == nil {
		return 0, fmt.Errorf("%s exists already", file)
	}
	conn, err := pgx.Connect(ctx, at)
	if err != nil {
		return 0, fmt.Errorf("connect as owner: %w", err)
	}
	var name string
	var may bool
	err = conn.QueryRow(ctx, `SELECT rolname, rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user`).Scan(&name, &may)
	conn.Close(ctx)
	if err != nil {
		return 0, err
	}
	if !may {
		// The tables separate tenants even for their owner, so pg_dump would stop at the first one.
		return 0, fmt.Errorf("the role %s cannot read all tenants. Run as an administrator of the database: ALTER ROLE %s BYPASSRLS", name, pgx.Identifier{name}.Sanitize())
	}
	run, err := pg(ctx, "pg_dump", at, "--format=custom", "--no-password")
	if err != nil {
		return 0, err
	}
	part := file + ".part"
	f, err := os.OpenFile(part, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return 0, err
	}
	defer os.Remove(part)
	defer f.Close()
	run.Stdout = f
	if err := run.Run(); err != nil {
		return 0, fmt.Errorf("pg_dump: %w", err)
	}
	if err := errors.Join(f.Sync(), f.Close()); err != nil {
		return 0, err
	}
	if _, err := contents(ctx, part); err != nil {
		return 0, err
	}
	s, err := os.Stat(part)
	if err != nil {
		return 0, err
	}
	return s.Size(), os.Rename(part, file)
}

// contents returns the statements in a dump that make tables and give rights. It reads the whole table of contents.
func contents(ctx context.Context, file string) (string, error) {
	var out bytes.Buffer
	run, err := pg(ctx, "pg_restore", "", "--schema-only", "--file=-", file)
	if err != nil {
		return "", err
	}
	run.Stdout = &out
	if err := run.Run(); err != nil {
		return "", fmt.Errorf("%s cannot be read back: %w", file, err)
	}
	if !strings.Contains(out.String(), "schema_migrations") {
		return "", fmt.Errorf("%s is not a backup of Wardreeve", file)
	}
	return out.String(), nil
}

func restore(ctx context.Context, args []string) error {
	rest, err := parse(args, 1, 1, nil)
	if err != nil {
		return err
	}
	c, err := config()
	if err != nil {
		return err
	}
	at, err := ownerURL(c)
	if err != nil {
		return err
	}
	conn, err := pgx.Connect(ctx, at)
	if err != nil {
		return fmt.Errorf("connect as owner: %w", err)
	}
	defer conn.Close(ctx)
	var tables int
	if err := conn.QueryRow(ctx, `SELECT count(*) FROM pg_class WHERE relnamespace = 'public'::regnamespace`).Scan(&tables); err != nil {
		return err
	}
	if tables > 0 {
		return errors.New("the database is not empty. Nothing was changed; restore into a new one")
	}
	sql, err := contents(ctx, rest[0])
	if err != nil {
		return err
	}
	// Roles belong to the whole server and are in no dump. Upgraded tables still name the role of the old product name.
	for _, role := range []string{"wardreeve_runtime", "aegis_runtime"} {
		if !strings.Contains(sql, "TO "+role+";") {
			continue
		}
		if err := db.EnsureRole(ctx, conn, role); err != nil {
			return err
		}
	}
	run, err := pg(ctx, "pg_restore", at, "--exit-on-error", "--single-transaction", "--no-owner", "--no-password", rest[0])
	if err != nil {
		return err
	}
	if err := run.Run(); err != nil {
		return fmt.Errorf("pg_restore: %w; nothing was restored", err)
	}
	if _, err := conn.Exec(ctx, "ANALYZE"); err != nil { // without statistics every request can take seconds
		return err
	}
	if err := bringUp(ctx, c); err != nil {
		return err
	}
	if err := restored(ctx, nil); err != nil {
		return fmt.Errorf("%w. The data is back, but tokens from before the backup still work: run wardreeve restored before any server starts", err)
	}
	return nil
}

// diagnostics is for a report of a problem. It names settings, never their values.
func diagnostics(ctx context.Context, args []string) error {
	if _, err := parse(args, 0, 0, nil); err != nil {
		return err
	}
	fmt.Printf("wardreeve %s, %s, %s/%s\n\nSettings that are given:\n", versionText(), runtime.Version(), runtime.GOOS, runtime.GOARCH)
	for _, kv := range slices.Sorted(slices.Values(os.Environ())) {
		if k, v, _ := strings.Cut(kv, "="); strings.HasPrefix(k, "WARDREEVE_") && v != "" {
			fmt.Println(" ", k)
		}
	}
	fmt.Println("\nwardreeve doctor:")
	err := doctor(ctx, nil)
	if err != nil && !errors.Is(err, errNo) {
		fmt.Println("FAIL", err)
		err = errNo
	}
	fmt.Println("\nNo setting's value is above, but names of tenants and of the database's machine can be. Read it before you share it.")
	return err
}

var shells = map[string]string{
	"bash": `_wardreeve() {
  # no mapfile: macOS has bash 3.2
  COMPREPLY=($(compgen -W "$(wardreeve completion words "${COMP_WORDS[@]:1:COMP_CWORD}" 2>/dev/null)" -- "${COMP_WORDS[COMP_CWORD]}"))
}
complete -o default -F _wardreeve wardreeve
`,
	"zsh": `#compdef wardreeve
_wardreeve() {
  local -a found
  found=(${(f)"$(wardreeve completion words "${(@)words[2,CURRENT]}" 2>/dev/null)"})
  (( $#found )) && compadd -a found || _files
}
compdef _wardreeve wardreeve
`,
	"fish": `complete -c wardreeve -a '(wardreeve completion words (commandline -opc)[2..] (commandline -ct) 2>/dev/null)'
`,
	"powershell": `Register-ArgumentCompleter -Native -CommandName wardreeve -ScriptBlock {
  param($word, $ast, $position)
  $words = @($ast.CommandElements | Select-Object -Skip 1 | ForEach-Object { "$_" })
  if ($word -eq '') { $words += '--' }
  wardreeve completion words @words 2>$null | Where-Object { $_ -like "$word*" } | ForEach-Object { [System.Management.Automation.CompletionResult]::new($_) }
}
`,
}

func completion(_ context.Context, args []string) error {
	if len(args) > 0 && args[0] == "words" { // what the scripts call
		for _, w := range complete(args[1:]) {
			fmt.Println(w)
		}
		return nil
	}
	a, err := parse(args, 1, 1, nil)
	if err != nil || shells[a[0]] == "" {
		return errUsage
	}
	fmt.Print(shells[a[0]])
	return nil
}

var (
	optionWords = regexp.MustCompile(`--[a-z-]+`)
	firstWord   = regexp.MustCompile(`^[a-z]+(\|[a-z]+)*`)
)

// complete returns what can stand where the last word is, from the table of commands.
func complete(words []string) []string {
	if len(words) < 2 {
		return slices.Sorted(maps.Keys(commands))
	}
	var out []string
	for part := range strings.SplitSeq(commands[words[0]].args, " | ") {
		first := strings.Split(firstWord.FindString(part), "|")
		if len(words) == 2 && first[0] != "" {
			out = append(out, first...)
		}
		if first[0] == "" || slices.Contains(first, words[1]) {
			out = append(out, optionWords.FindAllString(part, -1)...)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}
