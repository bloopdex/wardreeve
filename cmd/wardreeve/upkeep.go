package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/bloopdex/wardreeve/internal/ops"
	"github.com/bloopdex/wardreeve/internal/secret"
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

// about is the line in front of an encrypted backup, which can be read without a key.
type about struct {
	At      time.Time `json:"at"`
	Version string    `json:"version"`
	Schema  int       `json:"schema"`
	Tenants int       `json:"tenants"`
}

func (a about) String() string {
	return fmt.Sprintf("Backup of %s by wardreeve %s: %d tenants, tables of version %d", a.At.Format(time.RFC3339), a.Version, a.Tenants, a.Schema)
}

func backup(ctx context.Context, args []string) error {
	var size int64
	var keep int
	var plain, check, seal, unseal bool
	rest, err := parse(args, 0, 1, func(f *flag.FlagSet) {
		f.Int64Var(&size, "record", 0, "")
		f.IntVar(&keep, "keep", 0, "")
		f.BoolVar(&plain, "plain", false, "")
		f.BoolVar(&check, "check", false, "")
		f.BoolVar(&seal, "seal", false, "")
		f.BoolVar(&unseal, "open", false, "")
	})
	ways := 0
	for _, x := range []bool{size != 0, seal, unseal, len(rest) == 1} {
		if x {
			ways++
		}
	}
	if err != nil || ways != 1 || size < 0 || keep < 0 || (keep > 0 || check || plain && !unseal) && len(rest) == 0 || check && keep > 0 {
		return errUsage
	}
	c, err := config()
	if err != nil {
		return err
	}
	box, err := secret.NewBox(c.MasterKeys...)
	if err != nil {
		return err
	}
	switch {
	case check:
		f, err := os.Open(rest[0])
		if err != nil {
			return err
		}
		defer f.Close()
		what, err := inspect(ctx, box, f, plain)
		if err != nil {
			return err
		}
		// Once more with all rows: a dump that was cut off, and then encrypted or not, has a good beginning.
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return err
		}
		_, r, err := contents(box, f, plain)
		if err != nil {
			return err
		}
		all, err := pg(ctx, "pg_restore", "", "--file=-")
		if err != nil {
			return err
		}
		if all.Stdin = r; all.Run() != nil {
			return errors.New("the file ends too early or is damaged: not everything in it can be read")
		}
		fmt.Printf("%s. The file is complete.\n", what.about)
		return nil
	case unseal: // for pg_restore on another machine
		_, r, err := contents(box, os.Stdin, plain)
		if err != nil {
			return err
		}
		_, err = io.Copy(os.Stdout, r)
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
	line := about{At: time.Now().UTC().Truncate(time.Second), Version: versionText(), Tenants: len(ts)}
	if err := a.DB.Pool.QueryRow(ctx, `SELECT max(version) FROM schema_migrations`).Scan(&line.Schema); err != nil {
		return err
	}
	switch {
	case seal: // a dump that PostgreSQL's machine made comes in, the encrypted file goes out; --record follows if all went well
		return sealed(box, line, os.Stdout, os.Stdin)
	case len(rest) == 1:
		file, dir := rest[0], ""
		if s, err := os.Stat(file); err == nil && s.IsDir() {
			dir = file
			file = filepath.Join(dir, "wardreeve-"+line.At.Format("20060102T150405Z")+".backup")
		} else if keep > 0 {
			return errors.New("--keep needs a directory, where the command gives the files their names")
		}
		if plain {
			box = nil
		}
		if size, err = dump(ctx, c, box, line, file); err != nil {
			return err
		}
		if keep > 0 {
			if err := tidy(dir, keep); err != nil {
				return err
			}
		}
	}
	for _, t := range ts {
		if err := ops.Mark(ctx, a.DB, t.ID, "backup", map[string]any{"Bytes": size}); err != nil {
			return err
		}
	}
	if plain {
		fmt.Fprintf(os.Stderr, "Backup of %d tenants, %d bytes, NOT encrypted: it shows people's names and addresses and the hashes of their passwords to everybody who gets it.\n", len(ts), size)
	} else if len(rest) == 1 {
		fmt.Fprintf(os.Stderr, "Backup of %d tenants, %d bytes. It cannot be read without the master key: keep that in another place.\n", len(ts), size)
	} else {
		fmt.Fprintf(os.Stderr, "Noted: a backup of %d bytes.\n", size)
	}
	return nil
}

func sealed(box *secret.Box, line about, w io.Writer, r io.Reader) error {
	b := bufio.NewReader(r)
	if head, _ := b.Peek(5); string(head) != "PGDMP" {
		return errors.New("what came in is not a dump of pg_dump --format=custom")
	}
	raw, _ := json.Marshal(line)
	out, err := box.SealFile(w, string(raw))
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, b); err != nil {
		return err
	}
	return out.Close()
}

// ours are the names that backup gives itself. tidy deletes nothing else.
var ours = regexp.MustCompile(`^wardreeve-\d{8}T\d{6}Z\.backup$`)

// tidy keeps the newest backups in a directory.
func tidy(dir string, keep int) error {
	all, err := os.ReadDir(dir) // sorted by name, which is by time
	if err != nil {
		return err
	}
	all = slices.DeleteFunc(all, func(e os.DirEntry) bool { return !ours.MatchString(e.Name()) || !e.Type().IsRegular() })
	for _, e := range all[:max(0, len(all)-keep)] {
		if err := os.Remove(filepath.Join(dir, e.Name())); err != nil {
			return err
		}
	}
	return nil
}

// dump writes file completely or not at all. Without a box it is not encrypted.
func dump(ctx context.Context, c server.Config, box *secret.Box, line about, file string) (int64, error) {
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
	f, err := os.OpenFile(part, os.O_CREATE|os.O_TRUNC|os.O_RDWR, 0o600)
	if err != nil {
		return 0, err
	}
	defer os.Remove(part)
	defer f.Close()
	if box == nil {
		run.Stdout = f
		err = run.Run()
	} else {
		var out io.ReadCloser
		if out, err = run.StdoutPipe(); err != nil {
			return 0, err
		}
		if err = run.Start(); err != nil {
			return 0, err
		}
		wrote := sealed(box, line, f, out)
		if wrote != nil {
			io.Copy(io.Discard, out) // or pg_dump never ends
		}
		err = errors.Join(run.Wait(), wrote)
	}
	if err != nil {
		return 0, fmt.Errorf("pg_dump: %w", err)
	}
	if err := f.Sync(); err != nil {
		return 0, err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return 0, err
	}
	if _, err := inspect(ctx, box, f, box == nil); err != nil {
		return 0, err
	}
	s, err := f.Stat()
	if err != nil {
		return 0, err
	}
	if err := f.Close(); err != nil {
		return 0, err
	}
	return s.Size(), os.Rename(part, file)
}

type inspected struct {
	about string
	sql   string // the statements that make tables and give rights
}

// contents opens a backup. One that is not encrypted may come from anybody who can write where the backups are, and restoring
// runs what is in it as the owner of the database: that has to be asked for.
func contents(box *secret.Box, f io.Reader, plain bool) (string, io.Reader, error) {
	b := bufio.NewReader(f)
	if head, _ := b.Peek(5); string(head) == "PGDMP" {
		if !plain {
			return "", nil, errors.New("this file is not encrypted, so nothing shows who made it. If you know that it is yours, say --plain")
		}
		return "A dump that is not encrypted", b, nil
	}
	if box == nil {
		return "", nil, secret.ErrNotSealed
	}
	line, r, err := box.OpenFile(b)
	if errors.Is(err, secret.ErrNotSealed) {
		return "", nil, errors.New("this is neither a backup of wardreeve nor a dump of pg_dump --format=custom")
	} else if err != nil {
		return "", nil, err
	}
	var a about
	if err := json.Unmarshal([]byte(line), &a); err != nil {
		return "", nil, err
	}
	return a.String(), r, nil
}

// inspect reads a backup to its end, which proves that it is whole and unchanged if it is encrypted, and its table of contents.
func inspect(ctx context.Context, box *secret.Box, f io.Reader, plain bool) (out inspected, err error) {
	about, r, err := contents(box, f, plain)
	if err != nil {
		return out, err
	}
	var sql bytes.Buffer
	run, err := pg(ctx, "pg_restore", "", "--schema-only", "--file=-")
	if err != nil {
		return out, err
	}
	run.Stdin, run.Stdout = r, &sql
	ran := run.Run()
	if _, err := io.Copy(io.Discard, r); err != nil { // the rest, which pg_restore did not need
		return out, err
	}
	if ran != nil {
		return out, fmt.Errorf("the backup cannot be read back: %w", ran)
	}
	if !strings.Contains(sql.String(), "schema_migrations") {
		return out, errors.New("this is not a backup of Wardreeve")
	}
	return inspected{about, sql.String()}, nil
}

func restore(ctx context.Context, args []string) error {
	lost, plain := true, false
	rest, err := parse(args, 1, 1, func(f *flag.FlagSet) {
		f.BoolFunc("nothing-lost", "", func(string) error { lost = false; return nil })
		f.BoolVar(&plain, "plain", false, "")
	})
	if err != nil {
		return err
	}
	c, err := config()
	if err != nil {
		return err
	}
	box, err := secret.NewBox(c.MasterKeys...)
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
	f, err := os.Open(rest[0])
	if err != nil {
		return err
	}
	defer f.Close()
	what, err := inspect(ctx, box, f, plain)
	if err != nil {
		return fmt.Errorf("%s: %w. Nothing was changed", rest[0], err)
	}
	fmt.Println(what.about)
	// Roles belong to the whole server and are in no dump. Upgraded tables still name the role of the old product name.
	for _, role := range []string{"wardreeve_runtime", "aegis_runtime"} {
		if !strings.Contains(what.sql, "TO "+role+";") {
			continue
		}
		if err := db.EnsureRole(ctx, conn, role); err != nil {
			return err
		}
	}
	run, err := pg(ctx, "pg_restore", at, "--exit-on-error", "--single-transaction", "--no-owner", "--no-password")
	if err != nil {
		return err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	if _, run.Stdin, err = contents(box, f, plain); err != nil {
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
	if err := afterRestore(ctx, lost); err != nil {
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
