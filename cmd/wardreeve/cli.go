package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/bloopdex/wardreeve/client"
	"github.com/bloopdex/wardreeve/internal/authz"
	"github.com/bloopdex/wardreeve/internal/ops"
)

// account is what login keeps, in a file that only its owner can read.
type account struct {
	Address string    `json:"address"`
	Access  string    `json:"access_token"`
	Expires time.Time `json:"expires"`
	Refresh string    `json:"refresh_token"`
}

func accountFile() (string, error) {
	dir, err := os.UserConfigDir()
	return filepath.Join(dir, "wardreeve", "account.json"), err
}

func loadAccount() (a account, err error) {
	f, err := accountFile()
	if err != nil {
		return a, err
	}
	raw, err := os.ReadFile(f)
	if errors.Is(err, os.ErrNotExist) {
		return a, errors.New("not signed in; use wardreeve login ADDRESS, or set WARDREEVE_ISSUER and WARDREEVE_API_TOKEN")
	} else if err != nil {
		return a, err
	}
	return a, json.Unmarshal(raw, &a)
}

func (a account) save() error {
	f, err := accountFile()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(f), 0o700); err != nil {
		return err
	}
	raw, _ := json.Marshal(a)
	if err := os.WriteFile(f+".new", raw, 0o600); err != nil {
		return err
	}
	return os.Rename(f+".new", f)
}

// locked runs fn while no other wardreeve on this machine does. A refresh token works once: two
// commands that used the same one would look like a theft and end the login.
func locked(ctx context.Context, fn func() error) error {
	f, err := accountFile()
	if err != nil {
		return err
	}
	f += ".lock"
	for began := time.Now(); ; {
		l, err := os.OpenFile(f, os.O_CREATE|os.O_EXCL, 0o600)
		if err == nil {
			l.Close()
			defer os.Remove(f)
			return fn()
		}
		if s, e := os.Stat(f); e == nil && time.Since(s.ModTime()) > 30*time.Second {
			os.Remove(f) // left behind by one that was killed
		} else if !errors.Is(err, os.ErrExist) && (!errors.Is(err, os.ErrPermission) || time.Since(began) > 5*time.Second) {
			return err // Windows refuses for a moment what is just being deleted; a folder that may not be written to, for good
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
}

func public(address string) (*client.Client, error) {
	return client.New(address, client.Options{ClientID: ops.CLIClient, Source: func(context.Context) (string, error) { return "", errors.New("not signed in") }})
}

// signedIn returns a client for the present account.
func signedIn() (*client.Client, error) {
	if at, token := os.Getenv("WARDREEVE_ISSUER"), os.Getenv("WARDREEVE_API_TOKEN"); at != "" && token != "" {
		return client.New(at, client.Options{APIToken: token})
	}
	a, err := loadAccount()
	if err != nil {
		return nil, err
	}
	oauth, err := public(a.Address)
	if err != nil {
		return nil, err
	}
	return client.New(a.Address, client.Options{Source: func(ctx context.Context) (token string, err error) {
		if time.Now().Before(a.Expires) {
			return a.Access, nil
		}
		err = locked(ctx, func() (err error) {
			if a, err = loadAccount(); err != nil || time.Now().Before(a.Expires) { // someone else was faster
				return err
			}
			t, err := oauth.Grant(ctx, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {a.Refresh}})
			if err != nil {
				return fmt.Errorf("%w; use wardreeve login again", err)
			}
			a.take(t)
			return a.save()
		})
		return a.Access, err
	}})
}

func (a *account) take(t client.Tokens) {
	a.Access, a.Refresh, a.Expires = t.AccessToken, t.RefreshToken, time.Now().Add(time.Duration(t.ExpiresIn)*time.Second-20*time.Second)
}

func login(ctx context.Context, args []string) error {
	rest, err := parse(args, 1, 1, nil)
	if err != nil {
		return err
	}
	a := account{Address: strings.TrimRight(rest[0], "/")}
	c, err := public(a.Address)
	if err != nil {
		return err
	}
	d, err := c.Device(ctx, "openid offline_access admin")
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "Open %s\nand check that it shows the code %s\nWaiting ...\n", d.VerificationURIComplete, d.UserCode)
	t, err := c.WaitForDevice(ctx, d)
	if err != nil {
		return err
	}
	a.take(t)
	if err := a.save(); err != nil {
		return err
	}
	return whoami(ctx, nil)
}

func logout(ctx context.Context, args []string) error {
	if _, err := parse(args, 0, 0, nil); err != nil {
		return err
	}
	a, err := loadAccount()
	if err != nil {
		return err
	}
	f, _ := accountFile()
	if c, err := public(a.Address); err == nil {
		if err := c.Revoke(ctx, a.Refresh); err != nil {
			fmt.Fprintln(os.Stderr, "wardreeve: the server did not hear of it:", err)
		}
	}
	return os.Remove(f)
}

func whoami(ctx context.Context, args []string) error {
	if _, err := parse(args, 0, 0, nil); err != nil {
		return err
	}
	c, err := signedIn()
	if err != nil {
		return err
	}
	var me struct {
		User struct{ Username, ID string } `json:"user"`
	}
	if _, err := c.Do(ctx, http.MethodGet, "/api/v1/me", nil, &me); err != nil {
		return err
	}
	fmt.Println(me.User.Username, me.User.ID)
	return nil
}

func callAPI(ctx context.Context, args []string) error {
	rest, err := parse(args, 2, 3, nil)
	if err != nil {
		return err
	}
	var in any
	if len(rest) == 3 {
		raw := []byte(rest[2])
		if rest[2] == "-" {
			raw, err = io.ReadAll(os.Stdin)
		} else if f, ok := strings.CutPrefix(rest[2], "@"); ok {
			raw, err = os.ReadFile(f)
		}
		if err != nil {
			return err
		}
		if !json.Valid(raw) {
			return errors.New("the body is not JSON")
		}
		in = json.RawMessage(raw)
	}
	path := rest[1]
	if !strings.HasPrefix(path, "/") {
		path = "/api/v1/" + path
	}
	c, err := signedIn()
	if err != nil {
		return err
	}
	var out json.RawMessage
	if _, err := c.Do(ctx, strings.ToUpper(rest[0]), path, in, &out); err != nil {
		if e := new(client.Error); errors.As(err, &e) && len(e.Findings) > 0 {
			show(e.Findings)
		}
		return err
	}
	if len(out) == 0 {
		return nil
	}
	return show(out)
}

func check(ctx context.Context, args []string) error {
	var explain bool
	var values, attributes string
	rest, err := parse(args, 3, 3, func(f *flag.FlagSet) {
		f.BoolVar(&explain, "explain", false, "")
		f.StringVar(&values, "context", "{}", "")
		f.StringVar(&attributes, "attributes", "{}", "")
	})
	if err != nil {
		return err
	}
	typ, id, ok := strings.Cut(rest[2], ":")
	q := client.Question{Action: rest[1], Resource: client.Resource{Type: typ, ID: id}, Explain: explain}
	if !ok || json.Unmarshal([]byte(values), &q.Context) != nil || json.Unmarshal([]byte(attributes), &q.Resource.Attributes) != nil {
		return errUsage
	}
	r, err := connect(false)
	if err != nil {
		return err
	}
	if q.Principal, err = r.user(ctx, rest[0]); err != nil {
		return err
	}
	d, err := r.Check(ctx, q)
	if err != nil {
		return err
	}
	if err := show(d); err != nil {
		return err
	}
	if !d.Allowed {
		return errNo
	}
	return nil
}

func relations(ctx context.Context, args []string) error {
	rest, err := parse(args, 3, -1, nil)
	if err != nil || rest[0] != "add" && rest[0] != "remove" {
		return errUsage
	}
	var ts []authz.Tuple
	for _, s := range rest[2:] {
		t, err := authz.ParseTuple(s)
		if err != nil {
			return err
		}
		ts = append(ts, t)
	}
	r, err := connect(false)
	if err != nil {
		return err
	}
	for i := range ts {
		if s := &ts[i].Subject; s.Type == "user" && s.ID != "*" {
			if s.ID, err = r.user(ctx, s.ID); err != nil {
				return err
			}
		}
	}
	rev, err := r.Do(ctx, http.MethodPost, "/api/v1/applications/"+url.PathEscape(rest[1])+"/relations", map[string]any{rest[0]: ts}, nil)
	if err == nil {
		fmt.Println(rev)
	}
	return err
}

// The files of a version. They belong into version control.
const (
	modelFile     = "model.json"
	policyFile    = "policies.cedar"
	scenariosFile = "scenarios.json"
)

type policyFiles struct {
	Model     json.RawMessage `json:"model"`
	Policies  string          `json:"policies"`
	Scenarios json.RawMessage `json:"scenarios,omitempty"`
	Note      string          `json:"note,omitempty"`
}

func readPolicy(dir string) (p policyFiles, err error) {
	if p.Model, err = os.ReadFile(filepath.Join(dir, modelFile)); err != nil {
		return p, err
	}
	raw, err := os.ReadFile(filepath.Join(dir, policyFile))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return p, err
	}
	p.Policies = string(raw)
	if p.Scenarios, err = os.ReadFile(filepath.Join(dir, scenariosFile)); errors.Is(err, os.ErrNotExist) {
		p.Scenarios, err = json.RawMessage(`{"tests":[]}`), nil
	}
	return p, err
}

func policy(ctx context.Context, args []string) error {
	if len(args) == 6 && args[0] == "simulate" {
		return simulatePolicy(ctx, args[1], args[2], args[3], args[4], args[5])
	}
	var submit, activate bool
	var note string
	rest, err := parse(args, 3, 4, func(f *flag.FlagSet) {
		f.BoolVar(&submit, "submit", false, "")
		f.BoolVar(&activate, "activate", false, "")
		f.StringVar(&note, "note", "", "")
	})
	if err != nil {
		return err
	}
	switch {
	case (rest[0] == "test" || rest[0] == "validate") && len(rest) == 3:
		return testPolicy(rest[1], rest[2])
	case rest[0] == "push" && len(rest) == 3, rest[0] == "pull":
	default:
		return errUsage
	}
	c, err := signedIn()
	if err != nil {
		return err
	}
	base := "/api/v1/applications/" + url.PathEscape(rest[1])
	var v struct {
		Version int `json:"version"`
		policyFiles
	}
	if rest[0] == "pull" {
		var n int
		if len(rest) == 4 {
			if n, err = strconv.Atoi(rest[3]); err != nil {
				return errUsage
			}
		} else {
			var app struct {
				Active *int `json:"active_version"`
			}
			if _, err := c.Do(ctx, http.MethodGet, base, nil, &app); err != nil {
				return err
			}
			if app.Active == nil {
				return errors.New("the application has no active version; name one")
			}
			n = *app.Active
		}
		if _, err := c.Do(ctx, http.MethodGet, base+"/versions/"+strconv.Itoa(n), nil, &v); err != nil {
			return err
		}
		return writePolicy(rest[2], v.policyFiles)
	}
	p, err := readPolicy(rest[2])
	if err != nil {
		return err
	}
	p.Note = note
	if _, err := c.Do(ctx, http.MethodPost, base+"/versions", p, &v); err != nil {
		return err
	}
	fmt.Println("Version", v.Version)
	at := base + "/versions/" + strconv.Itoa(v.Version)
	for _, step := range []struct {
		do   bool
		name string
	}{{submit || activate, "submit"}, {activate, "activate"}} {
		if !step.do {
			continue
		}
		if _, err := c.Do(ctx, http.MethodPost, at+"/"+step.name, nil, nil); err != nil {
			if e := new(client.Error); errors.As(err, &e) && len(e.Findings) > 0 {
				show(e.Findings)
			}
			return err
		}
		fmt.Println("Done:", step.name)
	}
	return nil
}

func writePolicy(dir string, p policyFiles) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	for name, v := range map[string]json.RawMessage{modelFile: p.Model, scenariosFile: p.Scenarios} {
		var x any
		if len(v) == 0 || json.Unmarshal(v, &x) != nil {
			continue
		}
		raw, _ := json.MarshalIndent(x, "", "  ")
		if err := os.WriteFile(filepath.Join(dir, name), append(raw, '\n'), 0o644); err != nil {
			return err
		}
	}
	return os.WriteFile(filepath.Join(dir, policyFile), []byte(p.Policies), 0o644)
}

// testPolicy compiles the files and runs their scenarios here, with the engine of the server.
func testPolicy(app, dir string) error {
	p, err := readPolicy(dir)
	if err != nil {
		return err
	}
	set, outcomes, problems := authz.Inspect(app, 0, p.Model, p.Policies, p.Scenarios)
	failed := len(problems) > 0
	for _, x := range problems {
		fmt.Println("PROBLEM", x)
	}
	for _, o := range outcomes {
		if o.Passed {
			fmt.Println("ok     ", o.Name)
		} else {
			failed = true
			fmt.Printf("FAIL    %s: %+v\n", o.Name, o)
		}
	}
	if set != nil {
		for _, x := range set.Hints(outcomes) {
			fmt.Println("NOTE   ", strings.TrimSpace(x.Policy+" "+x.Error()))
		}
		for _, x := range set.Policies() {
			if x.Everybody {
				fmt.Printf("NOTE    %s lets in everybody who meets its conditions, related to the object or not. For people who have access anyway, begin the condition with context.sys.granted\n", x.ID)
			}
		}
	}
	if failed {
		return errNo
	}
	return nil
}
