package oauth

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"testing"

	"github.com/bloopdex/wardreeve/internal/authz"
	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/bloopdex/wardreeve/internal/directory"
	"github.com/bloopdex/wardreeve/internal/session"
	"github.com/google/uuid"
)

// Long random lives of sign-ins and what applications got from them. Beside the program runs the simplest description
// of the rules that is right; after each step every token, also those of long ago, counts exactly if the description says so.
func TestTokensFollowTheRules(t *testing.T) {
	type person struct {
		user      directory.User
		suspended bool
	}
	type visit struct { // a session
		who    *person
		id     uuid.UUID
		cookie string
		over   bool
		quiet  bool // over because of the time; agents hear of it from a job
	}
	type app struct {
		c    Client
		auth []string
		off  bool
	}
	type grant struct {
		visit         *visit
		app           *app
		offline, gone bool
		quiet         bool // gone with its client; agents believe its tokens until they run out
	}
	type token struct {
		grant      *grant
		kind, text string // code, access, refresh
		spent      bool   // used or taken back
		by         *app   // who got it: after an exchange not the application of the grant
	}
	f := setup(t)
	other := directory.User{}
	f.do(func(tx *db.Tx) (err error) {
		other, err = f.Authn.Dir.CreateUser(f.ctx, tx, directory.User{Username: "ben", Name: "Ben"})
		return err
	})
	scopes := []string{"openid", "profile", "offline_access", "orders.read"}
	opaque, opaqueSecret := f.add(Settings{Name: "Opaque", RedirectURIs: []string{"https://shop.test/cb"}, Scopes: scopes, Trusted: true, Grants: []string{grantCode, grantRefresh}, OpaqueTokens: true})
	back, backSecret := f.add(Settings{Name: "Back", Scopes: []string{"orders.read"}, Grants: []string{grantExchange}})
	people := []*person{{user: f.user}, {user: other}}
	apps := []*app{{c: f.client, auth: f.auth()}, {c: opaque, auth: basic(opaque.ID, opaqueSecret)}}
	service := &app{c: back, auth: basic(back.ID, backSecret)}
	answers := map[bool]int{}
	// An agent that follows, and one that starts just now. What they do not doubt they answer for without the server.
	agent := func(r *authz.Replica, after string) {
		t.Helper()
		if err := f.DB.Consistent(f.ctx, f.site.Tenant.ID, func(tx *db.Tx) error {
			a, err := authz.GetApp(f.ctx, tx, f.app.ID)
			if err != nil {
				return err
			}
			b, err := authz.MakeBundle(f.ctx, tx, a, after, true)
			if err != nil {
				return err
			}
			raw, err := json.Marshal(b)
			if err == nil {
				err = r.Apply(raw)
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	follows := &authz.Replica{}
	agent(follows, "")
	steps := 250
	if testing.Short() {
		steps = 60
	}
	for seed := range uint64(3) {
		rng := rand.New(rand.NewPCG(seed, 17))
		var visits []*visit
		var grants []*grant
		var all []*token
		lives := func(g *grant) bool {
			return !g.gone && !g.app.off && !g.visit.who.suspended && (g.offline || !g.visit.over)
		}
		ends := func(hit func(*grant) bool) {
			for _, g := range grants {
				g.gone = g.gone || hit(g)
			}
		}
		keeps := func(r reply, g *grant, by *app) {
			for kind, field := range map[string]string{"access": "access_token", "refresh": "refresh_token"} {
				if s := str(r.J, field); s != "" {
					all = append(all, &token{grant: g, by: by, kind: kind, text: s})
				}
			}
		}
		pick := func(kind string) *token { // mostly young ones
			var of []*token
			for _, x := range all {
				if x.kind == kind {
					of = append(of, x)
				}
			}
			if len(of) == 0 {
				return nil
			}
			return of[len(of)-1-rng.IntN(min(6, len(of)))]
		}
		var done []string
		for i := range steps {
			what, want, got := "", true, true
			who, a := people[rng.IntN(2)], apps[rng.IntN(2)]
			var v *visit
			if len(visits) > 0 {
				v = visits[len(visits)-1-rng.IntN(min(4, len(visits)))]
			}
			step := rng.IntN(70) % 64              // what happens often comes first
			if who.suspended && rng.IntN(2) == 0 { // nobody stays away for long, or nothing would happen
				step = 62
			} else if a.off && rng.IntN(2) == 0 {
				step = 63
			}
			switch {
			case v == nil || step < 6:
				what = "signs in " + who.user.Username
				if who.suspended {
					break
				}
				f.user = who.user
				f.login(1)
				visits = append(visits, &visit{who: who, id: f.sess.ID, cookie: f.cookie})
			case step < 20: // an application sends the person
				offline := rng.IntN(2) == 0
				what, f.cookie = fmt.Sprintf("%s asks, offline %v", a.c.Settings.Name, offline), v.cookie
				scope := "openid orders.read"
				if offline {
					scope += " offline_access"
				}
				code := f.authorize(a.c, "scope", scope, "redirect_uri", "https://shop.test/cb").Q.Get("code")
				if want, got = !a.off && !v.over && !v.who.suspended, code != ""; got {
					g := &grant{visit: v, app: a, offline: offline}
					grants, all = append(grants, g), append(all, &token{grant: g, by: a, kind: "code", text: code})
				}
			case step < 34:
				x := pick("code")
				if x == nil {
					continue
				}
				if rng.IntN(8) > 0 {
					a = x.grant.app
				}
				what = fmt.Sprintf("%s redeems a code of %s, used %v", a.c.Settings.Name, x.grant.app.c.Settings.Name, x.spent)
				want = !a.off && !x.spent && lives(x.grant) && a == x.grant.app
				r := f.post("/oauth/token", vals("grant_type", grantCode, "code", x.text, "redirect_uri", "https://shop.test/cb", "code_verifier", verifier), a.auth...)
				if got = r.Code == 200; !a.off { // one that is switched off is not even heard
					if x.grant.gone = x.grant.gone || x.spent || a != x.grant.app; got {
						keeps(r, x.grant, a)
					}
					x.spent = true
				}
			case step < 48:
				x := pick("refresh")
				if x == nil {
					continue
				}
				if rng.IntN(8) > 0 {
					a = x.grant.app
				}
				what = fmt.Sprintf("%s refreshes for %s, used %v", a.c.Settings.Name, x.grant.app.c.Settings.Name, x.spent)
				want = !a.off && !x.spent && lives(x.grant) && a == x.grant.app
				r := f.post("/oauth/token", vals("grant_type", grantRefresh, "refresh_token", x.text), a.auth...)
				if got = r.Code == 200; !a.off {
					x.grant.gone = x.grant.gone || x.spent || a != x.grant.app
				}
				if got {
					x.spent = true
					keeps(r, x.grant, a)
				}
			case step < 53:
				x := pick("access")
				if x == nil {
					continue
				}
				what, want = "exchange", lives(x.grant) && !x.spent
				r := f.post("/oauth/token", vals("grant_type", grantExchange, "subject_token", x.text, "subject_token_type", tokenTypeAccess), service.auth...)
				if got = r.Code == 200; got {
					keeps(r, x.grant, service)
				}
			case step < 55:
				x := pick([]string{"access", "refresh"}[rng.IntN(2)])
				if x == nil {
					continue
				}
				what, want = fmt.Sprintf("%s gives back a token of %s", a.c.Settings.Name, x.by.c.Settings.Name), !a.off
				if got = f.post("/oauth/revoke", vals("token", x.text), a.auth...).Code == 200; got && a == x.by {
					if x.kind == "refresh" {
						x.grant.gone = true
					} else {
						x.spent = true
					}
				}
			case step < 56:
				what, v.over = "signs out", true
				f.do(func(tx *db.Tx) error { return session.End(f.ctx, tx, "test", v.id) })
				if rng.IntN(3) == 0 { // by somebody who does not know this session
					what = "is thrown out"
					f.do(func(tx *db.Tx) error { return session.Expel(f.ctx, tx, "test", v.id) })
					ends(func(g *grant) bool { return g.visit == v })
				}
			case step < 59: // nobody was there for too long; no job has run
				what, v.quiet, v.over = "runs out", !v.over, true
				f.do(func(tx *db.Tx) error {
					_, err := tx.Exec(f.ctx, `UPDATE sessions SET last_seen_at = now() - interval '2 hours' WHERE tenant_id = $1 AND id = $2`, tx.Tenant, v.id)
					return err
				})
			case step < 60:
				what = "ends everything except one of " + v.who.user.Username
				f.do(func(tx *db.Tx) error {
					return session.EndUser(f.ctx, tx, v.who.user.ID, "test", v.id)
				})
				for _, o := range visits {
					o.over = o.over || o.who == v.who && o != v
				}
				ends(func(g *grant) bool { return g.visit.who == v.who && g.visit != v })
			case step < 61:
				what = "withdraws consent"
				f.do(func(tx *db.Tx) error { return WithdrawConsent(f.ctx, tx, who.user.ID, a.c.ID) })
				ends(func(g *grant) bool { return g.visit.who == who && g.app == a })
			case step < 63:
				who.suspended = !who.suspended
				what = fmt.Sprintf("%s suspended %v", who.user.Username, who.suspended)
				f.do(func(tx *db.Tx) error {
					u, err := directory.GetUser(f.ctx, tx, who.user.ID)
					if u.Status = "active"; who.suspended {
						u.Status = "suspended"
					}
					if err == nil {
						_, err = f.Authn.Dir.UpdateUser(f.ctx, tx, u)
					}
					return err
				})
				if who.suspended { // what ended does not come back with the person
					for _, o := range visits {
						o.over = o.over || o.who == who
					}
					ends(func(g *grant) bool { return g.visit.who == who })
				}
			default:
				a.off = !a.off
				what = fmt.Sprintf("%s off %v", a.c.Settings.Name, a.off)
				f.do(func(tx *db.Tx) error {
					_, _, err := f.SaveClient(f.ctx, tx, a.c.ID, f.app.ID, a.c.Settings, !a.off)
					return err
				})
				if a.off {
					ends(func(g *grant) bool {
						g.quiet = g.quiet || g.app == a && !g.gone
						return g.app == a
					})
				}
			}
			if done = append(done, what); got != want {
				t.Fatalf("seed %d: %v, want %v, after %q", seed, got, want, done)
			}
			agent(follows, follows.Revision)
			starts := follows
			if i%8 == 0 {
				starts = &authz.Replica{}
				agent(starts, "")
			}
			for _, x := range all {
				if x.kind == "code" {
					continue
				}
				if g := x.grant; g.gone && !g.quiet || !g.offline && g.visit.over && !g.visit.quiet {
					if sid := g.visit.id.String(); !follows.Ended(sid) || !starts.Ended(sid) {
						t.Fatalf("seed %d: an agent believes a token of %s: one that follows %v, a new one %v, after %q", seed, x.by.c.Settings.Name, !follows.Ended(sid), !starts.Ended(sid), done)
					}
				}
				look := service // somebody else of the same application, who sees access tokens only
				if x.kind == "refresh" {
					if look = x.grant.app; look.off {
						continue
					}
				}
				if want, got := lives(x.grant) && !x.spent, f.post("/oauth/introspect", vals("token", x.text), look.auth...).J["active"]; got != want {
					t.Fatalf("seed %d: %s token of %s counts %v, want %v, after %q", seed, x.kind, x.by.c.Settings.Name, got, want, done)
				}
				answers[lives(x.grant) && !x.spent]++
			}
		}
		for _, a := range apps { // the next life begins with everybody there
			if a.off {
				a.off = false
				f.do(func(tx *db.Tx) error {
					_, _, err := f.SaveClient(f.ctx, tx, a.c.ID, f.app.ID, a.c.Settings, true)
					return err
				})
			}
		}
		for _, p := range people {
			if p.suspended {
				p.suspended = false
				f.do(func(tx *db.Tx) error {
					u, err := directory.GetUser(f.ctx, tx, p.user.ID)
					if u.Status = "active"; err == nil {
						_, err = f.Authn.Dir.UpdateUser(f.ctx, tx, u)
					}
					return err
				})
			}
		}
		t.Logf("seed %d: %d sessions, %d grants, %d codes and tokens", seed, len(visits), len(grants), len(all))
	}
	t.Logf("%d answers that a token counts, %d that it does not", answers[true], answers[false])
	if answers[true] < 100 || answers[false] < 100 {
		t.Error("the lives show too little")
	}
}
