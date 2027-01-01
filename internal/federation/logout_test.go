package federation

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/bloopdex/wardreeve/internal/authn"
	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/bloopdex/wardreeve/internal/session"
	"github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"
)

func (p *provider) says(typ string, claims map[string]any) string {
	k := p.key
	if p.unsigned {
		k = p.other
	}
	o := (&jose.SignerOptions{})
	if typ != "" {
		o = o.WithType(jose.ContentType(typ))
	}
	s, _ := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: k, KeyID: "1"}}, o)
	b, _ := json.Marshal(claims)
	j, _ := s.Sign(b)
	out, _ := j.CompactSerialize()
	return out
}

// Who signs out at the provider, or is signed out there, is signed out here (OpenID Connect Back-Channel Logout).
// A provider that is switched off no longer vouches for anybody: not for a sign-in that is under way, and, if the
// administrator wants, not for those who are signed in.
func TestSwitchedOff(t *testing.T) {
	f := setup(t)
	p := newProvider(t)
	c := f.save(Connection{Slug: "corp", Kind: "oidc", Name: "Corp", Settings: Settings{Issuer: p.URL, ClientID: "wardreeve"}}, "x")
	p.claims = map[string]any{"preferred_username": "ann", "email": "ann@corp.test"}
	enable := func(on bool) {
		c.Enabled = on
		f.do(func(tx *db.Tx) error { _, err := f.Save(f.ctx, tx, c, nil); return err })
	}
	flow, ann, err := f.signIn(p, "login", uuid.Nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	s, _, _, err := f.Authn.Finish(f.ctx, f.t, flow)
	if err != nil {
		t.Fatal(err)
	}
	if flow, _, err = f.signIn(p, "login", uuid.Nil, nil); err != nil {
		t.Fatal(err)
	}
	enable(false)
	if _, _, _, err := f.Authn.Finish(f.ctx, f.t, flow); err != authn.ErrFlow {
		t.Error("finished through a provider that is off:", err)
	}
	enable(true)
	p.during = func() { enable(false) }
	if _, _, err := f.signIn(p, "login", uuid.Nil, nil); err != authn.ErrFlow {
		t.Error("switched off while it was asked:", err)
	}
	// The same for what has no way through the browser, such as a directory: nobody new arrives, and nobody is connected.
	err = f.DB.InTenant(f.ctx, f.t, func(tx *db.Tx) error {
		_, err := f.resolve(f.ctx, tx, c, Identity{Subject: "new", Username: "new"}, uuid.Nil)
		return err
	})
	if err != authn.ErrFlow {
		t.Error("somebody arrived from a provider that is off:", err)
	}
	open := func() (n int) {
		f.do(func(tx *db.Tx) error {
			l, err := session.List(f.ctx, tx, ann)
			n = len(l)
			return err
		})
		return n
	}
	if open() != 1 {
		t.Error("the session ended without being asked")
	}
	f.do(func(tx *db.Tx) error {
		if _, err := session.EndThrough(f.ctx, tx, c.ID, s.ID); err != nil {
			return err
		}
		n, err := session.EndThrough(f.ctx, tx, c.ID, uuid.Nil)
		if n != 1 {
			t.Errorf("%d sessions ended", n)
		}
		return err
	})
	if open() != 0 {
		t.Error("still signed in")
	}
}

func TestEndedAtTheProvider(t *testing.T) {
	f := setup(t)
	p := newProvider(t)
	f.save(Connection{Slug: "corp", Kind: "oidc", Name: "Corp", Settings: Settings{Issuer: p.URL, ClientID: "wardreeve"}}, "x")
	in := func(sub, sid string) session.Session {
		t.Helper()
		p.claims = map[string]any{"sub": sub, "sid": sid, "preferred_username": sub, "email": sub + "@corp.test"}
		flow, _, err := f.signIn(p, "login", uuid.Nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		sess, _, _, err := f.Authn.Finish(f.ctx, f.t, flow)
		if err != nil {
			t.Fatal(err)
		}
		return sess
	}
	runs := func(s session.Session) (ok bool) {
		f.do(func(tx *db.Tx) error {
			all, err := session.List(f.ctx, tx, s.UserID)
			for _, x := range all {
				ok = ok || x.ID == s.ID
			}
			return err
		})
		return ok
	}
	ann, again, bob := in("ann", "a1"), in("ann", "a2"), in("bob", "b1")
	message := func(change map[string]any) map[string]any {
		m := map[string]any{"iss": p.URL, "aud": "wardreeve", "iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix(), "jti": uuid.NewString(), "events": map[string]any{loggedOut: map[string]any{}}}
		for k, v := range change {
			if m[k] = v; v == nil {
				delete(m, k)
			}
		}
		return m
	}
	tell := func(typ string, m map[string]any) error { return f.Ended(f.ctx, f.t, "corp", p.says(typ, m)) }
	for name, bad := range map[string]map[string]any{
		"another issuer": {"iss": "https://evil.test"}, "another client": {"aud": "other"}, "expired": {"exp": time.Now().Add(-time.Hour).Unix()}, "no end": {"exp": nil}, "two days old, and valid": {"iat": time.Now().Add(-48 * time.Hour).Unix(), "exp": time.Now().Add(time.Hour).Unix()}, "no beginning": {"iat": nil}, "no event": {"events": nil}, "another event": {"events": map[string]any{"x": map[string]any{}}},
		"an ID token": {"nonce": "n"}, "nobody": {"sub": nil}, "no ID": {"jti": nil},
	} {
		m := message(map[string]any{"sub": "ann"})
		for k, v := range bad {
			if m[k] = v; v == nil {
				delete(m, k)
			}
		}
		if tell("logout+jwt", m) == nil {
			t.Error("accepted:", name)
		}
	}
	if tell("at+jwt", message(map[string]any{"sub": "ann"})) == nil || f.Ended(f.ctx, f.t, "corp", "x") == nil {
		t.Error("another kind of token was accepted")
	}
	p.unsigned = true
	if tell("logout+jwt", message(map[string]any{"sub": "ann"})) == nil {
		t.Error("anybody can sign others out")
	}
	p.unsigned = false
	if !runs(ann) || !runs(again) || !runs(bob) {
		t.Fatal("a refused message ended a session")
	}

	// One session by its name, also with a person to whom it does not belong; then all of a person.
	if err := tell("", message(map[string]any{"sub": "bob", "sid": "a1"})); err != nil || !runs(ann) {
		t.Error("somebody else's session ended", err)
	}
	one := message(map[string]any{"sub": "ann", "sid": "a1"})
	if err := tell("logout+jwt", one); err != nil || runs(ann) || !runs(again) || !runs(bob) {
		t.Error("one session:", err, runs(ann), runs(again), runs(bob))
	}
	if err := tell("logout+jwt", one); err != nil {
		t.Error("told twice:", err)
	}
	if err := tell("logout+jwt", message(map[string]any{"sid": "nobody", "exp": 253402300000})); err != nil { // the year 9999
		t.Error(err)
	}
	f.do(func(tx *db.Tx) error {
		var long bool
		err := tx.QueryRow(f.ctx, `SELECT coalesce(max(expires_at), now()) > now() + interval '2 days' FROM seen_ids WHERE tenant_id = $1 AND kind = 'logout'`, tx.Tenant).Scan(&long)
		if long {
			t.Error("a message is remembered for as long as the provider says")
		}
		return err
	})
	if err := tell("logout+jwt", message(map[string]any{"sid": "a2"})); err != nil || runs(again) {
		t.Error("without a person:", err)
	}
	third, fourth := in("ann", "a3"), in("ann", "")
	if err := tell("JWT", message(map[string]any{"sub": "ann"})); err != nil || runs(third) || runs(fourth) || !runs(bob) {
		t.Error("all of a person:", err)
	}
	if err := tell("logout+jwt", message(map[string]any{"sub": "stranger"})); err != nil || !runs(bob) {
		t.Error("nobody we know:", err)
	}
}
