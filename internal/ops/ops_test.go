package ops

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bloopdex/wardreeve/internal/audit"
	"github.com/bloopdex/wardreeve/internal/authn"
	"github.com/bloopdex/wardreeve/internal/authz"
	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/bloopdex/wardreeve/internal/directory"
	"github.com/bloopdex/wardreeve/internal/federation"
	"github.com/bloopdex/wardreeve/internal/governance"
	"github.com/bloopdex/wardreeve/internal/keys"
	"github.com/bloopdex/wardreeve/internal/mail"
	"github.com/bloopdex/wardreeve/internal/oauth"
	"github.com/bloopdex/wardreeve/internal/safehttp"
	"github.com/bloopdex/wardreeve/internal/secret"
	"github.com/bloopdex/wardreeve/internal/session"
	"github.com/bloopdex/wardreeve/internal/tenant"
	"github.com/bloopdex/wardreeve/internal/testkit"
	"github.com/google/uuid"
)

func TestMain(m *testing.M) { defer testkit.DropTemplate(); m.Run() }

const (
	keyA = "dGVzdHRlc3R0ZXN0dGVzdHRlc3R0ZXN0dGVzdHRlc3Q="
	keyB = "b3RoZXJvdGhlcm90aGVyb3RoZXJvdGhlcm90aGVyb3Q="
)

type outbox struct {
	sync.Mutex
	sent []mail.Message
	fail error
}

func (o *outbox) Send(_ context.Context, m mail.Message) error {
	o.Lock()
	defer o.Unlock()
	if o.fail == nil {
		o.sent = append(o.sent, m)
	}
	return o.fail
}

type fix struct {
	*testing.T
	*Worker
	d    *db.DB
	ctx  context.Context
	mail *outbox
}

func site(t tenant.Tenant) oauth.Site {
	return oauth.Site{Site: authn.Site{Origin: "https://id.test", Base: "https://id.test/t/" + t.Slug, Host: "id.test", Name: t.Name}, Tenant: t}
}

func setup(t *testing.T, masterKeys ...string) *fix {
	d := testkit.Open(t)
	if masterKeys == nil {
		masterKeys = []string{keyA}
	}
	box, err := secret.NewBox(masterKeys...)
	if err != nil {
		t.Fatal(err)
	}
	eng := authz.NewEngine(d)
	net := safehttp.New([]netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}, true)
	dir := &directory.Directory{Authz: eng}
	an := &authn.Service{DB: d, Box: box, Dir: dir, Hash: authn.NewHasher(4)}
	out := &outbox{}
	return &fix{T: t, d: d, mail: out, ctx: authz.AsSystem(audit.WithOrigin(context.Background(), "", "192.0.2.7", "")), Worker: &Worker{
		OAuth: &oauth.Server{DB: d, Keys: &keys.Service{Box: box}, Authz: eng, Authn: an, Net: net},
		Fed:   &federation.Service{DB: d, Box: box, Dir: dir, Net: net, Authn: an}, Gov: &governance.Service{Authz: eng, Authn: an}, Box: box, Net: net, Email: out}}
}

func (f *fix) ok(err error) {
	f.Helper()
	if err != nil {
		f.Fatal(err)
	}
}

func (f *fix) tenant(slug, email string) CreatedTenant {
	f.Helper()
	in := NewTenant{Slug: slug}
	in.Owner.Username, in.Owner.Email = "olga", email
	t, err := CreateTenant(f.ctx, f.OAuth, site, in)
	f.ok(err)
	return t
}

func (f *fix) in(t uuid.UUID, fn func(*db.Tx) error) { f.Helper(); f.ok(f.d.InTenant(f.ctx, t, fn)) }

// Every tenant table is either part of an export or left out on purpose, and every encrypted
// column is known to Rekey.
func TestEveryTableIsAccountedFor(t *testing.T) {
	f := setup(t)
	f.in(f.tenant("acme", "").ID, func(tx *db.Tx) error {
		tables, err := db.Column[string](f.ctx, tx, `SELECT DISTINCT c.table_name FROM information_schema.columns c JOIN information_schema.tables t USING (table_schema, table_name)
			WHERE c.table_schema = 'public' AND t.table_type = 'BASE TABLE' AND c.column_name = 'tenant_id' ORDER BY 1`)
		if err != nil {
			return err
		}
		known := []string{}
		for _, m := range moved {
			if m.name != "tenants" {
				known = append(known, m.name)
			}
			for _, c := range m.secret {
				var n int
				if err := tx.QueryRow(f.ctx, `SELECT count(*) FROM information_schema.columns WHERE table_name = $1 AND (column_name = $2 OR $2 = '*')`, m.name, c).Scan(&n); err != nil || n == 0 {
					t.Errorf("%s has no column %s (%v)", m.name, c, err)
				}
			}
		}
		known = append(known, left...)
		slices.Sort(known)
		if !slices.Equal(tables, known) {
			t.Errorf("tables: %v\nknown:  %v", tables, known)
		}
		binary, err := db.Column[string](f.ctx, tx, `SELECT table_name || '.' || column_name FROM information_schema.columns WHERE table_schema = 'public' AND data_type = 'bytea' AND table_name = ANY($1)`, slices.Collect(maps.Keys(sealed)))
		for _, c := range binary {
			table, col, _ := strings.Cut(c, ".")
			if sealed[table][0] != col {
				t.Error("not re-encrypted:", c)
			}
		}
		return err
	})
}

func (f *fix) fill(t CreatedTenant) (user directory.User, sid string) {
	f.Helper()
	f.in(t.ID, func(tx *db.Tx) (err error) {
		email := "kim@acme.test"
		if user, err = f.OAuth.Authn.Dir.CreateUser(f.ctx, tx, directory.User{Username: "kim", Email: &email, EmailVerified: true, Attributes: map[string]any{"n": json.Number("9007199254740993")}}); err != nil {
			return err
		}
		if err = f.OAuth.Authn.SetPassword(f.ctx, tx, user, "correct horse battery staple", false); err != nil {
			return err
		}
		if _, sid, err = session.Create(f.ctx, tx, session.New{UserID: user.ID, AMR: []string{"pwd"}, AAL: 1, Idle: time.Hour, Max: time.Hour}); err != nil {
			return err
		}
		id := uuid.New()
		v, err := f.Box.Seal(f.ctx, "webhook", tx.Tenant, id.String(), []byte("hook-key"))
		if err != nil {
			return err
		}
		_, err = tx.Exec(f.ctx, `INSERT INTO webhooks (tenant_id, id, url, events, secret, enabled) VALUES ($1,$2,'https://x.test/','{*}',$3,false)`, tx.Tenant, id, v)
		return err
	})
	for {
		n := 0
		f.in(t.ID, func(tx *db.Tx) (err error) { n, err = audit.Seal(f.ctx, tx); return err })
		if n == 0 {
			return user, sid
		}
	}
}

func TestExportAndImport(t *testing.T) {
	a := setup(t)
	ten := a.tenant("acme", "")
	other := a.tenant("other", "")
	user, _ := a.fill(ten)
	var file bytes.Buffer
	a.ok(Export(a.ctx, a.d, ten.ID, &file, true))
	if strings.Contains(file.String(), other.ID.String()) {
		t.Fatal("the export holds another tenant's data")
	}

	// Without secrets, nothing that opens anything is inside.
	var open bytes.Buffer
	a.ok(Export(a.ctx, a.d, ten.ID, &open, false))
	for _, bad := range []string{`"private"`, `"secret"`, `"secrets":[`, "argon2", `"token_hash"`} {
		if strings.Contains(open.String(), bad) {
			t.Error("an export without secrets holds", bad)
		}
	}

	b := setup(t, keyB, keyA)
	refused := func(name string, r io.Reader, want string) {
		t.Helper()
		if _, err := Import(b.ctx, b.d, b.Box, r); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", name, err)
		}
		if ts, _ := tenant.List(b.ctx, b.d); len(ts) != 0 {
			t.Errorf("%s: something was left behind", name)
		}
	}
	lines := strings.SplitAfter(strings.TrimSpace(file.String()), "\n")
	refused("no secrets", &open, "no secrets")
	refused("not an export", strings.NewReader("{}"), "not a tenant export")
	refused("cut short", strings.NewReader(strings.Join(lines[:len(lines)-3], "")), "cut short")
	refused("a row removed", strings.NewReader(strings.Join(slices.Concat(lines[:len(lines)-2], lines[len(lines)-1:]), "")), "rows instead of")
	refused("a row of another tenant", strings.NewReader(strings.Join(slices.Concat(lines[:3], []string{strings.ReplaceAll(lines[3], ten.ID.String(), other.ID.String())}, lines[4:]), "")), "another tenant")
	refused("other schema", strings.NewReader(strings.Replace(file.String(), `"schema":`, `"schema":9`, 1)), "schema version")
	refused("another table", strings.NewReader(strings.Replace(file.String(), `{"table":"users"`, `{"table":"schema_migrations"`, 1)), "unknown table")
	c := setup(t, keyB)
	if _, err := Import(c.ctx, c.d, c.Box, bytes.NewReader(file.Bytes())); err == nil {
		t.Error("an import whose secrets cannot be opened")
	}

	id, err := Import(b.ctx, b.d, b.Box, bytes.NewReader(file.Bytes()))
	b.ok(err)
	if id != ten.ID {
		t.Fatal("another ID")
	}
	if _, err := Import(b.ctx, b.d, b.Box, bytes.NewReader(file.Bytes())); err == nil {
		t.Error("imported twice")
	}
	b.in(id, func(tx *db.Tx) error {
		// The same file brings another number each time, by which copies of an earlier life are told from this one.
		if epoch, err := db.Column[int](b.ctx, tx, `SELECT epoch FROM tenants WHERE id = $1`, id); err != nil || epoch[0] < int(time.Since(time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)).Seconds())-3600 {
			t.Error("epoch", epoch, err)
		}
		u, err := directory.GetUser(b.ctx, tx, user.ID)
		if err != nil || u.Attributes["n"] != json.Number("9007199254740993") {
			t.Error("the user:", u, err)
		}
		// The proof of the audit log survives the move.
		if r, err := audit.Verify(b.ctx, tx, nil); err != nil || !r.OK {
			t.Errorf("the audit chain: %+v %v", r, err)
		}
		return err
	})
	// The signing key works here, so tokens issued before the move stay valid.
	b.in(id, func(tx *db.Tx) error {
		_, err := b.OAuth.Keys.Sign(b.ctx, tx, "ES256", "test", map[string]any{"a": 1})
		return err
	})

	// Rekey: afterwards the old master key is not needed.
	n, err := Rekey(b.ctx, b.d, b.Box, id)
	b.ok(err)
	if n < 2 {
		t.Error("only", n, "values encrypted again")
	}
	only, _ := secret.NewBox(keyB)
	b.in(id, func(tx *db.Tx) error { _, err := reseal(b.ctx, tx, only, true); return err })
	if n, err := Rekey(b.ctx, b.d, b.Box, id); err != nil || n != 0 {
		t.Error("a second run changes", n, err)
	}
}

func (f *fix) pending(t uuid.UUID) (n int) {
	f.Helper()
	f.in(t, func(tx *db.Tx) error {
		return tx.QueryRow(f.ctx, `SELECT count(*) FROM outbox WHERE tenant_id = $1 AND done_at IS NULL`, t).Scan(&n)
	})
	return n
}

func (f *fix) due(t uuid.UUID) {
	f.Helper()
	f.in(t, func(tx *db.Tx) error {
		_, err := tx.Exec(f.ctx, `UPDATE outbox SET next_at = now() - interval '1 second' WHERE tenant_id = $1`, t)
		return err
	})
}

func TestDeliverEmail(t *testing.T) {
	f := setup(t)
	ten := f.tenant("acme", "olga@acme.test")
	if ten.Link != "" {
		t.Error("the invitation link is shown although it was sent")
	}
	f.mail.fail = errors.New("451 later")
	f.ok(f.Deliver(f.ctx))
	if f.pending(ten.ID) != 1 || f.Failed.Load() != 1 {
		t.Fatal("a failed message is lost")
	}
	f.ok(f.Deliver(f.ctx)) // not due yet
	if f.Failed.Load() != 1 {
		t.Error("no pause between attempts")
	}
	f.mail.fail = nil
	f.due(ten.ID)
	var wg sync.WaitGroup // several instances
	for range 5 {
		wg.Go(func() {
			if err := f.Deliver(f.ctx); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if len(f.mail.sent) != 1 || f.mail.sent[0].To != "olga@acme.test" || !strings.Contains(f.mail.sent[0].Body, ten.Issuer) {
		t.Fatalf("%+v", f.mail.sent)
	}
	f.in(ten.ID, func(tx *db.Tx) error {
		var left string
		err := tx.QueryRow(f.ctx, `SELECT payload::text FROM outbox WHERE tenant_id = $1`, tx.Tenant).Scan(&left)
		if left != "{}" {
			t.Error("the message stays in the database")
		}
		return err
	})

	// Without a mail server a letter waits for one, for three days and not for a number of attempts.
	f.Email = nil
	late := f.tenant("late", "olga@late.test")
	for range maxAttempts + 1 {
		f.due(late.ID)
		f.ok(f.Deliver(f.ctx))
	}
	if f.pending(late.ID) != 1 {
		t.Fatal("given up, although nobody tried to send it")
	}
	// It has been sent when the server stops: it must not be sent again.
	ctx, stop := context.WithCancel(f.ctx)
	f.Email = sender(func(m mail.Message) error { stop(); return f.mail.Send(f.ctx, m) })
	f.due(late.ID)
	f.Deliver(ctx)
	if f.pending(late.ID) != 0 || len(f.mail.sent) != 2 {
		t.Error("sent, and still waiting to be sent:", len(f.mail.sent))
	}
}

type sender func(mail.Message) error

func (s sender) Send(_ context.Context, m mail.Message) error { return s(m) }

// A message that failed is tried again for about two days, and while it is being sent nobody else takes it.
func TestPause(t *testing.T) {
	sum := time.Duration(0)
	for i := 1; i < maxAttempts; i++ {
		sum += pause(i)
	}
	if pause(1) != 20*time.Second || pause(2) != time.Minute || sum < 47*time.Hour || sum > 49*time.Hour {
		t.Error(pause(1), pause(2), sum)
	}
	f := setup(t)
	ten := f.tenant("acme", "olga@acme.test")
	f.Email = sender(func(mail.Message) error {
		f.in(ten.ID, func(tx *db.Tx) error {
			var left float64
			err := tx.QueryRow(f.ctx, `SELECT extract(epoch FROM next_at - now())::float8 FROM outbox WHERE tenant_id = $1`, tx.Tenant).Scan(&left)
			if left < 45 { // longer than sending may last
				t.Error("another instance would send it too, after", left)
			}
			return err
		})
		return nil
	})
	f.ok(f.Deliver(f.ctx))
}

// A tenant is there with its owner or not at all.
func TestCreateTenantIsWhole(t *testing.T) {
	f := setup(t)
	in := NewTenant{Slug: "acme"}
	in.Owner.Username, in.Owner.Email = "olga", "not an address"
	if _, err := CreateTenant(f.ctx, f.OAuth, site, in); err == nil {
		t.Fatal("accepted")
	}
	if _, err := tenant.BySlug(f.ctx, f.d, "acme"); !errors.Is(err, db.ErrNotFound) {
		t.Error("a tenant without an owner was left behind:", err)
	}
	f.tenant("acme", "olga@acme.test")
	in.Owner.Email = "olga@acme.test"
	if _, err := CreateTenant(f.ctx, f.OAuth, site, in); err == nil || !strings.Contains(err.Error(), "taken") {
		t.Error(err)
	}
}

// A receiver that takes its time delays only what is for itself: no other webhook, no letter, no other tenant.
func TestSlowReceivers(t *testing.T) {
	f := setup(t)
	acme, other := f.tenant("acme", "olga@acme.test"), f.tenant("other", "otto@other.test")
	hang, arrived := make(chan struct{}), make(chan string, 1000)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		arrived <- r.URL.Path
		if strings.HasPrefix(r.URL.Path, "/slow") {
			<-hang
		}
	}))
	defer srv.Close()
	f.in(acme.ID, func(tx *db.Tx) error {
		for _, path := range []string{"/slow1", "/slow2", "/slow3", "/slow4", "/slow5", "/slow6", "/quick"} {
			id := uuid.New()
			v, err := f.Box.Seal(f.ctx, "webhook", tx.Tenant, id.String(), []byte("hook-key"))
			if err != nil {
				return err
			}
			if _, err = tx.Exec(f.ctx, `INSERT INTO webhooks (tenant_id, id, url, events, secret, enabled) VALUES ($1,$2,$3,'{user.}',$4,true)`, tx.Tenant, id, srv.URL+path, v); err != nil {
				return err
			}
		}
		_, err := f.OAuth.Authn.Dir.CreateUser(f.ctx, tx, directory.User{Username: "kim"})
		return err
	})
	var round sync.WaitGroup
	_, err := f.dispatch(f.ctx, &round)
	f.ok(err)
	seen := map[string]int{}
	for range 4 { // no more at once for one tenant
		seen[<-arrived]++
	}
	letters := func() int { f.mail.Lock(); defer f.mail.Unlock(); return len(f.mail.sent) }
	for range 500 {
		if letters() == 2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if letters() != 2 { // both invitations
		t.Fatal("letters wait for a webhook")
	}
	// The next round finds the other tenant's new message, although the first has not ended.
	f.in(other.ID, func(tx *db.Tx) error {
		return mail.Queue(f.ctx, tx, f.Box, "email", "otto@other.test", "", "code", map[string]string{"Tenant": "Other", "Code": "123456"})
	})
	_, err = f.dispatch(f.ctx, &round)
	f.ok(err)
	for range 300 {
		if letters() == 3 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if letters() != 3 {
		t.Error("a new letter waits for the webhook of another tenant")
	}
	close(hang)
	round.Wait()
	for range 5 {
		f.ok(f.Deliver(f.ctx))
	}
	if f.pending(acme.ID) != 0 {
		t.Error("left:", f.pending(acme.ID))
	}
	for len(arrived) > 0 {
		seen[<-arrived]++
	}
	if len(seen) != 7 || seen["/quick"] != 1 {
		t.Error(seen)
	}
	// Of many letters the newest goes first.
	for i := range 5 {
		f.in(acme.ID, func(tx *db.Tx) error {
			return mail.Queue(f.ctx, tx, f.Box, "email", fmt.Sprintf("p%d@acme.test", i), "", "code", map[string]string{"Tenant": "Acme", "Code": "1"})
		})
	}
	f.ok(f.Deliver(f.ctx))
	if to := f.mail.sent[3].To; to != "p4@acme.test" {
		t.Error("first:", to)
	}
	// More tenants than are served at once: the others follow when there is room.
	for i := range 12 {
		f.tenant(fmt.Sprintf("t%d", i), fmt.Sprintf("o%d@acme.test", i))
	}
	f.ok(f.Deliver(f.ctx))
	if letters() != 3+5+12 {
		t.Error("sent:", letters())
	}
}

// The directory of one tenant does not answer. The minute's work of all tenants goes on meanwhile.
func TestSlowDirectory(t *testing.T) {
	f := setup(t)
	ten := f.tenant("acme", "olga@acme.test")
	l, err := net.Listen("tcp", "127.0.0.1:0")
	f.ok(err)
	defer l.Close()
	asked := make(chan net.Conn, 9)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			asked <- c
		}
	}()
	f.in(ten.ID, func(tx *db.Tx) error {
		pw := "x"
		c, err := f.Fed.Save(f.ctx, tx, federation.Connection{Slug: "corp", Kind: "ldap", Name: "Corp", Enabled: true, Settings: federation.Settings{LDAP: &federation.LDAP{URL: "ldap://" + l.Addr().String(), BindDN: "cn=reader", BaseDN: "dc=corp"}}}, &pw)
		if err != nil {
			return err
		}
		u, err := f.OAuth.Authn.Dir.CreateUser(f.ctx, tx, directory.User{Username: "kim"})
		if err != nil {
			return err
		}
		_, err = tx.Exec(f.ctx, `INSERT INTO external_identities (tenant_id, connection_id, subject, user_id) VALUES ($1,$2,'kim',$3)`, tx.Tenant, c.ID, u.ID)
		return err
	})
	ended := make(chan error, 1)
	go func() {
		ran, err := f.Directories(f.ctx)
		if !ran {
			err = errors.Join(err, errors.New("it did not run"))
		}
		ended <- err
	}()
	conn := <-asked
	defer conn.Close()
	if ran, err := f.Jobs(f.ctx, true); err != nil || !ran {
		t.Error(ran, err)
	}
	if ran, err := f.Directories(f.ctx); err != nil || ran || len(asked) != 0 { // another instance leaves it alone
		t.Error(ran, err, len(asked))
	}
	select {
	case <-ended:
		t.Error("nothing waited for the directory: the test shows nothing")
	default:
	}
	conn.Close()
	f.ok(<-ended)
}

func TestDeliverWebhook(t *testing.T) {
	f := setup(t)
	ten := f.tenant("acme", "olga@acme.test")
	f.in(ten.ID, func(tx *db.Tx) error {
		_, err := tx.Exec(f.ctx, `UPDATE users SET status = 'active', email_verified = true WHERE tenant_id = $1`, tx.Tenant)
		return err
	})
	var mu sync.Mutex
	var got []*http.Request
	var bodies [][]byte
	status := 500
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		got, bodies = append(got, r), append(bodies, b)
		w.WriteHeader(status)
	}))
	defer srv.Close()
	hook := uuid.New()
	f.in(ten.ID, func(tx *db.Tx) error {
		v, err := f.Box.Seal(f.ctx, "webhook", tx.Tenant, hook.String(), []byte("hook-key"))
		if err != nil {
			return err
		}
		_, err = tx.Exec(f.ctx, `INSERT INTO webhooks (tenant_id, id, url, events, secret, enabled) VALUES ($1,$2,$3,'{user.}',$4,true)`, tx.Tenant, hook, srv.URL, v)
		return err
	})
	f.in(ten.ID, func(tx *db.Tx) error {
		_, err := f.OAuth.Authn.Dir.CreateUser(f.ctx, tx, directory.User{Username: "kim"})
		return err
	})
	f.ok(f.Deliver(f.ctx))
	status = 200
	f.due(ten.ID)
	f.ok(f.Deliver(f.ctx))
	if len(got) != 2 || f.pending(ten.ID) != 0 {
		t.Fatalf("%d requests, %d pending", len(got), f.pending(ten.ID))
	}
	h := got[1].Header
	if h.Get("webhook-id") == "" || h.Get("webhook-id") != got[0].Header.Get("webhook-id") {
		t.Error("a repetition cannot be recognized")
	}
	if h.Get("webhook-signature") != SignWebhook([]byte("hook-key"), h.Get("webhook-id"), h.Get("webhook-timestamp"), bodies[1]) || !bytes.Contains(bodies[1], []byte("user.created")) {
		t.Errorf("%v %s", h, bodies[1])
	}
	// Gone means gone, a removed webhook is no error, and nothing is tried for ever.
	event := func() {
		f.in(ten.ID, func(tx *db.Tx) error {
			_, err := f.OAuth.Authn.Dir.CreateUser(f.ctx, tx, directory.User{Username: uuid.NewString()})
			return err
		})
	}
	status = 410
	event()
	f.ok(f.Deliver(f.ctx))
	f.ok(f.Deliver(f.ctx)) // the letter about it
	if f.pending(ten.ID) != 0 || f.GaveUp.Load() != 1 {
		t.Error("410 is tried again")
	}
	letters := func(text string) (n int) {
		f.ok(f.Deliver(f.ctx))
		f.mail.Lock()
		defer f.mail.Unlock()
		for _, m := range f.mail.sent {
			if m.To == "olga@acme.test" && strings.Contains(m.Subject, "webhook") && strings.Contains(m.Body, srv.URL) && strings.Contains(m.Body, text) {
				n++
			}
		}
		return n
	}
	events := func(typ string) (n int) {
		f.in(ten.ID, func(tx *db.Tx) error {
			return tx.QueryRow(f.ctx, `SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND type = $2 AND target = $3`, tx.Tenant, typ, "webhook:"+hook.String()).Scan(&n)
		})
		return n
	}
	asked := len(got)
	event()
	f.ok(f.Deliver(f.ctx))
	if len(got) != asked || events("webhook.disabled") != 1 || letters("switched off") != 1 {
		t.Errorf("a receiver that is gone: %d requests more, %d events, %d letters", len(got)-asked, events("webhook.disabled"), letters("switched off"))
	}
	f.in(ten.ID, func(tx *db.Tx) error {
		_, err := tx.Exec(f.ctx, `UPDATE webhooks SET enabled = true WHERE tenant_id = $1`, tx.Tenant)
		return err
	})
	status = 503
	end := func() {
		for range maxAttempts {
			f.due(ten.ID)
			f.ok(f.Deliver(f.ctx))
		}
	}
	event()
	event()
	end()
	f.ok(f.Deliver(f.ctx))
	if f.pending(ten.ID) != 0 || f.GaveUp.Load() != 3 {
		t.Error("no end of attempts", f.pending(ten.ID), f.GaveUp.Load())
	}
	// Whoever looks after webhooks hears of it once, and the webhook stays on.
	if events("webhook.failing") != 1 || letters("status 503") != 1 || events("webhook.disabled") != 1 {
		t.Errorf("a receiver that fails: %d events, %d letters", events("webhook.failing"), letters("status 503"))
	}
	event()
	end()
	if events("webhook.failing") != 1 {
		t.Error("told twice in a week")
	}
	// One message that nobody takes is not a webhook that does not work.
	f.in(ten.ID, func(tx *db.Tx) error {
		_, err := tx.Exec(f.ctx, `UPDATE webhooks SET told_at = NULL WHERE tenant_id = $1`, tx.Tenant)
		return err
	})
	event()
	for range maxAttempts - 1 {
		f.due(ten.ID)
		f.ok(f.Deliver(f.ctx))
	}
	status = 200
	event()
	f.ok(f.Deliver(f.ctx))
	status = 503
	end()
	if events("webhook.failing") != 1 {
		t.Error("told although others arrive")
	}
}

// Known answer of the Standard Webhooks specification.
func TestWebhookSignature(t *testing.T) {
	key, _ := base64.StdEncoding.DecodeString("MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw")
	if got := SignWebhook(key, "msg_p5jXN8AQM9LWM0D4loKWxJek", "1614265330", []byte(`{"test": 2432232314}`)); got != "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=" {
		t.Error(got)
	}
	if WebhookSecret("abc") != "whsec_YWJj" {
		t.Error(WebhookSecret("abc"))
	}
}

func TestJobs(t *testing.T) {
	f := setup(t)
	ten := f.tenant("acme", "")
	user, sid := f.fill(ten)
	f.in(ten.ID, func(tx *db.Tx) error {
		if _, err := tx.Exec(f.ctx, `INSERT INTO seen_ids (tenant_id, kind, hash, expires_at) SELECT $1, 'x', uuid_send(gen_random_uuid()), now() + make_interval(hours => h) FROM (VALUES (-1), (1)) v(h)`, tx.Tenant); err != nil {
			return err
		}
		_, err := tx.Exec(f.ctx, `UPDATE sessions SET expires_at = now() - interval '31 days', created_at = now() - interval '40 days', auth_time = now() - interval '40 days', last_seen_at = now() - interval '40 days' WHERE tenant_id = $1`, tx.Tenant)
		return err
	})
	// Several instances at once: one works, the others leave it to the first.
	busy, err := f.OAuth.DB.Pool.Acquire(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := busy.Exec(f.ctx, `SELECT pg_advisory_lock($1)`, jobLock); err != nil {
		t.Fatal(err)
	}
	if did, err := f.Jobs(f.ctx, true); did || err != nil || f.LastJobs.Load() != 0 {
		t.Error("worked although another instance does:", did, err)
	}
	if _, err := busy.Exec(f.ctx, `SELECT pg_advisory_unlock($1)`, jobLock); err != nil {
		t.Fatal(err)
	}
	busy.Release()
	var ran int
	var mu sync.Mutex
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			did, err := f.Jobs(f.ctx, true)
			if err != nil {
				t.Error(err)
			}
			if did {
				mu.Lock()
				ran++
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	if ran == 0 || f.LastJobs.Load() == 0 {
		t.Fatal("no jobs ran")
	}
	f.in(ten.ID, func(tx *db.Tx) error {
		var seen, sessions, unsealed int
		err := tx.QueryRow(f.ctx, `SELECT (SELECT count(*) FROM seen_ids WHERE tenant_id = $1), (SELECT count(*) FROM sessions WHERE tenant_id = $1), 0`, tx.Tenant).Scan(&seen, &sessions, &unsealed)
		if seen != 1 || sessions != 0 {
			t.Error("cleanup:", seen, sessions, user.ID, sid)
		}
		return err
	})

	// What panics in one tenant does not keep the others waiting, and the round does not count as a good one.
	next := f.tenant("next", "")
	f.LastJobs.Store(1)
	f.in(ten.ID, func(tx *db.Tx) error {
		c, err := tx.Exec(f.ctx, `UPDATE tuples SET expires_at = now() - interval '2 hours' WHERE tenant_id = $1`, tx.Tenant)
		if c.RowsAffected() == 0 {
			t.Error("nothing that expires")
		}
		return err
	})
	gov := f.Gov
	f.Gov = nil
	_, err = f.Jobs(f.ctx, true)
	f.Gov = gov
	if err == nil || f.LastJobs.Load() != 1 || f.JobsFailed.Load() == 0 {
		t.Error("jobs that fail look well:", err, f.LastJobs.Load(), f.JobsFailed.Load())
	}
	f.in(next.ID, func(tx *db.Tx) error {
		n, err := db.Column[int](f.ctx, tx, `SELECT count(*)::int FROM marks WHERE tenant_id = $1 AND name = 'jobs'`, tx.Tenant)
		if err == nil && n[0] != 1 {
			t.Error("the next tenant was left out")
		}
		return err
	})
}

// More than is deleted at a time, and what is still wanted.
func TestCleanupOfMuch(t *testing.T) {
	f := setup(t)
	ten := f.tenant("acme", "")
	other := f.tenant("other", "")
	for _, id := range []uuid.UUID{ten.ID, other.ID} {
		f.in(id, func(tx *db.Tx) error {
			_, err := tx.Exec(f.ctx, `INSERT INTO decision_log (tenant_id, at, client_id, principal, action, object, result, reason, revision)
				SELECT $1, now() - make_interval(days => CASE WHEN n % 5 = 0 THEN 1 ELSE 31 END), '', '', '', '', '', '', 1 FROM generate_series(1, $2::int) n`, tx.Tenant, 3*some)
			return err
		})
	}
	if err := Cleanup(f.ctx, f.d, ten.Tenant); err != nil {
		t.Fatal(err)
	}
	const left = `SELECT count(*) FROM decision_log WHERE tenant_id = $1`
	if n, all := f.count(ten.ID, left), f.count(other.ID, left); int(n) != 3*some/5 || int(all) != 3*some {
		t.Error("left:", n, "and of another tenant:", all)
	}
}

// A table is read in pieces; one that ends with a piece too.
func TestExportOfMuch(t *testing.T) {
	f := setup(t)
	ten := f.tenant("acme", "")
	f.in(ten.ID, func(tx *db.Tx) error {
		_, err := tx.Exec(f.ctx, `INSERT INTO groups (tenant_id, id, name, name_key) SELECT $1, gen_random_uuid(), 'g' || n, 'g' || n FROM generate_series(1, $2::int) n`, tx.Tenant, 2*some)
		return err
	})
	var out bytes.Buffer
	if err := Export(f.ctx, f.d, ten.ID, &out, false); err != nil {
		t.Fatal(err)
	}
	if n := bytes.Count(out.Bytes(), []byte(`"table":"groups"`)); n != 2*some {
		t.Error(n, "groups")
	}
}

func TestAddOwner(t *testing.T) {
	f := setup(t)
	ten := f.tenant("acme", "")
	link, err := AddOwner(f.ctx, f.OAuth, site(ten.Tenant), "rescue", "")
	f.ok(err)
	if !strings.HasPrefix(link, ten.Issuer) {
		t.Error("no invitation link:", link)
	}
	if ten.Link == "" {
		t.Error("the first owner's link is lost")
	}
}

// T39: what a backup would bring back to life does not come back.
func TestRestored(t *testing.T) {
	f := setup(t)
	a, b := f.tenant("acme", "olga@acme.test"), f.tenant("other", "olga@other.test") // both owners have an invitation
	_, sid := f.fill(a)
	was := map[uuid.UUID]string{}
	for _, x := range []CreatedTenant{a, b} {
		f.in(x.ID, func(tx *db.Tx) (err error) { was[x.ID], err = authz.Revisions(f.ctx, tx); return err })
	}
	f.in(a.ID, func(tx *db.Tx) error { // an application that wants to hear, an API token and recovery codes
		_, err := tx.Exec(f.ctx, `WITH c AS (UPDATE clients SET settings = settings || '{"backchannel_logout_uri": "https://127.0.0.1/out"}' WHERE tenant_id = $1 RETURNING id),
				g AS (INSERT INTO grants (tenant_id, client_id, user_id, session_id, scopes, auth_time, aal, amr, expires_at) SELECT $1, c.id, s.user_id, s.id, '{}', now(), 1, '{}', now() + interval '1 day' FROM c, sessions s WHERE s.tenant_id = $1),
				r AS (INSERT INTO recovery_codes (tenant_id, user_id, hash) SELECT $1, user_id, 'x' FROM sessions WHERE tenant_id = $1 LIMIT 1)
			INSERT INTO api_tokens (tenant_id, user_id, name, hash, scopes, expires_at) SELECT $1, user_id, 'x', 'x', '{admin}', now() + interval '1 day' FROM sessions WHERE tenant_id = $1 LIMIT 1`, tx.Tenant)
		return err
	})
	left := func() (tokens, codes, told int) {
		f.in(a.ID, func(tx *db.Tx) error {
			return tx.QueryRow(f.ctx, `SELECT (SELECT count(*) FROM api_tokens WHERE tenant_id = $1 AND name = 'x' AND revoked_at IS NULL), (SELECT count(*) FROM recovery_codes WHERE tenant_id = $1 AND hash = 'x'), (SELECT count(*) FROM outbox WHERE tenant_id = $1 AND kind = 'logout')`, tx.Tenant).Scan(&tokens, &codes, &told)
		})
		return
	}
	n, err := Restored(f.ctx, f.d, false)
	f.ok(err)
	if len(n) != 2 || n[0].Tenant != "acme" || n[0].Tokens == 0 || n[0].Codes == 0 || n[0].Roles == 0 || time.Since(n[0].Until) > time.Minute {
		t.Errorf("%+v", n)
	}
	if tokens, codes, told := left(); tokens != 1 || codes != 1 || told == 0 {
		t.Error("nothing was lost, but this is left:", tokens, codes, told)
	}
	if _, err = Restored(f.ctx, f.d, true); err != nil {
		t.Fatal(err)
	}
	if tokens, codes, _ := left(); tokens != 0 || codes != 0 {
		t.Error("back to life:", tokens, codes)
	}
	for _, x := range []CreatedTenant{a, b} {
		f.in(x.ID, func(tx *db.Tx) error {
			var rows int
			if err := tx.QueryRow(f.ctx, `SELECT (SELECT count(*) FROM sessions WHERE tenant_id = $1) + (SELECT count(*) FROM one_time_tokens WHERE tenant_id = $1) + (SELECT count(*) FROM outbox WHERE tenant_id = $1 AND kind = 'email')`, tx.Tenant).Scan(&rows); err != nil || rows != 0 {
				t.Error(x.Slug, "still has", rows, err)
			}
			now, err := authz.Revisions(f.ctx, tx)
			if err != nil || authz.AtLeast(now, was[x.ID]) {
				t.Error("an old consistency token is accepted:", was[x.ID], now, err)
			}
			return nil
		})
	}
	f.in(a.ID, func(tx *db.Tx) error {
		if _, err := session.Get(f.ctx, tx, sid); err != db.ErrNotFound {
			t.Error("a session from the backup works:", err)
		}
		return nil
	})
}

// Work that could not be done does not wait another hour.
func TestHourly(t *testing.T) {
	var last time.Time
	n := 0
	answers := []func() (bool, error){
		func() (bool, error) { return false, errors.New("the database is away") },
		func() (bool, error) { return false, nil }, // another instance has it
		func() (bool, error) { panic("one bad directory") },
		func() (bool, error) { return true, nil },
		func() (bool, error) { t.Error("done again within the hour"); return true, nil },
	}
	for range 6 {
		hourly(&last, func() (bool, error) { n++; return answers[n-1]() })
	}
	if n != 4 {
		t.Errorf("tried %d times", n)
	}
	last = last.Add(-time.Hour)
	if hourly(&last, func() (bool, error) { n++; return true, nil }); n != 5 {
		t.Error("not done after an hour")
	}
}
