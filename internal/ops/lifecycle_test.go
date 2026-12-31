package ops

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bloopdex/wardreeve/internal/audit"
	"github.com/bloopdex/wardreeve/internal/authz"
	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/bloopdex/wardreeve/internal/directory"
	"github.com/bloopdex/wardreeve/internal/session"
	"github.com/bloopdex/wardreeve/internal/tenant"
	"github.com/google/uuid"
)

func (f *fix) person(t uuid.UUID, name string) (u directory.User) {
	f.Helper()
	mail := name + "@example.com"
	f.in(t, func(tx *db.Tx) (err error) {
		u, err = f.OAuth.Authn.Dir.CreateUser(f.ctx, tx, directory.User{Username: name, Email: &mail, EmailVerified: true})
		return err
	})
	return u
}

func (f *fix) read(t, id uuid.UUID) (u directory.User) {
	f.Helper()
	f.in(t, func(tx *db.Tx) (err error) { u, err = directory.GetUser(f.ctx, tx, id); return err })
	return u
}

func (f *fix) count(t uuid.UUID, sql string, args ...any) (n int) {
	f.Helper()
	f.in(t, func(tx *db.Tx) error { return tx.QueryRow(f.ctx, sql, append([]any{tx.Tenant}, args...)...).Scan(&n) })
	return n
}

// Everything of a tenant goes, nothing of another one does, and only when its time has come.
func TestDeleteTenant(t *testing.T) {
	f := setup(t)
	sys, acme, other := f.tenant(tenant.System, ""), f.tenant("acme", "o@acme.test"), f.tenant("other", "o@other.test")
	u := f.person(acme.ID, "ada")
	f.in(acme.ID, func(tx *db.Tx) error {
		if _, _, err := session.Create(f.ctx, tx, session.New{UserID: u.ID, AMR: []string{"pwd"}, AAL: 1, Idle: time.Hour, Max: time.Hour}); err != nil {
			return err
		}
		return tx.QueryRow(f.ctx, `SELECT 1`).Scan(new(int))
	})
	_, err := f.Jobs(f.ctx, true) // seals the audit log and makes marks
	f.ok(err)

	refused := func(want string, err error) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("got %v, want an error with %q", err, want)
		}
	}
	soon, past := time.Now().Add(time.Hour), time.Now().Add(-time.Second)
	_, err = tenant.Delete(f.ctx, f.d, acme.ID, "acme ", &soon)
	refused("does not match", err)
	_, err = tenant.Delete(f.ctx, f.d, sys.ID, tenant.System, &past)
	refused("cannot be deleted", err)

	// The database refuses it for a tenant without a date, and before the date, and then nothing is gone.
	before := f.count(acme.ID, `SELECT count(*) FROM users WHERE tenant_id = $1`)
	refused("not due", DeleteTenant(f.ctx, f.d, acme.Tenant))
	at, err := tenant.Delete(f.ctx, f.d, acme.ID, "acme", &soon)
	f.ok(err)
	if at.Status != "suspended" || at.DeleteAt == nil {
		t.Fatalf("%+v", at)
	}
	refused("not due", DeleteTenant(f.ctx, f.d, at))
	if n := f.count(acme.ID, `SELECT count(*) FROM users WHERE tenant_id = $1`); n != before {
		t.Fatalf("%d of %d users are left", n, before)
	}
	refused("cancel that first", tenant.SetStatus(f.ctx, f.d, acme.ID, "active"))
	kept, err := tenant.Delete(f.ctx, f.d, acme.ID, "", nil)
	f.ok(err)
	if kept.DeleteAt != nil || kept.Status != "suspended" {
		t.Fatalf("%+v", kept)
	}
	f.ok(tenant.SetStatus(f.ctx, f.d, acme.ID, "active"))
	_, err = f.Jobs(f.ctx, true)
	f.ok(err)
	if _, err := tenant.BySlug(f.ctx, f.d, "acme"); err != nil {
		t.Fatal("a tenant that was kept is gone:", err)
	}

	_, err = tenant.Delete(f.ctx, f.d, acme.ID, "acme", &past)
	f.ok(err)
	_, err = f.Jobs(f.ctx, true)
	f.ok(err)
	if _, err := tenant.BySlug(f.ctx, f.d, "acme"); err != db.ErrNotFound {
		t.Fatal("the tenant is still there:", err)
	}
	f.in(acme.ID, func(tx *db.Tx) error {
		tables := []string{}
		for _, m := range moved {
			tables = append(tables, m.name)
		}
		for _, name := range append(tables, left...) {
			var n int
			if err := tx.QueryRow(f.ctx, `SELECT count(*) FROM `+name+` WHERE `+column(name)+` = $1`, acme.ID).Scan(&n); err != nil || n != 0 {
				t.Errorf("%s: %d rows are left (%v)", name, n, err)
			}
		}
		return nil
	})
	if f.count(other.ID, `SELECT count(*) FROM users WHERE tenant_id = $1`) != 1 {
		t.Error("another tenant lost something")
	}
	if n := f.count(sys.ID, `SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND type = 'tenant.deleted' AND data->>'slug' = 'acme' AND (data->>'events')::int > 3 AND length(data->>'last_hash') = 64`); n != 1 {
		t.Errorf("the system tenant has %d records of it", n)
	}
	if again := f.tenant("acme", ""); again.ID == acme.ID {
		t.Error("the ID was used again")
	}
}

// An account stops working at its end, before any job runs; the job then ends its sessions and says so.
func TestAccountEnds(t *testing.T) {
	f := setup(t)
	acme := f.tenant("acme", "")
	u := f.person(acme.ID, "ada")
	f.in(acme.ID, func(tx *db.Tx) error {
		_, _, err := session.Create(f.ctx, tx, session.New{UserID: u.ID, AMR: []string{"pwd"}, AAL: 1, Idle: time.Hour, Max: time.Hour})
		return err
	})
	set := func(end *time.Time, status string) error {
		return f.d.InTenant(f.ctx, acme.ID, func(tx *db.Tx) error {
			x, err := directory.GetUser(f.ctx, tx, u.ID)
			if err != nil {
				return err
			}
			if x.ValidUntil = end; status != "" {
				x.Status = status
			}
			_, err = f.OAuth.Authn.Dir.UpdateUser(f.ctx, tx, x)
			return err
		})
	}
	sessions := func() (n int) {
		f.in(acme.ID, func(tx *db.Tx) error { l, err := session.List(f.ctx, tx, u.ID); n = len(l); return err })
		return n
	}
	soon := time.Now().Add(700 * time.Millisecond)
	f.ok(set(&soon, ""))
	if f.read(acme.ID, u.ID).Status != "active" || sessions() != 1 {
		t.Fatal("it ended too early")
	}
	time.Sleep(time.Until(soon) + 50*time.Millisecond)
	if s := f.read(acme.ID, u.ID).Status; s != "suspended" || sessions() != 0 {
		t.Fatalf("after its end the account is %s with %d sessions", s, sessions())
	}
	f.in(acme.ID, func(tx *db.Tx) error {
		ds, err := f.OAuth.Authz.CheckTx(f.ctx, tx, []authz.Request{{Principal: u.ID.String(), Action: "read", Resource: authz.Resource{Ref: authz.Ref{Type: "tenant", ID: acme.ID.String()}}}}, authz.Options{})
		if err == nil && ds[0].Reason != authz.ReasonDisabled {
			t.Errorf("decision %+v", ds[0])
		}
		return err
	})
	for range 2 { // twice: the second round finds nothing to do
		_, err := f.Jobs(f.ctx, false)
		f.ok(err)
	}
	if n := f.count(acme.ID, `SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND type = 'user.suspended_by_rule' AND target = $2 AND data->>'why' = 'ended'`, "user:"+u.ID.String()); n != 1 {
		t.Errorf("%d records of the end", n)
	}
	if n := f.count(acme.ID, `SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND type = 'session.ended'`); n != 1 {
		t.Errorf("%d sessions ended", n)
	}
	if err := set(&soon, "active"); err == nil {
		t.Error("an account whose end has passed was activated")
	}
	later := time.Now().Add(time.Hour)
	f.ok(set(&later, "active"))
	if f.read(acme.ID, u.ID).Status != "active" {
		t.Error("a new end and activation did not bring it back")
	}
	past := time.Now().Add(-time.Hour)
	f.ok(set(&past, "")) // ends now
	if n := f.count(acme.ID, `SELECT count(*) FROM users WHERE tenant_id = $1 AND status = 'suspended'`); n != 1 {
		t.Error("an end in the past did not suspend the account")
	}
	// The owner cannot get an end while there is no other: nobody could enter after it.
	f.in(acme.ID, func(tx *db.Tx) error {
		o, err := directory.FindLogin(f.ctx, tx, "olga")
		if err != nil {
			return err
		}
		o.Status = "active"
		if o, err = f.OAuth.Authn.Dir.UpdateUser(f.ctx, tx, o); err != nil {
			return err
		}
		o.ValidUntil = &later
		if err := tx.Savepoint(f.ctx, func(tx *db.Tx) error { _, err := f.OAuth.Authn.Dir.UpdateUser(f.ctx, tx, o); return err }); !errors.Is(err, authz.ErrLastOwner) {
			t.Errorf("the last owner got an end: %v", err)
		}
		return nil
	})
}

// People hear of it a week before an unused account is suspended. Use keeps it, and the last owner stays.
func TestUnusedAccounts(t *testing.T) {
	f := setup(t)
	acme := f.tenant("acme", "")
	ada, bob, scim := f.person(acme.ID, "ada"), f.person(acme.ID, "bob"), f.person(acme.ID, "scim")
	f.in(acme.ID, func(tx *db.Tx) error {
		if _, err := tx.Exec(f.ctx, `UPDATE users SET status = 'active', created_at = now() - interval '200 days' WHERE tenant_id = $1`, tx.Tenant); err != nil {
			return err
		}
		_, err := tx.Exec(f.ctx, `UPDATE users SET managed_by = 'scim' WHERE tenant_id = $1 AND id = $2`, tx.Tenant, scim.ID)
		return err
	})
	run := func() {
		t.Helper()
		now, err := tenant.BySlug(f.ctx, f.d, "acme")
		f.ok(err)
		f.ok(f.Unused(f.ctx, now))
	}
	active := func(want int) {
		t.Helper()
		if n := f.count(acme.ID, `SELECT count(*) FROM users WHERE tenant_id = $1 AND status = 'active'`); n != want {
			t.Fatalf("%d accounts are active, not %d", n, want)
		}
	}
	run() // switched off
	if f.count(acme.ID, `SELECT count(*) FROM users WHERE tenant_id = $1 AND warned_at IS NOT NULL`) != 0 {
		t.Fatal("somebody was warned without the setting")
	}
	f.in(acme.ID, func(tx *db.Tx) error {
		s := acme.Settings
		s.Lifecycle.InactiveDays = 90
		return tenant.Update(f.ctx, tx, "Acme", s)
	})
	run()
	run()
	active(4)
	if n := f.count(acme.ID, `SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND type = 'user.unused'`); n != 3 {
		t.Fatalf("%d were warned, not Olga, Ada and Bob, each once", n)
	}
	f.ok(f.Deliver(f.ctx))
	if len(f.mail.sent) != 2 || !strings.Contains(f.mail.sent[0].Body, "sign in once") {
		t.Fatalf("mail: %+v", f.mail.sent)
	}
	week := func() {
		f.in(acme.ID, func(tx *db.Tx) error {
			_, err := tx.Exec(f.ctx, `UPDATE users SET warned_at = warned_at - interval '8 days' WHERE tenant_id = $1`, tx.Tenant)
			return err
		})
	}
	week()
	f.in(acme.ID, func(tx *db.Tx) error { // Bob came back
		_, err := tx.Exec(f.ctx, `UPDATE users SET last_login_at = now() WHERE tenant_id = $1 AND id = $2`, tx.Tenant, bob.ID)
		return err
	})
	run()
	active(3) // Olga as the last owner, Bob, and the one whom the directory manages
	if f.read(acme.ID, ada.ID).Status != "suspended" {
		t.Fatal("Ada's unused account is not suspended")
	}
	f.in(acme.ID, func(tx *db.Tx) error { // an administrator brings her back: she is warned again before anything happens
		u, err := directory.GetUser(f.ctx, tx, ada.ID)
		if err != nil {
			return err
		}
		u.Status = "active"
		_, err = f.OAuth.Authn.Dir.UpdateUser(f.ctx, tx, u)
		return err
	})
	run()
	active(4)
}

// Old names and addresses leave the audit log; the records stay and the chain still verifies.
func TestForget(t *testing.T) {
	f := setup(t)
	acme := f.tenant("acme", "")
	old := uuid.Must(uuid.NewV7())
	ms := time.Now().Add(-100 * 24 * time.Hour).UnixMilli()
	for i := range 6 {
		old[i] = byte(ms >> (8 * (5 - i)))
	}
	f.in(acme.ID, func(tx *db.Tx) error {
		_, err := tx.Exec(f.ctx, `WITH e AS (SELECT id, commitment FROM audit_events WHERE tenant_id = $1 AND commitment IS NOT NULL LIMIT 1),
			i AS (INSERT INTO audit_events (tenant_id, id, type, actor, target, outcome, data, commitment) SELECT $1, $2, 'x', '', '', 'ok', '{}', commitment FROM e)
			INSERT INTO audit_personal (tenant_id, event_id, user_id, salt, data) SELECT $1, $2, p.user_id, p.salt, p.data FROM audit_personal p JOIN e ON e.id = p.event_id WHERE p.tenant_id = $1`, tx.Tenant, old)
		if err != nil {
			return err
		}
		_, err = audit.Seal(f.ctx, tx)
		return err
	})
	all := f.count(acme.ID, `SELECT count(*) FROM audit_personal WHERE tenant_id = $1`)
	now, err := tenant.BySlug(f.ctx, f.d, "acme")
	f.ok(err)
	f.ok(Cleanup(f.ctx, f.d, now))
	if n := f.count(acme.ID, `SELECT count(*) FROM audit_personal WHERE tenant_id = $1`); n != all {
		t.Fatal("something was erased without the setting")
	}
	now.Settings.Audit.PersonalDays = 90
	f.ok(Cleanup(f.ctx, f.d, now))
	if n := f.count(acme.ID, `SELECT count(*) FROM audit_personal WHERE tenant_id = $1`); n != all-1 {
		t.Fatalf("%d of %d are left", n, all)
	}
	f.in(acme.ID, func(tx *db.Tx) error {
		r, err := audit.Verify(f.ctx, tx, nil)
		if !r.OK || r.Erased != 1 {
			t.Errorf("%+v", r)
		}
		return err
	})
}

// A person's own data names every table that knows them, and holds no secret.
func TestPersonalData(t *testing.T) {
	f := setup(t)
	acme := f.tenant("acme", "")
	u, other := f.person(acme.ID, "ada"), f.person(acme.ID, "bob")
	f.in(acme.ID, func(tx *db.Tx) error {
		if err := f.OAuth.Authn.SetPassword(f.ctx, tx, u, "correct horse battery staple", false); err != nil {
			return err
		}
		if _, _, err := session.Create(f.ctx, tx, session.New{UserID: u.ID, AMR: []string{"pwd"}, AAL: 1, Idle: time.Hour, Max: time.Hour}); err != nil {
			return err
		}
		if _, err := tx.Exec(f.ctx, `INSERT INTO decision_log (tenant_id, client_id, principal, action, object, result, reason, revision) VALUES ($1, 'crm', $2, 'read', 'document:7', 'deny', 'no permit', 1), ($1, 'crm', $3, 'read', 'document:8', 'deny', 'no permit', 1)`, tx.Tenant, u.ID.String(), other.ID.String()); err != nil {
			return err
		}
		raw, err := PersonalData(f.ctx, tx, u.ID)
		if err != nil {
			return err
		}
		var d map[string]json.RawMessage
		if err := json.Unmarshal(raw, &d); err != nil {
			return err
		}
		for _, no := range []string{"argon2id", `"hash"`, "secret", other.ID.String(), "bob@", "document:8"} {
			if strings.Contains(string(raw), no) {
				t.Errorf("it holds %s", no)
			}
		}
		for _, yes := range []string{"ada@example.com", `"amr"`, "user.created", "192.0.2.7", "document:7"} {
			if !strings.Contains(string(raw), yes) {
				t.Errorf("it lacks %s:\n%s", yes, raw)
			}
		}
		// Whoever adds a table that names people decides here whether they get to see it.
		tables, err := db.Column[string](f.ctx, tx, `SELECT DISTINCT table_name FROM information_schema.columns WHERE table_schema = 'public' AND column_name IN ('user_id', 'requester_id', 'delegator_id', 'principal_id', 'principal')`)
		for _, name := range tables {
			if slices.Contains([]string{"clients", "one_time_tokens", "recovery_codes", "audit_personal"}, name) { // machines, secrets, and in activity
				continue
			}
			if !slices.ContainsFunc(about, func(a struct{ name, sql string }) bool { return strings.Contains(a.sql, " "+name+" ") }) {
				t.Errorf("table %s is not in a person's data", name)
			}
		}
		return err
	})
}

// Whoever depends on a secret or token hears of its end while there is time, and not every hour.
func TestRemind(t *testing.T) {
	f := setup(t)
	acme := f.tenant("acme", "olga@acme.test")
	day := func(n int) string { return time.Now().UTC().AddDate(0, 0, n).Format(time.DateOnly) }
	f.in(acme.ID, func(tx *db.Tx) error {
		if _, err := tx.Exec(f.ctx, `UPDATE users SET status = 'active', email_verified = true WHERE tenant_id = $1`, tx.Tenant); err != nil {
			return err
		}
		for slug, until := range map[string]string{"soon": day(20), "later": day(90), "over": day(-3), "never": ""} {
			set := map[string]any{"issuer": "https://" + slug + ".test"}
			if until != "" {
				set["secret_expires_on"] = until
			}
			if _, err := tx.Exec(f.ctx, `INSERT INTO connections (tenant_id, slug, kind, name, settings, secret) VALUES ($1, $2, 'oidc', $2, $3, '\x00')`, tx.Tenant, slug, set); err != nil {
				return err
			}
		}
		ada, robot := f.person(acme.ID, "ada"), directory.User{Username: "robot", Kind: "service"}
		robot, err := f.OAuth.Authn.Dir.CreateUser(f.ctx, tx, robot)
		if err != nil {
			return err
		}
		for _, x := range []struct {
			user      uuid.UUID
			name      string
			made, end int
		}{{ada.ID, "mine", -80, 10}, {robot.ID, "sync", -300, 13}, {robot.ID, "short", -1, 6}, {robot.ID, "far", -10, 80}} {
			if _, err := tx.Exec(f.ctx, `INSERT INTO api_tokens (tenant_id, hash, user_id, name, scopes, created_at, expires_at) VALUES ($1, sha256($3::text::bytea), $2, $3::text, '{admin}', now() + make_interval(days => $4), now() + make_interval(days => $5))`, tx.Tenant, x.user, x.name, x.made, x.end); err != nil {
				return err
			}
		}
		return nil
	})
	for range 2 {
		_, err := f.Jobs(f.ctx, true)
		f.ok(err)
		f.ok(f.Deliver(f.ctx))
	}
	letters := func(want ...string) {
		t.Helper()
		f.mail.Lock()
		defer f.mail.Unlock()
		var got []string
		for _, m := range f.mail.sent {
			if strings.Contains(m.Subject, "expires soon") {
				got = append(got, m.To+": "+strings.SplitN(m.Body, "\n", 2)[0])
			}
		}
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("%q", got)
		}
	}
	sync := "olga@acme.test: The API token “sync” of robot expires. Programs that use it stop working then."
	soon := "olga@acme.test: The secret of the identity provider soon expires. After that nobody can sign in through it."
	mine := "ada@example.com: The API token “mine” of ada expires. Programs that use it stop working then."
	letters(mine, sync, soon)
	if n := f.count(acme.ID, `SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND type IN ('token.expiring', 'connection.secret_expiring')`); n != 3 {
		t.Error(n, "events")
	}
	f.in(acme.ID, func(tx *db.Tx) error { // a week later: the provider again, the tokens not
		_, err := tx.Exec(f.ctx, `UPDATE marks SET at = now() - interval '8 days' WHERE tenant_id = $1 AND name LIKE 'expiring:%'`, tx.Tenant)
		return err
	})
	_, err := f.Jobs(f.ctx, true)
	f.ok(err)
	f.ok(f.Deliver(f.ctx))
	letters(mine, sync, soon, soon)
}
