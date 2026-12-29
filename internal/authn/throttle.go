package authn

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/bloopdex/wardreeve/internal/db"
	"github.com/google/uuid"
)

// ErrThrottled refuses an attempt before it is looked at.
type ErrThrottled struct{ Until time.Time }

func (e ErrThrottled) Error() string {
	return fmt.Sprintf("Too many attempts. Try again in %s.", human(time.Until(e.Until)))
}

func human(d time.Duration) string {
	switch {
	case d < 90*time.Second:
		return fmt.Sprintf("%d seconds", max(1, int(d.Seconds()+0.99)))
	case d < 90*time.Minute:
		return fmt.Sprintf("%d minutes", int(d.Minutes()+0.99))
	default:
		return fmt.Sprintf("%d hours", int(d.Hours()+0.99))
	}
}

// reserve counts one attempt at guessing the secret behind key, before the secret is checked, so
// that parallel guesses cannot outrun the count (AN-03). free attempts have no delay; after them
// it doubles from one second to 15 minutes. At 100 the key is closed for a day.
//
// No pause is written as the epoch, not as now(): that is when a transaction began, so the now() of
// another one could lie a moment in the future and look like a pause.
func reserve(ctx context.Context, d *db.DB, tenant uuid.UUID, key string, free int) error {
	var fails int
	var until *time.Time // set if the attempt was refused, even if the pause ended while it waited for the row
	err := d.InTenant(ctx, tenant, func(tx *db.Tx) error {
		return tx.QueryRow(ctx, `INSERT INTO throttles AS t (tenant_id, key, fails, last_at, blocked_until) VALUES ($1, $2, 1, now(), 'epoch')
			ON CONFLICT (tenant_id, key) DO UPDATE SET
			  fails = CASE WHEN t.blocked_until > now() THEN t.fails WHEN t.last_at < now() - interval '24 hours' THEN 1 ELSE t.fails + 1 END,
			  last_at = CASE WHEN t.blocked_until > now() THEN t.last_at ELSE now() END,
			  blocked_until = CASE
			    WHEN t.blocked_until > now() THEN t.blocked_until
			    WHEN t.last_at < now() - interval '24 hours' OR t.fails + 1 <= $3 THEN 'epoch'
			    WHEN t.fails + 1 >= 100 THEN now() + interval '24 hours'
			    ELSE now() + make_interval(secs => least(900, power(2, least(t.fails - $3, 10)))) END
			RETURNING new.fails, CASE WHEN old.blocked_until > now() THEN old.blocked_until END`, tenant, key, free).Scan(&fails, &until)
	})
	if err != nil {
		return err
	}
	if until != nil {
		return ErrThrottled{*until}
	}
	return nil
}

// clear forgets failed attempts after a success.
func clear(ctx context.Context, tx *db.Tx, keys ...string) error {
	_, err := tx.Exec(ctx, `DELETE FROM throttles WHERE tenant_id = $1 AND key = ANY($2)`, tx.Tenant, keys)
	return err
}

// recentFails reads the number of failures on a key.
func recentFails(ctx context.Context, tx *db.Tx, key string) (int, error) {
	n, err := db.Column[int](ctx, tx, `SELECT fails FROM throttles WHERE tenant_id = $1 AND key = $2 AND last_at > now() - interval '24 hours'`, tx.Tenant, key)
	if err != nil || len(n) == 0 {
		return 0, err
	}
	return n[0], nil
}

// isThrottled reports whether err refuses for too many attempts.
func isThrottled(err error) bool { return errors.As(err, new(ErrThrottled)) }
