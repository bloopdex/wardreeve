package api

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/bloopdex/wardreeve/internal/directory"
	"github.com/bloopdex/wardreeve/internal/oauth"
)

// Two people who change the same thing at the same time must not undo each other's work without noticing.
//
// Every change of an object waits for the one before it, so a merge patch is applied to what is there and not to
// what was there a moment ago. Whoever sends If-Match with the ETag of what they saw is refused if it has changed
// since (RFC 9110, section 13.1.1).

const noMatch = "this change does not take If-Match: nothing with an ETag is at its address"

// sibling is the endpoint that reads what rt changes, if there is one.
func (s *Server) sibling(rt *Route) *Route {
	if rt.Method == "GET" || rt.Method == "POST" {
		return nil
	}
	return s.reads[rt.Path]
}

// lock makes the changes of one object wait for each other until the transaction ends.
func (c *Call) lock(object string) error {
	_, err := c.Tx.Exec(c, `SELECT pg_advisory_xact_lock(hashtextextended('change' || $1::text || $2::text, 0))`, c.Tx.Tenant, strings.ToLower(object))
	return err
}

// object is the address of what a request is about. An application has two, and counts by its ID.
func (c *Call) object(rt *Route) string {
	var b strings.Builder
	for part := range strings.SplitSeq(strings.TrimPrefix(rt.Path, "/"), "/") {
		b.WriteByte('/')
		if name, ok := strings.CutPrefix(part, "{"); ok {
			if part = c.r.PathValue(strings.TrimSuffix(name, "}")); part == c.App.Slug && name == "app}" {
				part = c.App.ID.String()
			}
		}
		b.WriteString(part)
	}
	return b.String()
}

// unchanged waits for other changes of the object, and compares it with what the caller has seen.
func (c *Call) unchanged(rt *Route) error {
	want := c.r.Header.Get("If-Match")
	read := c.sibling(rt)
	if read == nil {
		if want != "" {
			return bad(noMatch)
		}
		return nil
	}
	if err := c.lock(c.object(rt)); err != nil {
		return err
	}
	if err := c.resolve(); err != nil { // again: this may have waited
		return err
	}
	if want == "" {
		return nil
	}
	if err := c.allowed(read); err != nil {
		return err
	}
	in := newInput(read)
	if err := decode(c.r, in, false); err != nil {
		return err
	}
	now, err := read.run(c, in)
	if err != nil {
		return err
	}
	have, err := etag(now)
	if err != nil {
		return err
	}
	for one := range strings.SplitSeq(want, ",") {
		// Proxies that compress an answer make its ETag a weak one.
		if one = strings.TrimPrefix(strings.TrimSpace(one), "W/"); one == "*" || one == have {
			return nil
		}
	}
	return problem(http.StatusPreconditionFailed, "changed", "Somebody else has changed this since you read it. Read it again, and then change it.")
}

// etag names a state of an object. What changes by itself, such as the time of the last sign-in, does not count.
func etag(v any) (string, error) {
	switch x := v.(type) {
	case directory.User:
		x.LastLoginAt = nil
		v = x
	case oauth.Client:
		x.LastUsedAt = nil
		v = x
	case Webhook:
		x.Failing = 0
		v = x
	}
	raw, err := json.Marshal(v)
	sum := sha256.Sum256(raw)
	return `"` + base64.RawURLEncoding.EncodeToString(sum[:15]) + `"`, err
}
