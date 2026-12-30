package api

import (
	"encoding/json"
	"net/http"
	"net/url"
	"testing"

	"github.com/google/uuid"

	"github.com/bloopdex/wardreeve/internal/directory"
)

// Whatever a provisioning system sends as a change to a person is refused or changes only what SCIM may
// change: never who it is, its attributes, or that a phone number was proved.
func FuzzSCIM(f *testing.F) {
	for _, s := range []string{`{}`, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"Replace","path":"active","value":"False"},{"op":"add","value":{"userName":"b","name":{"givenName":"x"},"emails":[{"value":"a@b","primary":true}]}}]}`,
		`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"remove","path":"emails[type eq \"work\"].value"},{"op":"add","path":"phoneNumbers","value":[{"value":"tel:+1 (2)"}]}]}`, `userName eq "a\"b"`, `emails[type eq "work"].value eq "\ud800"`} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		filter(&http.Request{URL: &url.URL{RawQuery: url.Values{"filter": {s}}.Encode()}})
		var b obj
		if json.Unmarshal([]byte(s), &b) != nil {
			return
		}
		was := directory.User{ID: uuid.Max, Kind: "human", Username: "ann", Status: "invited", ManagedBy: scimManaged, PhoneVerified: false}
		for _, change := range []func(*directory.User) error{func(u *directory.User) error { return fillUser(u, b) }, func(u *directory.User) error {
			return patches(b, func(op, path string, v any) error { return patchUser(u, op, path, v) })
		}} {
			u := was
			if change(&u) != nil {
				continue
			}
			if u.Username == "" || u.ID != was.ID || u.Kind != was.Kind || u.ManagedBy != was.ManagedBy || u.Attributes != nil || u.PhoneVerified || u.Status != "invited" && u.Status != "suspended" && u.Status != "active" {
				t.Fatalf("%+v", u)
			}
		}
	})
}
