package authz

import (
	"strings"
	"testing"
)

func TestPermissionCatalog(t *testing.T) {
	seen := map[string]bool{}
	for _, p := range Permissions() {
		typ, act, _ := strings.Cut(p.ID, ":")
		if p.Name == "" || p.Category == "" || p.Description == "" || p.Description != Management[typ][act] {
			t.Errorf("%+v", p)
		}
		seen[p.ID] = true
	}
	for typ, acts := range Management {
		for act := range acts {
			if !seen[typ+":"+act] {
				t.Errorf("%s:%s is not in the catalog", typ, act)
			}
		}
	}
	m := Model{Types: map[string]Type{"doc_file": {Actions: map[string][]string{"read_all": {"viewer"}}}}}
	if p := m.Permissions("docs", "Docs"); len(p) != 1 || p[0].ID != "docs.doc_file:read_all" || p[0].Name != "Read all" || p[0].Resource != "Doc file" {
		t.Errorf("%+v", p)
	}
}
