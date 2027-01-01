package authz

import (
	"cmp"
	"slices"
)

const TestModel, TestPolicies = testModel, testPolicies

// Contents returns all that a replica knows, for comparison.
func (r *Replica) Contents() []any {
	version := 0
	if r.set != nil {
		version = r.set.Version
	}
	// What has ended is not a difference: the feed says so only when it is cleaned up.
	ts := slices.DeleteFunc(r.state.Tuples(), func(t Tuple) bool { return t.ExpiresAt != nil })
	return []any{r.Revision, r.App, r.Tenant, r.status, r.zone.String(), version, r.text, r.state.Users, r.state.Groups, r.state.Roles, ts}
}

// Tuples returns every tuple, sorted.
func (s *State) Tuples() []Tuple {
	var out []Tuple
	for _, m := range s.bySubj {
		for _, t := range m {
			out = append(out, t)
		}
	}
	slices.SortFunc(out, func(a, b Tuple) int { return cmp.Compare(a.String(), b.String()) })
	return out
}
