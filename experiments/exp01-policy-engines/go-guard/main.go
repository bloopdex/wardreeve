// EXP-01b (research only): can cedar-go alone (no Rust, no WASM) close the erroring-forbid hole?
// usage: go run . ../corpus.json ../policy.cedar ../schema.cedarschema
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"time"

	cedar "github.com/cedar-policy/cedar-go"
	xast "github.com/cedar-policy/cedar-go/x/exp/ast"
	"github.com/cedar-policy/cedar-go/x/exp/schema"
	"github.com/cedar-policy/cedar-go/x/exp/schema/validate"
)

type Case struct {
	Principal struct {
		ID, Tenant, Department string
		Groups                 []string
	}
	Resource struct {
		ID, Tenant, Department, State, Submitter, Viewers string
		Amount                                            int64
		LegalHold                                         bool
	}
	Context struct {
		AAL, Approvals int64
		DeviceTrusted  bool
	}
	Expect bool
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

type decision string

// decide is the strict combiner: an Allow does not stand if any forbid policy failed to evaluate.
func decide(v *validate.Validator, ps *cedar.PolicySet, em cedar.EntityMap, rq cedar.Request) decision {
	if v != nil {
		if v.Entities(em) != nil || v.Request(rq) != nil {
			return "indeterminate (input rejected)"
		}
	}
	d, diag := cedar.Authorize(ps, em, rq)
	for _, e := range diag.Errors {
		if ps.Get(e.PolicyID).Effect() == cedar.Forbid {
			return "indeterminate (forbid errored)"
		}
	}
	if d == cedar.Allow {
		return "allow"
	}
	return "deny"
}

func build(c Case, omit bool) (cedar.EntityMap, cedar.Request) {
	u, d := cedar.NewEntityUID("User", cedar.String(c.Principal.ID)), cedar.NewEntityUID("Document", cedar.String(c.Resource.ID))
	em := cedar.EntityMap{}
	var gs []cedar.EntityUID
	for _, g := range c.Principal.Groups {
		id := cedar.NewEntityUID("Group", cedar.String(g))
		gs = append(gs, id)
		em[id] = cedar.Entity{UID: id}
	}
	em[u] = cedar.Entity{UID: u, Parents: cedar.NewEntityUIDSet(gs...), Attributes: cedar.NewRecord(cedar.RecordMap{
		"tenant": cedar.String(c.Principal.Tenant), "department": cedar.String(c.Principal.Department)})}
	a := cedar.RecordMap{"tenant": cedar.String(c.Resource.Tenant), "department": cedar.String(c.Resource.Department), "state": cedar.String(c.Resource.State),
		"amount": cedar.Long(c.Resource.Amount), "legalHold": cedar.Boolean(c.Resource.LegalHold),
		"submitter": cedar.NewEntityUID("User", cedar.String(c.Resource.Submitter)), "viewers": cedar.NewEntityUID("Group", cedar.String(c.Resource.Viewers))}
	if omit {
		delete(a, "legalHold")
	}
	em[d] = cedar.Entity{UID: d, Attributes: cedar.NewRecord(a)}
	return em, cedar.Request{Principal: u, Action: cedar.NewEntityUID("Action", "approve"), Resource: d, Context: cedar.NewRecord(cedar.RecordMap{
		"aal": cedar.Long(c.Context.AAL), "approvals": cedar.Long(c.Context.Approvals), "deviceTrusted": cedar.Boolean(c.Context.DeviceTrusted)})}
}

func main() {
	var corpus struct{ Cases []Case }
	if err := json.Unmarshal(must(os.ReadFile(os.Args[1])), &corpus); err != nil {
		panic(err)
	}
	src := must(os.ReadFile(os.Args[2]))
	ps := must(cedar.NewPolicySetFromBytes("policy.cedar", src))
	var s schema.Schema
	if err := s.UnmarshalCedar(must(os.ReadFile(os.Args[3]))); err != nil {
		panic(err)
	}
	v := validate.New(must(s.Resolve()), validate.WithStrict())
	check := func(name, text string) {
		p := must(cedar.NewPolicySetFromBytes(name, []byte(text)))
		res := "accepted"
		for id, x := range p.All() {
			if err := v.Policy(string(id), (*xast.Policy)(x.AST())); err != nil {
				res = "rejected: " + err.Error()
			}
		}
		fmt.Printf("publish-time check  %-28s %s\n", name, res)
	}
	check("reference policy", string(src))
	check("misspelled attribute", `forbid(principal, action, resource) when { resource.legalHodl };`)
	check("wrong type", `forbid(principal, action, resource) when { resource.amount == "5" };`)
	check("possible overflow", `forbid(principal, action, resource) when { resource.amount * 9 > 5 };`)

	var probe Case
	for _, c := range corpus.Cases {
		if c.Expect {
			probe = c
			break
		}
	}
	for name, val := range map[string]*validate.Validator{"runtime input check on ": v, "runtime input check off": nil} {
		em, rq := build(probe, true)
		got := decide(val, ps, em, rq)
		bad := 0
		var ds []time.Duration
		for round := range 5 {
			for _, c := range corpus.Cases {
				t := ticks()
				em, rq := build(c, false)
				r := decide(val, ps, em, rq)
				el := since(t)
				if round > 0 {
					ds = append(ds, el)
				} else if (r == "allow") != c.Expect {
					bad++
				}
			}
		}
		slices.Sort(ds)
		p := func(q float64) float64 { return float64(ds[int(float64(len(ds)-1)*q)].Nanoseconds()) / 1000 }
		fmt.Printf("%s  mismatches %d/%d  us p50 %.1f p95 %.1f p99 %.1f | missing legalHold -> %s\n", name, bad, len(corpus.Cases), p(.5), p(.95), p(.99), got)
	}
	em, rq := build(probe, false)
	d := em[rq.Resource]
	m := d.Attributes.Map()
	m["amount"] = cedar.Long(1 << 62)
	d.Attributes = cedar.NewRecord(m)
	em[rq.Resource] = d
	over := must(cedar.NewPolicySetFromBytes("p", []byte(`permit(principal, action, resource); forbid(principal, action, resource) when { resource.amount * 9 > 5 };`)))
	raw, _ := cedar.Authorize(over, em, rq)
	fmt.Printf("overflowing forbid on valid input: plain Cedar -> %v, strict combiner -> %s\n", raw, decide(v, over, em, rq))
}
