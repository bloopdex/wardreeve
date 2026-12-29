// EXP-01 (research only): one policy, one corpus, several engines called from Go.
// usage: go run . ../corpus.json ../policy.cedar ../schema.cedarschema ../policy.rego <cedar.wasm> [openfga-url]
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"time"

	"github.com/casbin/casbin/v2"
	"github.com/casbin/casbin/v2/model"
	cedar "github.com/cedar-policy/cedar-go"
	"github.com/open-policy-agent/opa/v1/rego"
	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
	"github.com/tetratelabs/wazero/imports/wasi_snapshot_preview1"
)

type M = map[string]any
type Case struct {
	Principal struct {
		ID, Tenant, Department string
		Direct, Groups         []string
	}
	Resource struct {
		ID, Tenant, Department, State, Submitter, Viewers string
		Amount                                            int
		LegalHold                                         bool
	}
	Context M
	Expect  bool
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func slice(c Case, omitHold bool) []M {
	parents := []M{}
	for _, g := range c.Principal.Groups {
		parents = append(parents, M{"type": "Group", "id": g})
	}
	attrs := M{"tenant": c.Resource.Tenant, "department": c.Resource.Department, "state": c.Resource.State, "amount": c.Resource.Amount,
		"legalHold": c.Resource.LegalHold, "submitter": M{"__entity": M{"type": "User", "id": c.Resource.Submitter}},
		"viewers": M{"__entity": M{"type": "Group", "id": c.Resource.Viewers}}}
	if omitHold {
		delete(attrs, "legalHold")
	}
	return []M{
		{"uid": M{"type": "User", "id": c.Principal.ID}, "attrs": M{"tenant": c.Principal.Tenant, "department": c.Principal.Department}, "parents": parents},
		{"uid": M{"type": "Document", "id": c.Resource.ID}, "attrs": attrs, "parents": []M{}},
	}
}

type engine struct {
	name  string
	prep  func(Case) any // untimed marshalling the caller would have to do anyway
	check func(any) string
}

func run(e engine, cases []Case, rounds int) {
	inputs := make([]any, len(cases))
	for i, c := range cases {
		inputs[i] = e.prep(c)
	}
	var d []time.Duration
	bad := 0
	for r := 0; r <= rounds; r++ {
		for i, c := range cases {
			t := ticks()
			got := e.check(inputs[i])
			el := since(t)
			if r == 0 {
				if (got == "allow") != c.Expect {
					bad++
				}
			} else {
				d = append(d, el)
			}
		}
	}
	slices.Sort(d)
	p := func(q float64) float64 { return float64(d[int(float64(len(d)-1)*q)].Nanoseconds()) / 1000 }
	fmt.Printf("%-34s mismatches %d/%d   us p50 %7.1f  p95 %7.1f  p99 %7.1f\n", e.name, bad, len(cases), p(.5), p(.95), p(.99))
}

func main() {
	a := os.Args
	var corpus struct {
		GroupParents map[string][]string
		Cases        []Case
	}
	if err := json.Unmarshal(must(os.ReadFile(a[1])), &corpus); err != nil {
		panic(err)
	}
	cases := corpus.Cases
	var probe Case
	for _, c := range cases {
		if c.Expect {
			probe = c
			break
		}
	}
	ctx := context.Background()

	// cedar-go
	ps := must(cedar.NewPolicySetFromBytes("policy.cedar", must(os.ReadFile(a[2]))))
	type cg struct {
		ents []byte
		ctx  []byte
		p, r string
	}
	cedarGo := func(in any) string {
		x := in.(cg)
		var em cedar.EntityMap
		var rec cedar.Record
		if json.Unmarshal(x.ents, &em) != nil || json.Unmarshal(x.ctx, &rec) != nil {
			return "bad input"
		}
		dec, diag := cedar.Authorize(ps, em, cedar.Request{Principal: cedar.NewEntityUID("User", cedar.String(x.p)),
			Action: cedar.NewEntityUID("Action", "approve"), Resource: cedar.NewEntityUID("Document", cedar.String(x.r)), Context: rec})
		s := "deny"
		if dec == cedar.Allow {
			s = "allow"
		}
		if len(diag.Errors) > 0 {
			s += fmt.Sprintf(" (errors: %d)", len(diag.Errors))
		}
		return s
	}
	cgPrep := func(omit bool) func(Case) any {
		return func(c Case) any {
			return cg{must(json.Marshal(slice(c, omit))), must(json.Marshal(c.Context)), c.Principal.ID, c.Resource.ID}
		}
	}
	run(engine{"cedar-go 1.9.5 (json+eval)", cgPrep(false), cedarGo}, cases, 4)
	fmt.Println("   probe missing legalHold:", cedarGo(cgPrep(true)(probe)))

	// Rust Cedar in WASM under wazero
	rt := wazero.NewRuntime(ctx)
	wasi_snapshot_preview1.MustInstantiate(ctx, rt)
	t0 := time.Now()
	mod := must(rt.CompileModule(ctx, must(os.ReadFile(a[5]))))
	tc := time.Since(t0)
	t0 = time.Now()
	in := must(rt.InstantiateModule(ctx, mod, wazero.NewModuleConfig().WithStartFunctions("_initialize")))
	put := func(b []byte) (uint64, uint64) {
		p := must(in.ExportedFunction("alloc").Call(ctx, uint64(len(b))))[0]
		in.Memory().Write(uint32(p), b)
		return p, uint64(len(b))
	}
	p1, n1 := put(must(os.ReadFile(a[2])))
	p2, n2 := put(must(os.ReadFile(a[3])))
	must(in.ExportedFunction("init").Call(ctx, p1, n1, p2, n2))
	fmt.Printf("wazero: compile module %v, instantiate+load policy %v, linear memory %d KiB\n", tc.Round(time.Millisecond), time.Since(t0).Round(time.Microsecond), in.Memory().Size()/1024)
	var chk api.Function = in.ExportedFunction("check")
	wasm := func(in any) string {
		p, n := put(in.([]byte))
		return []string{"deny", "allow", "indeterminate", "rejected"}[must(chk.Call(ctx, p, n))[0]]
	}
	wPrep := func(omit bool) func(Case) any {
		return func(c Case) any {
			return must(json.Marshal(M{"p": c.Principal.ID, "r": c.Resource.ID, "entities": slice(c, omit), "context": c.Context}))
		}
	}
	run(engine{"Rust Cedar 4.16 in wazero (json+eval)", wPrep(false), wasm}, cases, 4)
	fmt.Println("   probe missing legalHold:", wasm(wPrep(true)(probe)), "| linear memory after run", in.Memory().Size()/1024, "KiB")

	// OPA as a library
	pq := must(rego.New(rego.Query("data.aegis.allow"), rego.Module("policy.rego", string(must(os.ReadFile(a[4]))))).PrepareForEval(ctx))
	opaPrep := func(omit bool) func(Case) any {
		return func(c Case) any {
			res := M{"id": c.Resource.ID, "tenant": c.Resource.Tenant, "department": c.Resource.Department, "state": c.Resource.State,
				"amount": c.Resource.Amount, "legalHold": c.Resource.LegalHold, "submitter": c.Resource.Submitter, "viewers": c.Resource.Viewers}
			if omit {
				delete(res, "legalHold")
			}
			g := []any{}
			for _, x := range c.Principal.Groups {
				g = append(g, x)
			}
			return M{"principal": M{"id": c.Principal.ID, "tenant": c.Principal.Tenant, "department": c.Principal.Department, "groups": g}, "resource": res, "context": c.Context}
		}
	}
	opa := func(in any) string {
		rs, err := pq.Eval(ctx, rego.EvalInput(in))
		if err != nil {
			return "error"
		}
		if rs.Allowed() {
			return "allow"
		}
		return "deny"
	}
	run(engine{"OPA 1.23.3 library (map input)", opaPrep(false), opa}, cases, 4)
	fmt.Println("   probe missing legalHold:", opa(opaPrep(true)(probe)))

	// Casbin: ABAC matcher plus its own role graph; attributes passed as a map
	m := must(model.NewModelFromString(`
[request_definition]
r = sub, obj, ctx
[policy_definition]
p = role, eft
[role_definition]
g = _, _
[policy_effect]
e = some(where (p.eft == allow)) && !some(where (p.eft == deny))
[matchers]
m = (p.eft == "allow" && g(r.sub.id, p.role) && g(r.sub.id, r.obj.viewers) && r.sub.tenant == r.obj.tenant && r.sub.department == r.obj.department && r.obj.state == "submitted" && r.ctx.aal >= 2 && (r.obj.amount <= 10000 || r.ctx.approvals >= 1)) || (p.eft == "deny" && (r.obj.legalHold || r.sub.id == r.obj.submitter || !r.ctx.deviceTrusted))
`))
	ce := must(casbin.NewEnforcer(m))
	must(ce.AddPolicy("approvers", "allow"))
	must(ce.AddPolicy("*", "deny"))
	for g, ps := range corpus.GroupParents {
		for _, p := range ps {
			_, _ = ce.AddGroupingPolicy(g, p)
		}
	}
	seen := map[string]bool{}
	for _, c := range cases {
		if !seen[c.Principal.ID] {
			seen[c.Principal.ID] = true
			for _, g := range c.Principal.Direct {
				_, _ = ce.AddGroupingPolicy(c.Principal.ID, g)
			}
		}
	}
	cb := func(in any) string {
		x := in.(M)
		ok, err := ce.Enforce(x["principal"], x["resource"], x["context"])
		if err != nil {
			return "error: " + err.Error()
		}
		if ok {
			return "allow"
		}
		return "deny"
	}
	run(engine{"Casbin 2.135 (own role graph)", opaPrep(false), cb}, cases, 4)
	fmt.Println("   probe missing legalHold:", cb(opaPrep(true)(probe)))

	if len(a) > 6 {
		openfga(a[6], corpus.GroupParents, cases, probe)
	}
}

func post(u string, body any) (int, M) {
	res := must(http.Post(u, "application/json", bytes.NewReader(must(json.Marshal(body)))))
	defer res.Body.Close()
	var out M
	b, _ := io.ReadAll(res.Body)
	_ = json.Unmarshal(b, &out)
	return res.StatusCode, out
}

// OpenFGA: relations stored in the engine; every attribute must arrive as condition context.
func openfga(base string, parents map[string][]string, cases []Case, probe Case) {
	_, s := post(base+"/stores", M{"name": "exp01"})
	st := base + "/stores/" + s["id"].(string)
	this := M{"this": M{}}
	cu := func(r string) M { return M{"computedUserset": M{"relation": r}} }
	str, num, boolean := M{"type_name": "TYPE_NAME_STRING"}, M{"type_name": "TYPE_NAME_INT"}, M{"type_name": "TYPE_NAME_BOOL"}
	code, mdl := post(st+"/authorization-models", M{"schema_version": "1.1",
		"type_definitions": []M{
			{"type": "user"},
			{"type": "group", "relations": M{"member": this}, "metadata": M{"relations": M{"member": M{"directly_related_user_types": []M{{"type": "user"}, {"type": "group", "relation": "member"}}}}}},
			{"type": "document",
				"relations": M{"viewer": this, "approver": this, "submitter": this, "gate": this,
					"approve": M{"difference": M{"base": M{"intersection": M{"child": []M{cu("viewer"), cu("approver"), cu("gate")}}}, "subtract": cu("submitter")}}},
				"metadata": M{"relations": M{
					"viewer":    M{"directly_related_user_types": []M{{"type": "group", "relation": "member"}}},
					"approver":  M{"directly_related_user_types": []M{{"type": "group", "relation": "member"}}},
					"submitter": M{"directly_related_user_types": []M{{"type": "user"}}},
					"gate":      M{"directly_related_user_types": []M{{"type": "user", "wildcard": M{}, "condition": "gate"}}}, "approve": M{}}}},
		},
		"conditions": M{"gate": M{"name": "gate",
			"expression": `!legalHold && deviceTrusted && pt == rt && pd == rd && state == "submitted" && aal >= 2 && (amount <= 10000 || approvals >= 1)`,
			"parameters": M{"legalHold": boolean, "deviceTrusted": boolean, "pt": str, "rt": str, "pd": str, "rd": str, "state": str, "aal": num, "amount": num, "approvals": num}}}})
	if code >= 300 {
		panic(fmt.Sprint(mdl))
	}
	var tuples []M
	add := func(u, r, o string) M {
		t := M{"user": u, "relation": r, "object": o}
		tuples = append(tuples, t)
		return t
	}
	have := map[string]bool{}
	for g, ps := range parents {
		for _, p := range ps {
			if !have[g+p] {
				have[g+p] = true
				add("group:"+g+"#member", "member", "group:"+p)
			}
		}
	}
	for _, c := range cases {
		if !have[c.Principal.ID] {
			have[c.Principal.ID] = true
			for _, g := range c.Principal.Direct {
				add("user:"+c.Principal.ID, "member", "group:"+g)
			}
		}
		if d := c.Resource; !have[d.ID] {
			have[d.ID] = true
			add("group:"+d.Viewers+"#member", "viewer", "document:"+d.ID)
			add("group:approvers#member", "approver", "document:"+d.ID)
			add("user:"+d.Submitter, "submitter", "document:"+d.ID)
			add("user:*", "gate", "document:"+d.ID)["condition"] = M{"name": "gate"}
		}
	}
	for i := 0; i < len(tuples); i += 100 {
		if code, r := post(st+"/write", M{"writes": M{"tuple_keys": tuples[i:min(i+100, len(tuples))]}}); code != 200 {
			panic(fmt.Sprint(r))
		}
	}
	prep := func(omit bool) func(Case) any {
		return func(c Case) any {
			x := M{"legalHold": c.Resource.LegalHold, "deviceTrusted": c.Context["deviceTrusted"], "pt": c.Principal.Tenant, "rt": c.Resource.Tenant,
				"pd": c.Principal.Department, "rd": c.Resource.Department, "state": c.Resource.State, "aal": c.Context["aal"], "amount": c.Resource.Amount, "approvals": c.Context["approvals"]}
			if omit {
				delete(x, "legalHold")
			}
			return M{"tuple_key": M{"user": "user:" + c.Principal.ID, "relation": "approve", "object": "document:" + c.Resource.ID}, "context": x}
		}
	}
	chk := func(in any) string {
		code, r := post(st+"/check", in)
		if code != 200 {
			return fmt.Sprint("error ", code, " ", r["code"])
		}
		if r["allowed"] == true {
			return "allow"
		}
		return "deny"
	}
	run(engine{"OpenFGA 1.23.1 (loopback HTTP, memory)", prep(false), chk}, cases, 1)
	fmt.Println("   tuples:", len(tuples), " probe missing legalHold:", chk(prep(true)(probe)))
}
