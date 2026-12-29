//! EXP-01 (research only): Cedar 4.16 against the reference corpus, plus the erroring-forbid probe.
use cedar_policy::*;
use serde_json::{Value, json};
use std::{str::FromStr, time::Instant};

fn uid(t: &str, id: &str) -> Value { json!({"__entity": {"type": t, "id": id}}) }

fn slice(c: &Value) -> Value {
    let (p, r) = (&c["principal"], &c["resource"]);
    // TC already computed by the caller: every ancestor is a direct parent.
    let parents: Vec<_> = p["groups"].as_array().unwrap().iter().map(|g| json!({"type":"Group","id":g})).collect();
    json!([
      {"uid":{"type":"User","id":p["id"]},"attrs":{"tenant":p["tenant"],"department":p["department"]},"parents":parents},
      {"uid":{"type":"Document","id":r["id"]},"parents":[],"attrs":{"tenant":r["tenant"],"department":r["department"],
        "state":r["state"],"amount":r["amount"],"legalHold":r["legalHold"],
        "submitter":uid("User", r["submitter"].as_str().unwrap()),"viewers":uid("Group", r["viewers"].as_str().unwrap())}}
    ])
}
fn eu(t: &str, id: &str) -> EntityUid { EntityUid::from_str(&format!("{t}::\"{id}\"")).unwrap() }
fn pct(v: &mut [u128], p: f64) -> f64 { v.sort_unstable(); v[((v.len() - 1) as f64 * p) as usize] as f64 / 1000.0 }

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let corpus: Value = serde_json::from_slice(&std::fs::read(&a[1]).unwrap()).unwrap();
    let src = std::fs::read_to_string(&a[2]).unwrap();
    let (schema, _) = Schema::from_cedarschema_str(&std::fs::read_to_string(&a[3]).unwrap()).unwrap();
    let ps = PolicySet::from_str(&src).unwrap();
    let v = Validator::new(schema.clone()).validate(&ps, ValidationMode::Strict);
    println!("strict validation passed: {}", v.validation_passed());
    let auth = Authorizer::new();
    let act = eu("Action", "approve");
    let (mut bad, mut errs, mut ev, mut full) = (0, 0, vec![], vec![]);
    let cases = corpus["cases"].as_array().unwrap();
    for round in 0..5 {
        for c in cases {
            let ent = slice(c);
            let t0 = Instant::now();
            let ents = Entities::from_json_value(ent, Some(&schema)).unwrap();
            let ctx = Context::from_json_value(c["context"].clone(), Some((&schema, &act))).unwrap();
            let q = Request::new(eu("User", c["principal"]["id"].as_str().unwrap()), act.clone(),
                eu("Document", c["resource"]["id"].as_str().unwrap()), ctx, Some(&schema)).unwrap();
            let t1 = Instant::now();
            let res = auth.is_authorized(&q, &ps, &ents);
            let t2 = Instant::now();
            if round > 0 { ev.push((t2 - t1).as_nanos()); full.push((t2 - t0).as_nanos()); }
            if round == 0 {
                errs += res.diagnostics().errors().count();
                if (res.decision() == Decision::Allow) != c["expect"].as_bool().unwrap() { bad += 1; }
            }
        }
    }
    println!("cases {} mismatches {} policy errors {}", cases.len(), bad, errs);
    println!("eval only  us p50 {:.1} p95 {:.1} p99 {:.1}", pct(&mut ev, 0.5), pct(&mut ev, 0.95), pct(&mut ev, 0.99));
    println!("json slice+eval us p50 {:.1} p95 {:.1} p99 {:.1}", pct(&mut full, 0.5), pct(&mut full, 0.95), pct(&mut full, 0.99));

    // Erroring forbid: the legalHold attribute never reached the slice and the caller did not validate it.
    let c = cases.iter().find(|c| c["expect"] == true).unwrap();
    let mut e = slice(c);
    e[1]["attrs"].as_object_mut().unwrap().remove("legalHold");
    let mk = |s: Option<&Schema>| Entities::from_json_value(e.clone(), s);
    println!("probe: slice missing legalHold, schema-checked load -> {}", if mk(Some(&schema)).is_err() { "REJECTED" } else { "accepted" });
    let ctx = Context::from_json_value(c["context"].clone(), None).unwrap();
    let q = Request::new(eu("User", c["principal"]["id"].as_str().unwrap()), act,
        eu("Document", c["resource"]["id"].as_str().unwrap()), ctx, None).unwrap();
    let r = auth.is_authorized(&q, &ps, &mk(None).unwrap());
    println!("probe: same slice, no schema check -> Cedar says {:?}, errors: {:?}", r.decision(),
        r.diagnostics().errors().map(|e| e.to_string()).collect::<Vec<_>>());
    // Aegis rule under test: Allow stands only if no forbid errored.
    let forbid_err = r.diagnostics().errors().any(|AuthorizationError::PolicyEvaluationError(e)|
        ps.policy(e.policy_id()).is_some_and(|p| p.effect() == Effect::Forbid));
    println!("probe: strict combiner -> {}", if r.decision() == Decision::Allow && forbid_err { "INDETERMINATE => deny" } else { "unchanged" });
}
