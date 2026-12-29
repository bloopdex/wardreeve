//! EXP-01 (research only): the Rust Cedar evaluator behind a tiny linear-memory ABI, to be hosted by wazero.
use cedar_policy::*;
use serde_json::Value;
use std::{cell::OnceCell, str::FromStr};

struct Engine { ps: PolicySet, schema: Schema, auth: Authorizer, act: EntityUid }
thread_local!(static E: OnceCell<Engine> = const { OnceCell::new() });

#[unsafe(no_mangle)]
pub extern "C" fn alloc(n: usize) -> *mut u8 { Box::leak(vec![0u8; n].into_boxed_slice()).as_mut_ptr() }
unsafe fn take(p: *mut u8, n: usize) -> Vec<u8> { unsafe { Vec::from_raw_parts(p, n, n) } }

#[unsafe(no_mangle)]
pub unsafe extern "C" fn init(p: *mut u8, pn: usize, s: *mut u8, sn: usize) -> i32 {
    let (p, s) = unsafe { (String::from_utf8(take(p, pn)).unwrap(), String::from_utf8(take(s, sn)).unwrap()) };
    let (schema, _) = Schema::from_cedarschema_str(&s).unwrap();
    let ps = PolicySet::from_str(&p).unwrap();
    let act = EntityUid::from_str("Action::\"approve\"").unwrap();
    E.with(|e| e.set(Engine { ps, schema, auth: Authorizer::new(), act }).is_ok()) as i32
}

/// Input: {"p":"u1","r":"d1","entities":[..],"context":{..}}. 1 allow, 0 deny, 2 indeterminate (any policy error), 3 bad input.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn check(p: *mut u8, n: usize) -> i32 {
    let raw = unsafe { take(p, n) };
    E.with(|e| {
        let e = e.get().unwrap();
        let run = || -> Option<i32> {
            let mut v: Value = serde_json::from_slice(&raw).ok()?;
            let ents = Entities::from_json_value(v["entities"].take(), Some(&e.schema)).ok()?;
            let ctx = Context::from_json_value(v["context"].take(), Some((&e.schema, &e.act))).ok()?;
            let id = |t: &str, i: &Value| EntityUid::from_str(&format!("{t}::\"{}\"", i.as_str()?)).ok();
            let q = Request::new(id("User", &v["p"])?, e.act.clone(), id("Document", &v["r"])?, ctx, Some(&e.schema)).ok()?;
            let r = e.auth.is_authorized(&q, &e.ps, &ents);
            Some(if r.diagnostics().errors().next().is_some() { 2 } else { (r.decision() == Decision::Allow) as i32 })
        };
        run().unwrap_or(3)
    })
}
