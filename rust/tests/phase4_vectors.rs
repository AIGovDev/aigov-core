//! Shared Phase 4 authorization vectors (contracts/phase4/vectors.json and rust_vectors.json), checked by the Rust verifiers. The Python
//! reference (python/tests/test_phase4_vectors.py) reads the same files and must reach the same verdict for every case.
use aigov_audit::authorization_hybrid::{
    revoked_ids, verify_approval, verify_authorization, Action, KnownState, Signed, Times,
};
use aigov_audit::crypto_trust::load_trust;
use chrono::{DateTime, Utc};
use serde_json::Value;
use std::collections::HashSet;

const PYTHON_VECTORS: &str = include_str!("../../contracts/phase4/vectors.json");
const RUST_VECTORS: &str = include_str!("../../contracts/phase4/rust_vectors.json");

fn signed(v: &Value) -> Signed {
    Signed {
        envelope: v["envelope"].clone(),
        payload: v["payload"].clone(),
    }
}

fn t(v: &Value) -> DateTime<Utc> {
    v.as_str().unwrap().parse().unwrap()
}

/// The verdict of one case: `Ok(serialised result)` on acceptance, `Err(reason)` on refusal.
fn run(case: &Value) -> Result<Value, String> {
    let i = &case["input"];
    let trust =
        load_trust(&i["trust"]).map_err(|e| format!("malformed trust: {}", e.reason.as_str()))?;
    let times = Times {
        now: t(&i["now"]),
        key_time: t(&i["key_time"]),
    };
    match case["kind"].as_str().unwrap() {
        "authorization" => {
            let action = Action {
                tenant: i["action"]["tenant"].as_str().unwrap(),
                tool_name: i["action"]["tool_name"].as_str().unwrap(),
                args_binding_hash: i["action"]["args_binding_hash"].as_str().unwrap(),
                executor_audience: i["action"]["executor_audience"].as_str().unwrap(),
            };
            let state = KnownState {
                revoked: i["revoked"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|x| x.as_str().unwrap().to_string())
                    .collect::<HashSet<_>>(),
                consumed: i["consumed"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|x| x.as_str().unwrap().to_string())
                    .collect::<HashSet<_>>(),
                revoked_approvals: HashSet::new(),
                current_epoch: None,
            };
            verify_authorization(
                &signed(&i["authorization"]),
                &signed(&i["approval"]),
                &trust,
                times,
                &action,
                &state,
            )?;
            Ok(Value::String("ok".into()))
        }
        "approval" => {
            let action = Action {
                tenant: i["action"]["tenant"].as_str().unwrap(),
                tool_name: i["action"]["tool_name"].as_str().unwrap(),
                args_binding_hash: i["action"]["args_binding_hash"].as_str().unwrap(),
                executor_audience: i["action"]["executor_audience"].as_str().unwrap(),
            };
            verify_approval(&signed(i), &trust, times.now, times.key_time, &action)?;
            Ok(Value::String("ok".into()))
        }
        "revocation" => {
            let ids = revoked_ids(
                &signed(i),
                &trust,
                times.now,
                times.key_time,
                i["tenant"].as_str().unwrap(),
            )?;
            let mut v: Vec<String> = ids.into_iter().collect();
            v.sort();
            Ok(serde_json::json!({"revoked": v}))
        }
        other => Err(format!("unknown kind {other}")),
    }
}

fn check(text: &str, label: &str) -> Vec<String> {
    let doc: Value = serde_json::from_str(text).unwrap();
    let mut failures = Vec::new();
    for case in doc["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let got = run(case);
        let ok = match (&case["expect"], &got) {
            (Value::String(s), Ok(Value::String(g))) if s == "ok" => g == "ok",
            (Value::Object(o), Err(msg)) if o.contains_key("refuse_contains") => {
                msg.contains(o["refuse_contains"].as_str().unwrap())
            }
            (expected @ Value::Object(_), Ok(v)) if expected.get("revoked").is_some() => {
                expected == v
            }
            _ => false,
        };
        if !ok {
            failures.push(format!(
                "{label}:{name}: expected {} got {:?}",
                case["expect"], got
            ));
        }
    }
    failures
}

#[test]
fn rust_verifiers_agree_with_the_python_generated_vectors() {
    let failures = check(PYTHON_VECTORS, "python");
    assert!(
        failures.is_empty(),
        "disagreements:\n{}",
        failures.join("\n")
    );
}

#[test]
fn rust_verifiers_agree_with_the_rust_generated_vectors() {
    let failures = check(RUST_VECTORS, "rust");
    assert!(
        failures.is_empty(),
        "disagreements:\n{}",
        failures.join("\n")
    );
}
