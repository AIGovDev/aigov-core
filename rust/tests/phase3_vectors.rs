//! Shared Phase 3 chain vectors (contracts/phase3/vectors.json), checked by the Rust verifiers. The Python reference
//! (python/tests/test_phase3_chain_vectors.py) reads the same file and must reach the same verdict for every case.
use aigov_audit::crypto_trust::{load_trust, TrustStore};
use aigov_audit::evidence_manifest::{verify_manifest, SignedManifest};
use aigov_audit::ledger_anchor::{verify_anchor_chain_against, Anchor};
use aigov_audit::ledger_checkpoint::{verify_checkpoint_chain_against, Checkpoint};
use aigov_audit::registry_snapshot::{verify_snapshot_chain, Snapshot};
use aigov_audit::state_head::verify_state_heads_against;
use chrono::{DateTime, Utc};
use serde_json::Value;

const VECTORS: &str = include_str!("../../contracts/phase3/vectors.json");
const RUST_VECTORS: &str = include_str!("../../contracts/phase3/rust_vectors.json");

fn t(v: &Value) -> DateTime<Utc> {
    v.as_str().unwrap().parse().unwrap()
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap().to_string())
        .collect()
}

fn checkpoints(v: &Value) -> Vec<Checkpoint> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|c| Checkpoint {
            envelope: c["envelope"].clone(),
            payload: c["payload"].clone(),
        })
        .collect()
}

fn anchors(v: &Value) -> Vec<Anchor> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|a| Anchor {
            envelope: a["envelope"].clone(),
            payload: a["payload"].clone(),
        })
        .collect()
}

fn snapshots(v: &Value) -> Vec<Snapshot> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|s| Snapshot {
            envelope: s["envelope"].clone(),
            payload: s["payload"].clone(),
            registry: s["registry"].clone(),
        })
        .collect()
}

fn trust(v: &Value) -> TrustStore {
    load_trust(v).unwrap()
}

/// The verdict of one case: `Ok(())` when accepted, or the refusal message.
fn run(case: &Value) -> Result<(), String> {
    let i = &case["input"];
    let now = || t(&i["now"]);
    let kt = || t(&i["key_time"]);
    match case["kind"].as_str().unwrap() {
        "checkpoint_links" => aigov_audit::ledger_checkpoint::verify_checkpoint_links(
            &checkpoints(&i["checkpoints"]),
            &trust(&i["trust"]),
            now(),
            kt(),
        )
        .map(|_| ()),
        "checkpoint_chain" => verify_checkpoint_chain_against(
            &checkpoints(&i["checkpoints"]),
            &strings(&i["record_hashes"]),
            &trust(&i["trust"]),
            now(),
            kt(),
        )
        .map(|_| ()),
        "anchor_chain" => verify_anchor_chain_against(
            &anchors(&i["anchors"]),
            &checkpoints(&i["checkpoints"]),
            &strings(&i["record_hashes"]),
            &trust(&i["trust"]),
            &trust(&i["trust"]),
            now(),
            kt(),
        )
        .map(|_| ()),
        "state_heads" => verify_state_heads_against(
            &anchors(&i["heads"]),
            &strings(&i["record_hashes"]),
            &snapshots(&i["snapshots"]),
            &trust(&i["trust"]),
            &trust(&i["trust"]),
            now(),
            kt(),
        )
        .map(|_| ()),
        "snapshot_chain" => verify_snapshot_chain(
            &snapshots(&i["snapshots"]),
            &trust(&i["trust"]),
            now(),
            kt(),
        )
        .map(|_| ()),
        "manifest" => {
            let m = SignedManifest {
                envelope: i["manifest"]["envelope"].clone(),
                payload: i["manifest"]["payload"].clone(),
            };
            let ev: Vec<(String, Vec<u8>)> = i["evidence"]
                .as_object()
                .unwrap()
                .iter()
                .map(|(k, v)| (k.clone(), hex::decode(v.as_str().unwrap()).unwrap()))
                .collect();
            let refs: Vec<(&str, &[u8])> =
                ev.iter().map(|(k, v)| (k.as_str(), v.as_slice())).collect();
            verify_manifest(
                &m,
                &refs,
                &checkpoints(&i["checkpoints"]),
                &snapshots(&i["snapshots"]),
                &trust(&i["trust"]),
                &trust(&i["trust"]),
                now(),
                kt(),
            )
            .map(|_| ())
        }
        other => panic!("unknown kind {other}"),
    }
}

#[test]
fn rust_verifiers_agree_with_every_shared_vector() {
    let doc: Value = serde_json::from_str(VECTORS).unwrap();
    assert_eq!(doc["schema"], "aigov.phase3_chain_vectors.v1");
    let mut failures = Vec::new();
    for case in doc["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let got = run(case);
        let ok = match (&case["expect"], &got) {
            (Value::String(s), Ok(())) if s == "ok" => true,
            (Value::Object(o), Err(msg)) => msg.contains(o["refuse_contains"].as_str().unwrap()),
            _ => false,
        };
        if !ok {
            failures.push(format!("{name}: expected {} got {:?}", case["expect"], got));
        }
    }
    assert!(
        failures.is_empty(),
        "disagreements:\n{}",
        failures.join("\n")
    );
}

/// Adversarial: change one top-level payload field of the first artifact of each accepted case. Every mutation is refused.
#[test]
fn every_single_payload_field_mutation_of_an_accepted_case_is_refused() {
    let mut survivors = Vec::new();
    for text in [VECTORS, RUST_VECTORS] {
        let doc: Value = serde_json::from_str(text).unwrap();
        mutate_all(&doc, &mut survivors);
    }
    assert!(survivors.is_empty(), "mutations accepted: {survivors:?}");
}

fn mutate_all(doc: &Value, survivors: &mut Vec<String>) {
    for case in doc["cases"].as_array().unwrap() {
        if case["expect"] != "ok" {
            continue;
        }
        let label = match case["kind"].as_str().unwrap() {
            "checkpoint_links" | "checkpoint_chain" => "checkpoints",
            "anchor_chain" => "anchors",
            "state_heads" => "heads",
            "snapshot_chain" => "snapshots",
            "manifest" => "manifest",
            _ => continue,
        };
        let base = if label == "manifest" {
            case["input"]["manifest"]["payload"].clone()
        } else {
            case["input"][label][0]["payload"].clone()
        };
        for (field, value) in base.as_object().unwrap() {
            let mut mutated = case.clone();
            let mutated_value = match value {
                Value::Bool(b) => Value::Bool(!b),
                Value::Number(n) => Value::from(n.as_u64().unwrap_or(0) + 1),
                Value::String(s) => Value::String(format!("{s}x")),
                _ => Value::String("x".to_string()),
            };
            if label == "manifest" {
                mutated["input"]["manifest"]["payload"][field.as_str()] = mutated_value;
            } else {
                mutated["input"][label][0]["payload"][field.as_str()] = mutated_value;
            }
            if run(&mutated).is_ok() {
                survivors.push(format!("{}.{field}", case["name"].as_str().unwrap()));
            }
        }
    }
}

fn check_cases(doc: &Value) -> Vec<String> {
    let mut failures = Vec::new();
    for case in doc["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let got = run(case);
        let ok = match (&case["expect"], &got) {
            (Value::String(s), Ok(())) if s == "ok" => true,
            (Value::Object(o), Err(msg)) => msg.contains(o["refuse_contains"].as_str().unwrap()),
            _ => false,
        };
        if !ok {
            failures.push(format!("{name}: expected {} got {:?}", case["expect"], got));
        }
    }
    failures
}

/// The Rust verifiers check the Rust-generated file: its acceptances and its refusals (substitution, stripping, downgrade included).
#[test]
fn rust_verifiers_agree_with_the_rust_generated_vectors() {
    let doc: Value = serde_json::from_str(RUST_VECTORS).unwrap();
    assert_eq!(doc["generator"], "rust");
    let failures = check_cases(&doc);
    assert!(
        failures.is_empty(),
        "disagreements:\n{}",
        failures.join("\n")
    );
}

/// Canonical equivalence: Rust reproduces the SHA-256 recorded by each generator for every probe payload.
#[test]
fn rust_reproduces_the_canonical_digest_of_every_probe_from_both_generators() {
    for (label, text) in [("python", VECTORS), ("rust", RUST_VECTORS)] {
        let doc: Value = serde_json::from_str(text).unwrap();
        let probes = doc["canonical_probes"].as_array().unwrap();
        assert!(!probes.is_empty(), "{label} vectors carry no probes");
        for probe in probes {
            let got = aigov_audit::crypto_trust::payload_digest(&probe["payload"]).unwrap();
            assert_eq!(
                got,
                probe["sha256"].as_str().unwrap(),
                "{label} probe {}",
                probe["name"]
            );
        }
    }
}
