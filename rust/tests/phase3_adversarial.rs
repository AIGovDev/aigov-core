//! Adversarial validation of the Phase 3 chain checks (closure gap 3): every nested leaf of every accepted artifact is mutated,
//! several leaves are mutated together, whole subtrees are replaced by random structures (structured fuzzing), and named coordinated
//! attacks are run. Every mutated input must be refused, and no verifier may panic on any input. The generator is a fixed-seed
//! splitmix64, so every run is reproducible.
//!
//! Scope, stated plainly: this demonstrates refusal for the mutations and attacks in this file, on the shared vectors from both
//! generators. The hash lists (`record_hashes`) are the ledger's own chain output; the file path verifies that chain separately, so
//! they are not mutated here. Nothing beyond this set is demonstrated: not the PostgreSQL path, not the witness store, and not an
//! adversary who holds signing keys.
use aigov_audit::crypto_trust::{load_trust, TrustStore};
use aigov_audit::evidence_manifest::{verify_manifest, SignedManifest};
use aigov_audit::ledger_anchor::{verify_anchor_chain_against, Anchor};
use aigov_audit::ledger_checkpoint::{
    check_no_fork, verify_checkpoint_chain_against, verify_checkpoint_links, Checkpoint,
};
use aigov_audit::registry_snapshot::{check_history_preserved, verify_snapshot_chain, Snapshot};
use aigov_audit::state_head::verify_state_heads_against;
use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use std::panic::{catch_unwind, AssertUnwindSafe};

const VECTORS: &str = include_str!("../../contracts/phase3/vectors.json");
const RUST_VECTORS: &str = include_str!("../../contracts/phase3/rust_vectors.json");

/// splitmix64: a small, fixed-seed generator, so every run is the same.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

// Typed conversions. A wrong shape is malformed input: it is refused as an error, never a panic in the harness.
fn time(v: &Value) -> Result<DateTime<Utc>, String> {
    v.as_str()
        .ok_or("malformed time")?
        .parse()
        .map_err(|_| "malformed time".to_string())
}

fn strings(v: &Value) -> Result<Vec<String>, String> {
    v.as_array()
        .ok_or("malformed hash list")?
        .iter()
        .map(|s| {
            s.as_str()
                .map(str::to_string)
                .ok_or_else(|| "malformed hash".to_string())
        })
        .collect()
}

fn checkpoints(v: &Value) -> Result<Vec<Checkpoint>, String> {
    Ok(v.as_array()
        .ok_or("malformed checkpoint list")?
        .iter()
        .map(|c| Checkpoint {
            envelope: c["envelope"].clone(),
            payload: c["payload"].clone(),
        })
        .collect())
}

fn anchors(v: &Value) -> Result<Vec<Anchor>, String> {
    Ok(v.as_array()
        .ok_or("malformed anchor list")?
        .iter()
        .map(|a| Anchor {
            envelope: a["envelope"].clone(),
            payload: a["payload"].clone(),
        })
        .collect())
}

fn snapshots(v: &Value) -> Result<Vec<Snapshot>, String> {
    Ok(v.as_array()
        .ok_or("malformed snapshot list")?
        .iter()
        .map(|s| Snapshot {
            envelope: s["envelope"].clone(),
            payload: s["payload"].clone(),
            registry: s["registry"].clone(),
        })
        .collect())
}

fn trust(v: &Value) -> Result<TrustStore, String> {
    load_trust(v).map_err(|e| format!("malformed trust: {}", e.reason.as_str()))
}

/// The verdict of one case as the verifiers compute it. Input shape errors are returned as refusals.
fn run(case: &Value) -> Result<(), String> {
    let i = &case["input"];
    let now = time(&i["now"])?;
    let kt = time(&i["key_time"])?;
    match case["kind"].as_str().ok_or("malformed case")? {
        "checkpoint_links" => verify_checkpoint_links(
            &checkpoints(&i["checkpoints"])?,
            &trust(&i["trust"])?,
            now,
            kt,
        )
        .map(|_| ()),
        "checkpoint_chain" => verify_checkpoint_chain_against(
            &checkpoints(&i["checkpoints"])?,
            &strings(&i["record_hashes"])?,
            &trust(&i["trust"])?,
            now,
            kt,
        )
        .map(|_| ()),
        "anchor_chain" => verify_anchor_chain_against(
            &anchors(&i["anchors"])?,
            &checkpoints(&i["checkpoints"])?,
            &strings(&i["record_hashes"])?,
            &trust(&i["trust"])?,
            &trust(&i["trust"])?,
            now,
            kt,
        )
        .map(|_| ()),
        "state_heads" => verify_state_heads_against(
            &anchors(&i["heads"])?,
            &strings(&i["record_hashes"])?,
            &snapshots(&i["snapshots"])?,
            &trust(&i["trust"])?,
            &trust(&i["trust"])?,
            now,
            kt,
        )
        .map(|_| ()),
        "snapshot_chain" => {
            verify_snapshot_chain(&snapshots(&i["snapshots"])?, &trust(&i["trust"])?, now, kt)
                .map(|_| ())
        }
        "manifest" => {
            let m = SignedManifest {
                envelope: i["manifest"]["envelope"].clone(),
                payload: i["manifest"]["payload"].clone(),
            };
            let ev_obj = i["evidence"].as_object().ok_or("malformed evidence")?;
            let mut ev: Vec<(String, Vec<u8>)> = Vec::new();
            for (k, v) in ev_obj {
                let bytes = hex::decode(v.as_str().ok_or("malformed evidence")?)
                    .map_err(|_| "malformed evidence".to_string())?;
                ev.push((k.clone(), bytes));
            }
            let refs: Vec<(&str, &[u8])> =
                ev.iter().map(|(k, v)| (k.as_str(), v.as_slice())).collect();
            verify_manifest(
                &m,
                &refs,
                &checkpoints(&i["checkpoints"])?,
                &snapshots(&i["snapshots"])?,
                &trust(&i["trust"])?,
                &trust(&i["trust"])?,
                now,
                kt,
            )
            .map(|_| ())
        }
        other => Err(format!("unknown kind {other}")),
    }
}

/// Run a case without letting a panic escape. A panic is reported as a verifier failure.
fn guarded(case: &Value) -> Result<Result<(), String>, String> {
    catch_unwind(AssertUnwindSafe(|| run(case))).map_err(|p| {
        p.downcast_ref::<String>()
            .cloned()
            .or_else(|| p.downcast_ref::<&str>().map(|s| s.to_string()))
            .unwrap_or_else(|| "panic".into())
    })
}

/// The artifact inputs of a case: what a stranger could forge or alter. Trust roots, verification times and the ledger's hash list are
/// not mutated here (see the module note).
fn artifact_keys(kind: &str) -> &'static [&'static str] {
    match kind {
        "checkpoint_links" | "checkpoint_chain" => &["checkpoints"],
        "anchor_chain" => &["anchors", "checkpoints"],
        "state_heads" => &["heads", "snapshots"],
        "snapshot_chain" => &["snapshots"],
        "manifest" => &["manifest", "evidence", "checkpoints", "snapshots"],
        _ => &[],
    }
}

/// Every JSON pointer to a leaf (a scalar or an empty container) under the artifact inputs of a case.
fn leaf_pointers(case: &Value) -> Vec<String> {
    fn walk(v: &Value, ptr: String, out: &mut Vec<String>) {
        match v {
            Value::Object(m) if !m.is_empty() => {
                for (k, child) in m {
                    walk(
                        child,
                        format!("{ptr}/{}", k.replace('~', "~0").replace('/', "~1")),
                        out,
                    );
                }
            }
            Value::Array(a) if !a.is_empty() => {
                for (i, child) in a.iter().enumerate() {
                    walk(child, format!("{ptr}/{i}"), out);
                }
            }
            _ => out.push(ptr),
        }
    }
    let mut out = Vec::new();
    for key in artifact_keys(case["kind"].as_str().unwrap()) {
        walk(&case["input"][*key], format!("/input/{key}"), &mut out);
    }
    out
}

fn mutate_leaf(case: &mut Value, ptr: &str, rng: &mut Rng) {
    let target = case.pointer_mut(ptr).expect("pointer exists");
    *target = match target {
        Value::String(s) => Value::String(format!("{s}x")),
        Value::Number(n) => {
            if rng.below(2) == 0 {
                Value::from(n.as_i64().unwrap_or(0).wrapping_add(1))
            } else {
                Value::from(n.as_u64().unwrap_or(0).wrapping_add(7))
            }
        }
        Value::Bool(b) => Value::Bool(!*b),
        Value::Null => Value::String("x".into()),
        Value::Array(_) | Value::Object(_) => Value::String("x".into()),
    };
}

fn accepted_cases() -> Vec<(String, Value)> {
    let mut out = Vec::new();
    for (label, text) in [("python", VECTORS), ("rust", RUST_VECTORS)] {
        let doc: Value = serde_json::from_str(text).unwrap();
        for c in doc["cases"].as_array().unwrap() {
            if c["expect"] == "ok" {
                out.push((
                    format!("{label}:{}", c["name"].as_str().unwrap()),
                    c.clone(),
                ));
            }
        }
    }
    out
}

#[test]
fn every_nested_leaf_mutation_of_every_accepted_artifact_is_refused() {
    let mut survivors = Vec::new();
    let mut panics = Vec::new();
    let mut total = 0usize;
    let mut rng = Rng(0xA5A5_0001);
    for (name, case) in accepted_cases() {
        for ptr in leaf_pointers(&case) {
            let mut m = case.clone();
            mutate_leaf(&mut m, &ptr, &mut rng);
            total += 1;
            match guarded(&m) {
                Ok(Ok(())) => survivors.push(format!("{name} {ptr}")),
                Ok(Err(_)) => {}
                Err(p) => panics.push(format!("{name} {ptr}: {p}")),
            }
        }
    }
    assert!(
        total > 500,
        "the sweep must cover many nested leaves (covered {total})"
    );
    assert!(
        panics.is_empty(),
        "verifiers panicked:\n{}",
        panics.join("\n")
    );
    assert!(
        survivors.is_empty(),
        "nested mutations accepted ({} of {total}):\n{}",
        survivors.len(),
        survivors.join("\n")
    );
}

#[test]
fn every_multi_field_mutation_of_an_accepted_artifact_is_refused() {
    let mut survivors = Vec::new();
    let mut panics = Vec::new();
    let mut rng = Rng(0xA5A5_0002);
    for (name, case) in accepted_cases() {
        let ptrs = leaf_pointers(&case);
        for _ in 0..120 {
            let k = 2 + rng.below(3);
            let mut m = case.clone();
            let mut chosen = Vec::new();
            for _ in 0..k {
                let p = ptrs[rng.below(ptrs.len())].clone();
                mutate_leaf(&mut m, &p, &mut rng);
                chosen.push(p);
            }
            match guarded(&m) {
                Ok(Ok(())) => survivors.push(format!("{name} {chosen:?}")),
                Ok(Err(_)) => {}
                Err(p) => panics.push(format!("{name} {chosen:?}: {p}")),
            }
        }
    }
    assert!(
        panics.is_empty(),
        "verifiers panicked:\n{}",
        panics.join("\n")
    );
    assert!(
        survivors.is_empty(),
        "multi-field mutations accepted ({}):\n{}",
        survivors.len(),
        survivors.join("\n")
    );
}

/// Random structures for whole-subtree replacement: scalars of every type (large and negative numbers included), arrays, and objects
/// keyed with the names the schemas use, so the fuzzer reaches the schema checks as well as the type checks.
fn random_value(rng: &mut Rng, depth: u32) -> Value {
    const KEYS: [&str; 10] = [
        "schema",
        "envelope",
        "payload",
        "signatures",
        "purpose",
        "record_count",
        "sequence",
        "ledger_id",
        "registry",
        "profile",
    ];
    match rng.below(if depth == 0 { 5 } else { 7 }) {
        0 => Value::Null,
        1 => Value::Bool(rng.below(2) == 0),
        2 => Value::from(rng.next() as i64),
        3 => Value::String(format!("{:x}", rng.next())),
        4 => json!(1.5),
        5 => Value::Array(
            (0..rng.below(3))
                .map(|_| random_value(rng, depth - 1))
                .collect(),
        ),
        _ => {
            let mut m = serde_json::Map::new();
            for _ in 0..rng.below(4) {
                m.insert(
                    KEYS[rng.below(KEYS.len())].to_string(),
                    random_value(rng, depth - 1),
                );
            }
            Value::Object(m)
        }
    }
}

#[test]
fn structured_fuzzing_never_panics_and_never_accepts() {
    let mut survivors = Vec::new();
    let mut panics = Vec::new();
    let mut rng = Rng(0xA5A5_0003);
    let mut noops = 0usize;
    let cases = accepted_cases();
    for _ in 0..4000 {
        let (name, case) = &cases[rng.below(cases.len())];
        let ptrs = leaf_pointers(case);
        let mut m = case.clone();
        // Replace one leaf, or its parent container, with a random structure.
        let p = ptrs[rng.below(ptrs.len())].clone();
        let parent = p
            .rsplit_once('/')
            .map(|(a, _)| a.to_string())
            .unwrap_or_default();
        let target = if parent.is_empty() || rng.below(2) == 0 {
            p.clone()
        } else {
            parent
        };
        if let Some(slot) = m.pointer_mut(&target) {
            *slot = random_value(&mut rng, 2);
        }
        // A replacement equal to the original (null for null, say) changes nothing, so it is not a mutation.
        if m == *case {
            noops += 1;
            continue;
        }
        match guarded(&m) {
            Ok(Ok(())) => survivors.push(format!("{name} {target}")),
            Ok(Err(_)) => {}
            Err(p) => panics.push(format!("{name} {target}: {p}")),
        }
    }
    assert!(noops < 4000, "every fuzz iteration was a no-op");
    assert!(
        panics.is_empty(),
        "verifiers panicked on fuzzed input:\n{}",
        panics.join("\n")
    );
    assert!(
        survivors.is_empty(),
        "fuzzed input accepted:\n{}",
        survivors.join("\n")
    );
}

// ------------------------------------------------------------- coordinated attacks, named and explicit

fn case_named(name: &str) -> Value {
    let doc: Value = serde_json::from_str(RUST_VECTORS).unwrap();
    doc["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == name)
        .unwrap()
        .clone()
}

#[test]
fn attack_a_cross_tenant_checkpoint_chain_is_substituted_into_another_ledger() {
    let other = case_named("rust_checkpoint_other_ledger_substituted");
    let err = run(&other).unwrap_err();
    assert!(err.contains("names a different ledger"), "{err}");
    assert!(run(&case_named("rust_checkpoint_chain_ok")).is_ok());
}

#[test]
fn attack_b_a_manifest_is_presented_with_a_checkpoint_chain_it_does_not_commit_to() {
    let mut case = case_named("rust_manifest_ok");
    case["input"]["checkpoints"] =
        case_named("rust_checkpoint_other_ledger_substituted")["input"]["checkpoints"].clone();
    assert!(run(&case).is_err());
}

#[test]
fn attack_c_conflicting_checkpoints_at_one_sequence_are_a_fork() {
    let a = checkpoints(&case_named("rust_checkpoint_chain_ok")["input"]["checkpoints"]).unwrap();
    let mut b = a.clone();
    b[1].payload["record_count"] = json!(b[1].payload["record_count"].as_u64().unwrap() + 1);
    assert!(
        check_no_fork(&a, &b).is_err(),
        "two chains that differ at one sequence are a fork"
    );
}

#[test]
fn attack_d_an_inconsistent_trust_history_is_refused() {
    let snaps = snapshots(&case_named("rust_snapshot_chain_ok")["input"]["snapshots"]).unwrap();
    let mut revoked = snaps[0].registry.clone();
    revoked["issuers"][0]["keys"][0]["revoked_at_utc"] = json!("2029-06-01T00:00:00Z");
    let mut restored = revoked.clone();
    restored["issuers"][0]["keys"][0]["revoked_at_utc"] = Value::Null;
    assert!(
        check_history_preserved(&revoked, &restored).is_err(),
        "a recorded revocation may not be undone"
    );
}

#[test]
fn attack_e_signature_stripping_on_each_envelope_of_the_manifest_case_is_refused() {
    let base = case_named("rust_manifest_ok");
    let mut tried = 0;
    for path in [
        "/input/manifest/envelope",
        "/input/checkpoints/0/envelope",
        "/input/snapshots/0/envelope",
    ] {
        let mut m = base.clone();
        let env = m.pointer_mut(path).unwrap();
        let sig = env["signatures"]["ed25519"].clone();
        env["signatures"] = json!({"ed25519": sig});
        tried += 1;
        assert!(
            run(&m).is_err(),
            "stripping the ML-DSA-65 signature at {path} must be refused"
        );
    }
    assert_eq!(tried, 3);
}

#[test]
fn attack_f_algorithm_downgrade_on_anchors_and_state_heads_is_refused() {
    for (name, key) in [
        ("rust_anchor_chain_ok", "anchors"),
        ("rust_state_heads_ok", "heads"),
    ] {
        let mut m = case_named(name);
        m["input"][key][0]["envelope"]["profile"] = json!("classical-ed25519");
        assert!(
            run(&m).is_err(),
            "{name}: a downgraded profile must be refused"
        );
    }
}

#[test]
fn attack_g_simultaneous_rollback_of_ledger_and_registry_is_refused_by_the_witnessed_state() {
    assert!(run(&case_named("rust_state_heads_ledger_rollback"))
        .unwrap_err()
        .contains("rollback of the ledger"));
    let mut both = case_named("rust_state_heads_ok");
    both["input"]["record_hashes"] = json!(["a"]);
    both["input"]["snapshots"] = json!([]);
    assert!(
        run(&both).is_err(),
        "rolling back ledger and registry together is refused by the witnessed heads"
    );
}

#[test]
fn attack_h_a_manifest_naming_another_issuers_key_is_refused() {
    let mut m = case_named("rust_manifest_ok");
    m["input"]["manifest"]["envelope"]["issuer_id"] = json!("witness");
    assert!(run(&m).is_err());
}

#[test]
fn attack_i_an_anchor_built_on_a_forged_checkpoint_envelope_is_refused() {
    // The anchor and its checkpoint payloads are intact; only the checkpoint envelope's signatures are stripped. The anchor chain must
    // refuse it: the checkpoint chain has to verify under the checkpoint trust root, not just match by payload digest.
    let mut m = case_named("rust_anchor_chain_ok");
    let sig = m["input"]["checkpoints"][0]["envelope"]["signatures"]["ed25519"].clone();
    m["input"]["checkpoints"][0]["envelope"]["signatures"] = json!({"ed25519": sig});
    assert!(
        run(&m).is_err(),
        "a stripped checkpoint envelope must not support an anchor"
    );
}
