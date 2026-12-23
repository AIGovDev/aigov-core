//! Emit the Rust-generated Phase 3 chain vectors (contracts/phase3/rust_vectors.json), with Rust signatures and hand-written
//! expected verdicts. The Python reference verifies this file (python/tests/test_phase3_chain_vectors.py), which is the
//! Rust-to-Python direction of the interoperability suite. The file also carries canonical probes: the SHA-256 of canonical
//! payloads, computed here, which Python must reproduce.
//!
//! Test keys are derived from fixed seeds (SHA-256 of a label). They are test keys and must never be used outside tests.
use aigov_audit::audit_store::ChainSnapshot;
use aigov_audit::crypto_trust::{
    load_trust, payload_digest, public_keys_for_seeds, sign_envelope, SignRequest, TrustStore,
};
use aigov_audit::evidence_manifest::{build_manifest_payload, sign_manifest};
use aigov_audit::ledger_anchor::{build_anchor_payload, sign_anchor, Anchor};
use aigov_audit::ledger_checkpoint::{
    build_payload, sign_checkpoint, Checkpoint, CheckpointSigner,
};
use aigov_audit::registry_snapshot::{build_snapshot_payload, sign_snapshot, Snapshot};
use base64::{engine::general_purpose::STANDARD, Engine};
use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::PathBuf;

fn seeds(label: &str) -> ([u8; 32], [u8; 32]) {
    let ed: [u8; 32] =
        Sha256::digest(format!("phase3-rust-vectors/{label}/ed25519").as_bytes()).into();
    let ml: [u8; 32] =
        Sha256::digest(format!("phase3-rust-vectors/{label}/ml-dsa-65").as_bytes()).into();
    (ed, ml)
}

fn key_entry(label: &str, purposes: &[&str], revoked: Option<&str>) -> Value {
    let (ed, ml) = seeds(label);
    let (e, m) = public_keys_for_seeds(&ed, &ml).unwrap();
    json!({"profile": "hybrid-v1", "ed25519_public_key_base64": STANDARD.encode(e), "ml_dsa_65_public_key_base64": STANDARD.encode(m), "purposes": purposes, "active_from_utc": "2020-01-01T00:00:00Z", "active_until_utc": null, "revoked_at_utc": revoked})
}

fn ops_trust() -> Value {
    json!({"schema": "aigov.crypto_trust.v2", "issuers": [
        {"issuer_id": "ops", "keys": [key_entry("operator", &["ledger_checkpoint"], None), key_entry("manifest-signer", &["evidence_manifest"], None)]},
        {"issuer_id": "witness", "keys": [key_entry("witness", &["ledger_anchor"], None)]},
        {"issuer_id": "root", "keys": [key_entry("registry-admin", &["registry_snapshot"], None)]}
    ]})
}

fn admin_trust() -> Value {
    json!({"schema": "aigov.crypto_trust.v2", "issuers": [{"issuer_id": "root", "keys": [key_entry("registry-admin", &["registry_snapshot"], None)]}]})
}

fn at(s: &str) -> DateTime<Utc> {
    s.parse().unwrap()
}

fn signer<'a>(issuer: &'a str, label: &'a str, trust: &'a TrustStore) -> CheckpointSigner<'a> {
    // The seed pair is looked up by label; the lifetimes are the trust store's.
    let (ed, ml) = Box::leak(Box::new(seeds(label)));
    CheckpointSigner {
        issuer_id: issuer,
        signer: label,
        created_at_utc: "2029-01-01T00:00:00Z",
        ed25519_seed: ed,
        ml_dsa_65_seed: ml,
        trust,
        now: at("2029-01-01T00:00:00Z"),
    }
}

fn hashes(n: usize, tag: &str) -> Vec<String> {
    (0..n)
        .map(|i| hex::encode(Sha256::digest(format!("{tag}/{i}").as_bytes())))
        .collect()
}

fn cp_chain(ledger: &str, hs: &[String], counts: &[u64], t: &TrustStore) -> Vec<Value> {
    let mut out: Vec<Checkpoint> = Vec::new();
    for (seq, count) in counts.iter().enumerate() {
        let prev = out.last().map(|c| c.payload.clone());
        let snap = ChainSnapshot {
            record_count: *count,
            head_hash: if *count == 0 {
                "GENESIS".into()
            } else {
                hs[(*count - 1) as usize].clone()
            },
            record_hashes: vec![],
        };
        let payload = build_payload(ledger, seq as u64, prev.as_ref(), &snap).unwrap();
        let envelope = sign_checkpoint(&payload, &signer("ops", "operator", t)).unwrap();
        out.push(Checkpoint { envelope, payload });
    }
    out.into_iter()
        .map(|c| json!({"envelope": c.envelope, "payload": c.payload}))
        .collect()
}

fn anchors(cps: &[Value], t: &TrustStore) -> Vec<Value> {
    let mut out: Vec<Anchor> = Vec::new();
    for (seq, cp) in cps.iter().enumerate() {
        let cpo = Checkpoint {
            envelope: cp["envelope"].clone(),
            payload: cp["payload"].clone(),
        };
        let prev = out.last().map(|a| a.payload.clone());
        let p = build_anchor_payload(
            &cpo,
            seq as u64,
            prev.as_ref(),
            "witness-1",
            "2030-01-01T00:00:00Z",
        )
        .unwrap();
        out.push(sign_anchor(&p, &signer("witness", "witness", t)).unwrap());
    }
    out.into_iter()
        .map(|a| json!({"envelope": a.envelope, "payload": a.payload}))
        .collect()
}

fn snaps(n: usize, t: &TrustStore) -> Vec<Value> {
    let reg = json!({"schema": "aigov.crypto_trust.v2", "issuers": [{"issuer_id": "ops", "keys": [key_entry("operator", &["ledger_checkpoint"], None)]}]});
    let mut out: Vec<Snapshot> = Vec::new();
    for i in 0..n {
        let prev = out.last().map(|s| s.payload.clone());
        let p = build_snapshot_payload(&reg, i as u64, prev.as_ref()).unwrap();
        out.push(sign_snapshot(&p, &reg, &signer("root", "registry-admin", t)).unwrap());
    }
    out.into_iter()
        .map(|s| json!({"envelope": s.envelope, "payload": s.payload, "registry": s.registry}))
        .collect()
}

fn state_heads(
    ledger: &str,
    hs: &[String],
    snap_all: &[Value],
    points: &[(usize, usize)],
    t: &TrustStore,
) -> Vec<Value> {
    let mut out: Vec<Value> = Vec::new();
    for (seq, (count, snap_n)) in points.iter().enumerate() {
        let prev = out.last().map(|h| h["payload"].clone());
        let snaps_upto = &snap_all[..*snap_n];
        let p = json!({
            "schema": "aigov.state_head.v1",
            "state_sequence": seq,
            "previous_state_head_sha256": prev.as_ref().map(|x| payload_digest(x).unwrap()).unwrap_or_else(|| "0".repeat(64)),
            "ledger_id": ledger,
            "ledger_record_count": count,
            "ledger_chain_head": if *count == 0 { "GENESIS".to_string() } else { hs[count - 1].clone() },
            "snapshot_count": snap_n,
            "snapshot_head_sha256": if snaps_upto.is_empty() { "0".repeat(64) } else { payload_digest(&snaps_upto[snaps_upto.len() - 1]["payload"]).unwrap() },
            "witness_id": "witness-1",
            "witnessed_at_utc": "2030-01-01T00:00:00Z",
        });
        let env = sign_envelope(&SignRequest {
            purpose: "ledger_anchor",
            issuer_id: "witness",
            signer: "witness",
            created_at_utc: "2029-01-01T00:00:00Z",
            expires_at_utc: None,
            payload: &p,
            ed25519_seed: &seeds("witness").0,
            ml_dsa_65_seed: &seeds("witness").1,
            trust: t,
            now: at("2029-01-01T00:00:00Z"),
            profile: "hybrid-v1",
            policy_bundle_digest: None,
        })
        .unwrap();
        out.push(json!({"envelope": env, "payload": p}));
    }
    out
}

fn main() {
    let out: PathBuf = std::env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("contracts/phase3/rust_vectors.json"));
    let ops = ops_trust();
    let t = load_trust(&ops).unwrap();
    let admin = admin_trust();
    let at_admin = load_trust(&admin).unwrap();
    let hs = hashes(6, "rust-main");
    let cps = cp_chain("ledger-main", &hs, &[2, 4, 6], &t);
    let an = anchors(&cps, &t);
    let sn_list = snaps(3, &at_admin);
    let sh = state_heads("ledger-main", &hs, &sn_list, &[(4, 2), (6, 3)], &t);
    let ev_bytes: [(&str, &[u8]); 2] = [
        ("report.json", b"{\"decision\":\"approved\"}"),
        ("card.md", b"# card"),
    ];
    let policy =
        vec![json!({"policy_id": "gov-main", "revision": 7, "digest_sha256": "b".repeat(64)})];
    let cp0 = Checkpoint {
        envelope: cps[0]["envelope"].clone(),
        payload: cps[0]["payload"].clone(),
    };
    let mp = build_manifest_payload(
        "manifest-rust",
        &ev_bytes,
        &policy,
        &cp0,
        &[Snapshot {
            envelope: sn_list[0]["envelope"].clone(),
            payload: sn_list[0]["payload"].clone(),
            registry: sn_list[0]["registry"].clone(),
        }],
    )
    .unwrap();
    let ms = sign_manifest(&mp, &signer("ops", "manifest-signer", &t)).unwrap();
    let manifest = json!({"envelope": ms.envelope, "payload": ms.payload});
    let evidence =
        json!({"report.json": hex::encode(ev_bytes[0].1), "card.md": hex::encode(ev_bytes[1].1)});
    let now = "2030-01-01T00:00:00Z";
    let base = |extra: Value| {
        let mut m = json!({"now": now, "key_time": now, "trust": ops});
        for (k, v) in extra.as_object().unwrap() {
            m[k] = v.clone();
        }
        m
    };
    let mut cases: Vec<Value> = Vec::new();
    let case = |name: &str, kind: &str, input: Value, expect: Value| json!({"name": name, "kind": kind, "input": input, "expect": expect, "generator": "rust"});

    // Accepted.
    cases.push(case(
        "rust_checkpoint_links_ok",
        "checkpoint_links",
        base(json!({"checkpoints": cps})),
        json!("ok"),
    ));
    cases.push(case(
        "rust_checkpoint_chain_ok",
        "checkpoint_chain",
        base(json!({"checkpoints": cps, "record_hashes": hs})),
        json!("ok"),
    ));
    cases.push(case(
        "rust_anchor_chain_ok",
        "anchor_chain",
        base(json!({"anchors": an, "checkpoints": cps, "record_hashes": hs})),
        json!("ok"),
    ));
    cases.push(case(
        "rust_state_heads_ok",
        "state_heads",
        base(json!({"heads": sh, "record_hashes": hs, "snapshots": sn_list})),
        json!("ok"),
    ));
    cases.push(case(
        "rust_snapshot_chain_ok",
        "snapshot_chain",
        json!({"snapshots": sn_list, "now": now, "key_time": now, "trust": admin}),
        json!("ok"),
    ));
    cases.push(case("rust_manifest_ok", "manifest", base(json!({"manifest": manifest, "evidence": evidence, "checkpoints": cps, "snapshots": sn_list[..1]})), json!("ok")));

    // Refused: each expectation is written down before the verifier runs.
    let mut rewritten = hs.clone();
    rewritten[1] = "e".repeat(64);
    cases.push(case(
        "rust_checkpoint_rewritten",
        "checkpoint_chain",
        base(json!({"checkpoints": cps, "record_hashes": rewritten})),
        json!({"refuse_contains": "rewrite"}),
    ));
    cases.push(case(
        "rust_anchor_truncated",
        "anchor_chain",
        base(json!({"anchors": an, "checkpoints": cps, "record_hashes": &hs[..3]})),
        json!({"refuse_contains": "truncation or rollback"}),
    ));
    cases.push(case(
        "rust_state_heads_ledger_rollback",
        "state_heads",
        base(json!({"heads": sh, "record_hashes": &hs[..3], "snapshots": &sn_list[..1]})),
        json!({"refuse_contains": "rollback of the ledger"}),
    ));
    cases.push(case("rust_snapshot_key_removed", "snapshot_chain", json!({"snapshots": [sn_list[0].clone(), {
        "envelope": sn_list[1]["envelope"], "payload": sn_list[1]["payload"], "registry": {"schema": "aigov.crypto_trust.v2", "issuers": [{"issuer_id": "ops", "keys": []}]}
    }], "now": now, "key_time": now, "trust": admin}), json!({"refuse_contains": "does not match its committed digest"})));
    let mut altered = ev_bytes
        .iter()
        .map(|(n, b)| (n.to_string(), b.to_vec()))
        .collect::<Vec<_>>();
    altered[0].1 = b"{\"decision\":\"denied\"}".to_vec();
    let altered_hex =
        json!({"report.json": hex::encode(&altered[0].1), "card.md": hex::encode(&altered[1].1)});
    cases.push(case("rust_manifest_altered_evidence", "manifest", base(json!({"manifest": manifest, "evidence": altered_hex, "checkpoints": cps, "snapshots": sn_list[..1]})), json!({"refuse_contains": "altered"})));

    // Historical verification: the manifest key is revoked on 2029-06-01. Judged at 2029-03-01 it is accepted; judged now it is refused.
    let mut revoked_ops = ops.clone();
    revoked_ops["issuers"][0]["keys"][1]["revoked_at_utc"] = json!("2029-06-01T00:00:00Z");
    let hist = json!({"checkpoints": cps, "snapshots": sn_list[..1], "evidence": evidence, "manifest": manifest, "trust": revoked_ops});
    let mut hist_then = hist.clone();
    hist_then["now"] = json!(now);
    hist_then["key_time"] = json!("2029-03-01T00:00:00Z");
    cases.push(case(
        "rust_manifest_historical_at_key_time_ok",
        "manifest",
        hist_then,
        json!("ok"),
    ));
    let mut hist_now = hist.clone();
    hist_now["now"] = json!(now);
    hist_now["key_time"] = json!(now);
    cases.push(case(
        "rust_manifest_historical_judged_now_refused",
        "manifest",
        hist_now,
        json!({"refuse_contains": "key_revoked"}),
    ));

    // Substitution from another ledger: a checkpoint chain for a different ledger is presented as this ledger's.
    let other = cp_chain("ledger-other", &hs, &[2], &t);
    let mut subst = cps.clone();
    subst[0] = other[0].clone();
    cases.push(case(
        "rust_checkpoint_other_ledger_substituted",
        "checkpoint_links",
        base(json!({"checkpoints": subst})),
        json!({"refuse_contains": "names a different ledger"}),
    ));

    // Signature stripping: the ML-DSA-65 slot is removed from a checkpoint envelope.
    let mut stripped = cps.clone();
    let sig = stripped[0]["envelope"]["signatures"].clone();
    stripped[0]["envelope"]["signatures"] = json!({"ed25519": sig["ed25519"].clone()});
    cases.push(case(
        "rust_checkpoint_signature_stripped",
        "checkpoint_links",
        base(json!({"checkpoints": stripped})),
        json!({"refuse_contains": "signature_missing"}),
    ));

    // Algorithm downgrade: the profile is changed to one the registry does not define.
    let mut downgraded = cps.clone();
    downgraded[0]["envelope"]["profile"] = json!("classical-ed25519");
    cases.push(case(
        "rust_checkpoint_profile_downgraded",
        "checkpoint_links",
        base(json!({"checkpoints": downgraded})),
        json!({"refuse_contains": "unknown_profile"}),
    ));

    let doc = json!({
        "schema": "aigov.phase3_chain_vectors.v1",
        "generator": "rust",
        "cases": cases,
        "canonical_probes": [
            {"name": "checkpoint_payload", "payload": cps[0]["payload"], "sha256": payload_digest(&cps[0]["payload"]).unwrap()},
            {"name": "unicode_and_nesting", "payload": {"b": {"z": [1, -2, 3], "a": "řeka ☃"}, "a": "x\"y\\z", "n": 9223372036854775807u64}, "sha256": payload_digest(&json!({"b": {"z": [1, -2, 3], "a": "řeka ☃"}, "a": "x\"y\\z", "n": 9223372036854775807u64})).unwrap()},
            {"name": "empty_object", "payload": {}, "sha256": payload_digest(&json!({})).unwrap()},
        ],
    });
    std::fs::write(&out, serde_json::to_string_pretty(&doc).unwrap() + "\n").unwrap();
    println!(
        "wrote {} cases to {}",
        doc["cases"].as_array().unwrap().len(),
        out.display()
    );
}
