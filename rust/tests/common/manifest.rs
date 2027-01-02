//! Signed trust manifests for startup tests. All seeds are TEST-ONLY.
#![allow(dead_code)]

use aigov_audit::crypto_trust::{load_trust, payload_digest, public_keys_for_seeds, sign_envelope, SignRequest, TrustStore};
use base64::{engine::general_purpose::STANDARD, Engine};
use chrono::{DateTime, Duration, Utc};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

pub const TENANT: &str = "tenant-tb";
pub const PURPOSES: [&str; 3] = ["execution_authorization", "authorization_revocation", "approval_revocation"];
pub const ROOT_ED: [u8; 32] = [0x51; 32];
pub const ROOT_ML: [u8; 32] = [0x52; 32];
pub const ROGUE_ED: [u8; 32] = [0x61; 32];
pub const ROGUE_ML: [u8; 32] = [0x62; 32];

/// The authorization seeds for each purpose, in the order of `PURPOSES`: (Ed25519, ML-DSA-65).
pub fn purpose_seeds(i: usize) -> ([u8; 32], [u8; 32]) {
    ([0x90 + i as u8; 32], [0xA0 + i as u8; 32])
}

pub fn iso(t: DateTime<Utc>) -> String {
    t.format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

fn hybrid_key(ed: &[u8; 32], ml: &[u8; 32], purposes: &[&str]) -> Value {
    let (ed_pub, ml_pub) = public_keys_for_seeds(ed, ml).expect("public keys");
    json!({
        "profile": "hybrid-v1",
        "ed25519_public_key_base64": STANDARD.encode(ed_pub),
        "ml_dsa_65_public_key_base64": STANDARD.encode(ml_pub),
        "purposes": purposes, "tenants": [TENANT],
        "active_from_utc": "2020-01-01T00:00:00Z", "active_until_utc": null, "revoked_at_utc": null,
    })
}

/// The authorization trust a manifest installs: one issuer per purpose, each holding the key for that purpose only.
pub fn authorization_trust() -> Value {
    let issuers: Vec<Value> = PURPOSES
        .iter()
        .enumerate()
        .map(|(i, p)| {
            let (ed, ml) = purpose_seeds(i);
            json!({"issuer_id": format!("core-authorization/{p}"), "keys": [hybrid_key(&ed, &ml, &[p])]})
        })
        .collect();
    json!({"schema": "aigov.crypto_trust.v3", "issuers": issuers})
}

/// A trust document with a different key for the first purpose: a manifest carrying it has a different digest.
pub fn altered_authorization_trust() -> Value {
    let mut doc = authorization_trust();
    doc["issuers"][0]["keys"][0]["active_until_utc"] = json!("2030-01-01T00:00:00Z");
    doc
}

/// A trust root document for purpose `trust_manifest`, from the given seeds.
pub fn root_document(ed: &[u8; 32], ml: &[u8; 32]) -> Value {
    json!({"schema": "aigov.crypto_trust.v3", "issuers": [{"issuer_id": "trust-root", "keys": [{
        "profile": "hybrid-v1",
        "ed25519_public_key_base64": STANDARD.encode(public_keys_for_seeds(ed, ml).unwrap().0),
        "ml_dsa_65_public_key_base64": STANDARD.encode(public_keys_for_seeds(ed, ml).unwrap().1),
        "purposes": ["trust_manifest"], "tenants": ["trust"],
        "active_from_utc": "2020-01-01T00:00:00Z", "active_until_utc": null, "revoked_at_utc": null}]}]})
}

pub fn root_store(ed: &[u8; 32], ml: &[u8; 32]) -> TrustStore {
    load_trust(&root_document(ed, ml)).expect("root trust")
}

/// A manifest envelope and payload, signed by the given root seeds, installing `trust`.
pub struct Signed {
    pub envelope: Value,
    pub payload: Value,
    pub digest: String,
}

/// Sign a manifest with `signer` as the trust root. The signing store holds only `signer`, so a key the deployment does not trust
/// (for example `ROGUE_*`) produces a manifest that verifies under no pinned root.
/// The identity-gateway trust a manifest installs: one gateway key for the test tenant.
pub fn identity_document() -> Value {
    let ed_pub = ed25519_dalek::SigningKey::from_bytes(&[0x81u8; 32]).verifying_key().to_bytes();
    json!({"schema": "aigov.identity_gateway_trust.v1", "keys": [{
        "key_id": "gw-1", "issuer": "identity-gateway", "ed25519_public_key_base64": STANDARD.encode(ed_pub),
        "tenants": [TENANT], "active_from_utc": "2020-01-01T00:00:00Z", "active_until_utc": null, "revoked_at_utc": null}]})
}

pub fn sign_manifest(version: u64, previous: Option<&str>, trust: &Value, signer: (&[u8; 32], &[u8; 32]), now: DateTime<Utc>) -> Signed {
    let expires = now + Duration::days(30);
    let payload = json!({
        "schema": "aigov.trust_manifest.v1",
        "version": version,
        "previous_digest": previous,
        "issued_at_utc": iso(now),
        "expires_at_utc": iso(expires),
        "trust": trust,
        "identity_gateway": identity_document(),
    });
    sign_payload(payload, signer, now)
}

/// Sign an arbitrary payload under the given root seeds. Used to build manifests that are malformed on purpose.
pub fn sign_payload(payload: Value, signer: (&[u8; 32], &[u8; 32]), now: DateTime<Utc>) -> Signed {
    let expires = now + Duration::days(30);
    let root = root_store(signer.0, signer.1);
    let envelope = sign_envelope(&SignRequest {
        purpose: "trust_manifest",
        issuer_id: "trust-root",
        signer: "trust-root-operator",
        created_at_utc: &iso(now),
        expires_at_utc: Some(&iso(expires)),
        payload: &payload,
        ed25519_seed: signer.0,
        ml_dsa_65_seed: signer.1,
        trust: &root,
        now,
        profile: "hybrid-v1",
        policy_bundle_digest: None,
    })
    .expect("sign the manifest");
    let digest = payload_digest(&payload).expect("digest");
    Signed { envelope, payload, digest }
}

/// The honest signature: the real root signs.
pub fn good(version: u64, previous: Option<&str>, trust: &Value, now: DateTime<Utc>) -> Signed {
    sign_manifest(version, previous, trust, (&ROOT_ED, &ROOT_ML), now)
}

/// Write `{"envelope": ..., "payload": ...}` to `path`, as the manifest file format.
pub fn write_manifest(path: &Path, signed: &Signed) {
    let doc = json!({"envelope": signed.envelope, "payload": signed.payload});
    std::fs::write(path, serde_json::to_vec_pretty(&doc).unwrap()).expect("write manifest");
}

pub fn write_json(path: &Path, value: &Value) {
    std::fs::write(path, serde_json::to_vec_pretty(value).unwrap()).expect("write json");
}

/// The six seed lines of the authorization seed file, owner-only.
pub fn write_seed_file(path: &Path) {
    let mut lines = Vec::new();
    for i in 0..PURPOSES.len() {
        let (ed, ml) = purpose_seeds(i);
        lines.push(hex::encode(ed));
        lines.push(hex::encode(ml));
    }
    std::fs::write(path, lines.join("\n") + "\n").expect("write seeds");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).expect("chmod seeds");
    }
}


pub fn root_file(dir: &Path) -> PathBuf {
    let p = dir.join("trust-root.json");
    write_json(&p, &root_document(&ROOT_ED, &ROOT_ML));
    p
}
