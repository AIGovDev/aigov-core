//! Test-fixture signer for the hybrid approval path. It exists so that integration tests of other components can produce
//! approver-signed artifacts from isolated, test-only keys. It refuses to run unless `AIGOV_TEST_SIGNER=1` is set, and it must
//! never be deployed: production approvals are signed in an approver-controlled environment.
//!
//! Commands (all keys are given as 32-byte hex seeds):
//! - `public --ed25519-seed H --ml-dsa-seed H`: prints the base64 public keys as JSON `{ed25519_public_key_base64, ml_dsa_65_public_key_base64}`.
//! - `approval --ed25519-seed H --ml-dsa-seed H --approval-id I --tenant T --approver-id P --tool-name N --args-hash X
//!   --approved-at R --expires-at R --issuer-id ID`: prints the signed approval `{envelope, payload}`.

use aigov_audit::authorization_hybrid::{build_approval, sign_approval};
use aigov_audit::crypto_trust::public_keys_for_seeds;
use aigov_audit::ledger_checkpoint::CheckpointSigner;
use base64::{engine::general_purpose::STANDARD, Engine};
use chrono::Utc;
use serde_json::{json, Value};

fn arg(args: &[String], name: &str) -> Result<String, String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1).cloned())
        .ok_or(format!("missing {name}"))
}

fn seed(args: &[String], name: &str) -> Result<[u8; 32], String> {
    let bytes = hex::decode(arg(args, name)?).map_err(|_| format!("{name} is not hex"))?;
    bytes.as_slice().try_into().map_err(|_| format!("{name} must be 32 bytes"))
}

fn run(args: &[String]) -> Result<String, String> {
    if std::env::var("AIGOV_TEST_SIGNER").as_deref() != Ok("1") {
        return Err("aigov_test_signer refuses to run without AIGOV_TEST_SIGNER=1 (test fixtures only)".into());
    }
    let cmd = args.get(1).ok_or("a command is required: public | approval | manifest | policy-bundle | public-v2 | approval-v2")?;
    match cmd.as_str() {
        "public" => {
            let (e, m) = public_keys_for_seeds(&seed(args, "--ed25519-seed")?, &seed(args, "--ml-dsa-seed")?)
                .map_err(|e| e.reason.as_str().to_string())?;
            Ok(json!({"ed25519_public_key_base64": STANDARD.encode(e), "ml_dsa_65_public_key_base64": STANDARD.encode(m)}).to_string())
        }
        "approval" => {
            let ed = seed(args, "--ed25519-seed")?;
            let ml = seed(args, "--ml-dsa-seed")?;
            let (e, m) = public_keys_for_seeds(&ed, &ml).map_err(|e| e.reason.as_str().to_string())?;
            let trust = aigov_audit::crypto_trust::load_trust(&json!({"schema": "aigov.crypto_trust.v3", "issuers": [{"issuer_id": arg(args, "--issuer-id")?, "keys": [{
                "profile": "hybrid-v1",
                "ed25519_public_key_base64": STANDARD.encode(e),
                "ml_dsa_65_public_key_base64": STANDARD.encode(m),
                "purposes": ["human_approval"],
                "tenants": [arg(args, "--tenant")?],
                "active_from_utc": "2020-01-01T00:00:00Z",
                "active_until_utc": null,
                "revoked_at_utc": null
            }]}]}))
            .map_err(|e| e.reason.as_str().to_string())?;
            let now = Utc::now();
            let created = now.format("%Y-%m-%dT%H:%M:%SZ").to_string();
            let payload = build_approval(
                &arg(args, "--approval-id")?,
                &arg(args, "--tenant")?,
                &arg(args, "--approver-id")?,
                &arg(args, "--tool-name")?,
                &arg(args, "--args-hash")?,
                &arg(args, "--approved-at")?,
                &arg(args, "--expires-at")?,
            );
            let signer = CheckpointSigner {
                issuer_id: &arg(args, "--issuer-id")?,
                signer: "test-approver",
                created_at_utc: &created,
                ed25519_seed: &ed,
                ml_dsa_65_seed: &ml,
                trust: &trust,
                now,
            };
            let signed = sign_approval(&payload, &signer)?;
            Ok(json!({"envelope": signed.envelope, "payload": signed.payload}).to_string())
        }
        "public-v2" => {
            // The approver public key and the registry kid for a deterministic test approver seed.
            use aigov_audit::approval_evidence::kid_for;
            use ed25519_dalek::SigningKey;
            let ed = seed(args, "--ed25519-seed")?;
            let pk = SigningKey::from_bytes(&ed).verifying_key().to_bytes();
            Ok(json!({"pubkey_base64": STANDARD.encode(pk), "kid": kid_for(&pk)}).to_string())
        }
        "approval-v2" => {
            // Signs one v2 approval with a test seed. The binding is the canonical message Core verifies (binding_message).
            use aigov_audit::approval_evidence::{binding_message, kid_for};
            use aigov_audit::schema::EvidenceEvent;
            use ed25519_dalek::{Signer, SigningKey};
            let ed = seed(args, "--ed25519-seed")?;
            let file = arg(args, "--payload")?;
            let text = std::fs::read_to_string(&file).map_err(|e| format!("{file}: {e}"))?;
            let mut body: serde_json::Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
            let key = SigningKey::from_bytes(&ed);
            let kid = kid_for(&key.verifying_key().to_bytes());
            body["payload"]["signing_kid"] = json!(kid);
            let ev: EvidenceEvent = serde_json::from_value(json!({
                "event_id": body["event_id"].as_str().ok_or("event_id missing")?,
                "event_type": "human_approved",
                "ts_utc": body["ts_utc"].as_str().unwrap_or("2026-12-28T00:00:00Z"),
                "actor": body["payload"]["approver_id"].as_str().unwrap_or(""),
                "system": "approval-test",
                "run_id": body["run_id"].as_str().ok_or("run_id missing")?,
                "payload": body["payload"].clone(),
            }))
            .map_err(|e| e.to_string())?;
            let msg = binding_message(&ev).map_err(|e| e.to_string())?;
            let sig = key.sign(&msg);
            body["payload"]["signature"] = json!(STANDARD.encode(sig.to_bytes()));
            Ok(body["payload"].to_string())
        }
        "manifest" => {
            // A trust manifest for the trust root given by --root-ed-seed/--root-ml-seed, installing the authorization trust (--trust) and the
            // identity-gateway trust (--identity), as version --version after --previous-digest (omitted for version 1). Prints
            // {envelope, payload, digest, root}: the manifest file, its anchored digest, and the public root document for the root file.
            let ed = seed(args, "--root-ed-seed")?;
            let ml = seed(args, "--root-ml-seed")?;
            let (e, m) = public_keys_for_seeds(&ed, &ml).map_err(|e| e.reason.as_str().to_string())?;
            let root_doc = json!({"schema": "aigov.crypto_trust.v3", "issuers": [{"issuer_id": "trust-root", "keys": [{
                "profile": "hybrid-v1",
                "ed25519_public_key_base64": STANDARD.encode(e),
                "ml_dsa_65_public_key_base64": STANDARD.encode(m),
                "purposes": ["trust_manifest"],
                "tenants": ["trust"],
                "active_from_utc": "2020-01-01T00:00:00Z",
                "active_until_utc": null,
                "revoked_at_utc": null
            }]}]});
            let root = aigov_audit::crypto_trust::load_trust(&root_doc).map_err(|e| e.reason.as_str().to_string())?;
            let read = |name: &str| -> Result<Value, String> {
                let path = arg(args, name)?;
                let text = std::fs::read_to_string(&path).map_err(|e| format!("{path}: {e}"))?;
                serde_json::from_str(&text).map_err(|e| format!("{path}: {e}"))
            };
            let trust = read("--trust")?;
            let identity = read("--identity")?;
            let version: u64 = arg(args, "--version")?.parse().map_err(|_| "--version must be an integer".to_string())?;
            let previous = args.iter().position(|a| a == "--previous-digest").and_then(|i| args.get(i + 1).cloned());
            let issued = arg(args, "--issued-at")?;
            let expires = arg(args, "--expires-at")?;
            let now = chrono::DateTime::parse_from_rfc3339(&issued).map_err(|_| "--issued-at must be RFC 3339".to_string())?.with_timezone(&Utc);
            let payload = json!({
                "schema": "aigov.trust_manifest.v1",
                "version": version,
                "previous_digest": previous,
                "issued_at_utc": issued,
                "expires_at_utc": expires,
                "trust": trust,
                "identity_gateway": identity,
            });
            let envelope = aigov_audit::crypto_trust::sign_envelope(&aigov_audit::crypto_trust::SignRequest {
                purpose: "trust_manifest",
                issuer_id: "trust-root",
                signer: "trust-root-operator",
                created_at_utc: &issued,
                expires_at_utc: Some(&expires),
                payload: &payload,
                ed25519_seed: &ed,
                ml_dsa_65_seed: &ml,
                trust: &root,
                now,
                profile: "hybrid-v1",
                policy_bundle_digest: None,
            })
            .map_err(|e| e.reason.as_str().to_string())?;
            let digest = aigov_audit::crypto_trust::payload_digest(&payload).map_err(|e| e.reason.as_str().to_string())?;
            Ok(json!({"envelope": envelope, "payload": payload, "digest": digest, "root": root_doc}).to_string())
        }
        "policy-bundle" => {
            // A minimal signed aigov.policy.v1 bundle, signed by the test seed. Written to --out; prints its path.
            use aigov_audit::contracts::AIGovPolicyV1;
            use aigov_audit::policy_signing::{policy_payload_digest_sha256, policy_signature_digest_v2};
            use ed25519_dalek::{Signer, SigningKey};
            let ed = seed(args, "--ed25519-seed")?;
            let issuer = arg(args, "--issuer-id")?;
            let out = arg(args, "--out")?;
            let created = "2026-01-01T00:00:00Z";
            let mut doc = json!({
                "schema": "aigov.policy.v1",
                "policy_id": "test-staging-policy",
                "version": "1",
                "created_at_utc": created,
                "issuer": { "issuer_id": issuer, "display_name": "test signer" },
                "selectors": { "tenants": ["*"], "environments": ["*"] },
                "inherits": [],
                "ingest_rules": { "unknown_event_types": { "behavior": "allow" }, "event_types": {} },
                "verdict_rules": { "required_evidence_codes": [], "invalid_conditions": [] },
                "signatures": []
            });
            let policy: AIGovPolicyV1 = serde_json::from_value(doc.clone()).map_err(|e| e.to_string())?;
            let digest = policy_payload_digest_sha256(&policy);
            let v2 = policy_signature_digest_v2(&digest, &issuer, "test-signer", created, None);
            let sig = SigningKey::from_bytes(&ed).sign(v2.as_bytes());
            doc["signatures"] = json!([{
                "kind": "ed25519",
                "payload_version": 2,
                "signer": "test-signer",
                "created_at_utc": created,
                "expires_at_utc": null,
                "payload_digest_sha256": v2,
                "signature": { "encoding": "base64", "value": STANDARD.encode(sig.to_bytes()) },
                "sigstore": null,
            }]);
            std::fs::write(&out, serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?)
                .map_err(|e| format!("{out}: {e}"))?;
            Ok(json!({"bundle": out}).to_string())
        }
        other => Err(format!("unknown command {other}")),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match run(&args) {
        Ok(out) => println!("{out}"),
        Err(e) => {
            eprintln!("aigov_test_signer: {e}");
            std::process::exit(2);
        }
    }
}
