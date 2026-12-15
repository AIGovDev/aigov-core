use aigov_audit::hybrid_export_signing::{
    hybrid_public_keys, sign_hybrid_export, verify_hybrid_export, HybridExportTrust,
};
use chrono::{TimeZone, Utc};
use serde_json::Value;

#[test]
fn hybrid_export_requires_both_signatures_and_active_trust() {
    let export: Value = serde_json::from_str(include_str!(
        "../../contracts/fixtures/interop/rust-signed-export-v3.json"
    ))
    .unwrap();
    let ed = [7u8; 32];
    let ml = [9u8; 32];
    let (ed_pub, ml_pub) = hybrid_public_keys(&ed, &ml).unwrap();
    let trust = HybridExportTrust {
        issuer_id: "test-issuer".into(),
        ed25519_public_key_base64: ed_pub,
        ml_dsa_65_public_key_base64: ml_pub,
        active_from_utc: "2020-01-01T00:00:00Z".into(),
        active_until_utc: None,
        revoked: false,
    };
    let now = Utc.with_ymd_and_hms(2030, 1, 1, 0, 0, 0).unwrap();
    let sig = sign_hybrid_export(
        &export,
        &trust,
        "signer",
        "2029-12-31T00:00:00Z",
        Some("2031-01-01T00:00:00Z"),
        &ed,
        &ml,
        now,
    )
    .unwrap();
    verify_hybrid_export(&export, &sig, &trust, now).unwrap();
    let mut bad = sig.clone();
    bad.ed25519_signature_base64 = bad.ml_dsa_65_signature_base64.clone();
    assert!(verify_hybrid_export(&export, &bad, &trust, now).is_err());
    bad = sig.clone();
    bad.ml_dsa_65_signature_base64 = bad.ed25519_signature_base64.clone();
    assert!(verify_hybrid_export(&export, &bad, &trust, now).is_err());
    bad = sig.clone();
    bad.signer = "other".into();
    assert!(verify_hybrid_export(&export, &bad, &trust, now).is_err());
    let mut revoked = trust.clone();
    revoked.revoked = true;
    assert!(verify_hybrid_export(&export, &sig, &revoked, now).is_err());
    let expired = Utc.with_ymd_and_hms(2031, 1, 1, 0, 0, 0).unwrap();
    assert!(verify_hybrid_export(&export, &sig, &trust, expired).is_err());
    let mut changed = export.clone();
    changed["environment"] = "changed".into();
    assert!(verify_hybrid_export(&changed, &sig, &trust, now).is_err());
}
