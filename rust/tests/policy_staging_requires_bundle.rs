//! Staging refuses to start without a signed policy bundle. There is no unsigned or default-policy start.
use aigov_audit::build_app_state;

#[tokio::test]
async fn staging_without_a_signed_bundle_refuses_to_start() {
    let ledger = tempfile::tempdir().expect("tempdir");
    let empty_dir = tempfile::tempdir().expect("tempdir");
    std::env::set_var("AIGOV_LEDGER_DIR", ledger.path());
    std::env::set_var("AIGOV_API_KEYS", "stg-key");
    std::env::set_var("AIGOV_API_KEYS_JSON", r#"{"stg-key":"tenant-stg"}"#);
    std::env::set_var(
        "AIGOV_PRINCIPALS_JSON",
        r#"{"stg-key":{"principal":"agent:stg","identity":"agent:stg","role":"agent","tenant":"tenant-stg"}}"#,
    );
    std::env::set_var("AIGOV_ENVIRONMENT", "staging");
    std::env::set_var("AIGOV_POLICY_DIR", empty_dir.path());
    std::env::remove_var("AIGOV_POLICY_FILE");
    std::env::remove_var("AIGOV_POLICY_BUNDLE_FILE");
    std::env::remove_var("AIGOV_ALLOW_UNSIGNED_POLICY_FILE");
    std::env::remove_var("AIGOV_POLICY_TRUST_ED25519_JSON");
    std::env::remove_var("AIGOV_DATABASE_URL");
    std::env::remove_var("DATABASE_URL");
    let err = build_app_state()
        .await
        .err()
        .expect("staging without a signed bundle must refuse to start");
    assert!(
        err.contains("staging requires a signed policy bundle"),
        "unexpected refusal: {err}"
    );
}
