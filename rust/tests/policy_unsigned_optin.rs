//! The unsigned-policy override is refused in staging, with or without the old opt-in flag.
//! Unsigned policy files are a development-only convenience; staging and production need a signed bundle.
use aigov_audit::build_app_state;

#[tokio::test]
async fn staging_refuses_unsigned_policy_file_even_with_the_former_opt_in() {
    let ledger = tempfile::tempdir().expect("tempdir");
    let policy_dir = tempfile::tempdir().expect("tempdir");
    let policy = policy_dir.path().join("policy.staging.json");
    std::fs::copy(
        concat!(env!("CARGO_MANIFEST_DIR"), "/policy.staging.json"),
        &policy,
    )
    .unwrap();
    std::env::set_var("AIGOV_LEDGER_DIR", ledger.path());
    std::env::set_var("AIGOV_API_KEYS", "pol-key-two");
    std::env::set_var("AIGOV_API_KEYS_JSON", r#"{"pol-key-two":"tenant-pol2"}"#);
    std::env::set_var(
        "AIGOV_PRINCIPALS_JSON",
        r#"{"pol-key-two":{"principal":"agent:pol2","identity":"agent:pol2","role":"agent","tenant":"tenant-pol2"}}"#,
    );
    std::env::set_var("AIGOV_ENVIRONMENT", "staging");
    std::env::set_var("AIGOV_POLICY_FILE", &policy);
    std::env::set_var("AIGOV_ALLOW_UNSIGNED_POLICY_FILE", "1");
    std::env::remove_var("AIGOV_POLICY_TRUST_ED25519_JSON");
    std::env::remove_var("AIGOV_POLICY_BUNDLE_FILE");
    std::env::remove_var("AIGOV_DATABASE_URL");
    std::env::remove_var("DATABASE_URL");
    let err = build_app_state()
        .await
        .err()
        .expect("unsigned policy file must be refused in staging");
    assert!(
        err.contains("AIGOV_ALLOW_UNSIGNED_POLICY_FILE is not permitted in staging"),
        "unexpected refusal: {err}"
    );
}
