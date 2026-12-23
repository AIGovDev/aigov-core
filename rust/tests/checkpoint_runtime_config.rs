//! Startup configuration of checkpoints and independent anchoring: unset means off; an inconsistent or unreadable setting refuses
//! startup. One test in this binary, because the environment is process-wide.
use aigov_audit::checkpoint_runtime::CheckpointRuntime;
use std::fs;
use std::os::unix::fs::PermissionsExt;

const VARS: [&str; 7] = [
    "AIGOV_LEDGER_CHECKPOINT_INTERVAL",
    "AIGOV_REQUIRE_INDEPENDENT_ANCHOR",
    "AIGOV_CHECKPOINT_SEED_FILE",
    "AIGOV_CHECKPOINT_TRUST_FILE",
    "AIGOV_WITNESS_TRUST_FILE",
    "AIGOV_WITNESS_RECEIPTS_FILE",
    "AIGOV_TEST_UNUSED",
];

fn clear() {
    for v in VARS {
        std::env::remove_var(v);
    }
}

#[test]
fn startup_configuration_is_off_by_default_and_refuses_inconsistency() {
    clear();
    assert!(
        CheckpointRuntime::from_env().unwrap().is_none(),
        "unset means off"
    );

    std::env::set_var("AIGOV_LEDGER_CHECKPOINT_INTERVAL", "0");
    assert!(
        CheckpointRuntime::from_env().unwrap().is_none(),
        "zero means off"
    );

    std::env::set_var("AIGOV_REQUIRE_INDEPENDENT_ANCHOR", "1");
    let err = CheckpointRuntime::from_env().err().unwrap();
    assert!(
        err.contains("needs AIGOV_LEDGER_CHECKPOINT_INTERVAL > 0"),
        "{err}"
    );

    std::env::set_var("AIGOV_LEDGER_CHECKPOINT_INTERVAL", "not-a-number");
    assert!(CheckpointRuntime::from_env()
        .err()
        .unwrap()
        .contains("non-negative integer"));

    std::env::set_var("AIGOV_LEDGER_CHECKPOINT_INTERVAL", "5");
    std::env::set_var("AIGOV_REQUIRE_INDEPENDENT_ANCHOR", "yes");
    assert!(CheckpointRuntime::from_env()
        .err()
        .unwrap()
        .contains("must be 0 or 1"));

    // Interval set, anchoring not required, no seed file: refused, the checkpoint key is mandatory.
    std::env::set_var("AIGOV_REQUIRE_INDEPENDENT_ANCHOR", "0");
    assert!(CheckpointRuntime::from_env()
        .err()
        .unwrap()
        .contains("AIGOV_CHECKPOINT_SEED_FILE"));

    // A seed file readable by others is refused before anything is read.
    let dir = tempfile::tempdir().unwrap();
    let seeds = dir.path().join("seeds.txt");
    fs::write(
        &seeds,
        format!("{}\n{}\n", "11".repeat(32), "22".repeat(32)),
    )
    .unwrap();
    fs::set_permissions(&seeds, fs::Permissions::from_mode(0o644)).unwrap();
    std::env::set_var("AIGOV_CHECKPOINT_SEED_FILE", &seeds);
    std::env::set_var(
        "AIGOV_CHECKPOINT_TRUST_FILE",
        dir.path().join("missing.json"),
    );
    assert!(CheckpointRuntime::from_env()
        .err()
        .unwrap()
        .contains("must not be readable by group or others"));

    // Owner-only seeds, but a missing trust file: refused.
    fs::set_permissions(&seeds, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(CheckpointRuntime::from_env()
        .err()
        .unwrap()
        .contains("missing.json"));

    // Witness trust and receipts must be configured together.
    fs::write(
        dir.path().join("trust.json"),
        r#"{"schema":"aigov.crypto_trust.v2","issuers":[]}"#,
    )
    .unwrap();
    std::env::set_var("AIGOV_CHECKPOINT_TRUST_FILE", dir.path().join("trust.json"));
    std::env::set_var("AIGOV_WITNESS_TRUST_FILE", dir.path().join("trust.json"));
    assert!(CheckpointRuntime::from_env()
        .err()
        .unwrap()
        .contains("must be set together"));

    clear();
}
