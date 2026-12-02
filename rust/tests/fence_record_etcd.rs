//! R-10 against a real etcd cluster: the Rust authority follows the same fence-record protocol as the Python reference.
//!
//! Requires `AIGOV_TEST_ETCD_ENDPOINTS` (comma-separated client URLs of a three-member cluster). Without it the test is skipped
//! and prints so; a skip is not evidence.

use aigov_audit::fencing;

fn configure(endpoints: &str, cluster: &str, node: &str) {
    std::env::set_var("AIGOV_FENCING_ETCD_ENDPOINTS", endpoints);
    std::env::set_var("AIGOV_FENCING_CLUSTER", cluster);
    std::env::set_var("AIGOV_FENCING_NODE", node);
    std::env::set_var("AIGOV_FENCING_TTL_SECONDS", "3");
}

#[tokio::test]
async fn the_rust_authority_refuses_a_takeover_until_the_fence_is_recorded() {
    let Ok(endpoints) = std::env::var("AIGOV_TEST_ETCD_ENDPOINTS") else {
        eprintln!("SKIPPED: AIGOV_TEST_ETCD_ENDPOINTS is not set");
        return;
    };
    let cluster = format!("rs-{}", std::process::id());
    configure(&endpoints, &cluster, "rust-a");
    let a = fencing::config_from_env().expect("config").expect("fencing configured");

    // Not initialized: no takeover.
    let err = a.acquire().await.expect_err("an uninitialized authority must refuse");
    assert!(err.starts_with("fence_required"), "{err}");

    assert!(a.initialize().await.expect("initialize"));
    assert!(!a.initialize().await.expect("initialize again"));

    let first = a.acquire().await.expect("the first acquisition after initialization");
    // The holder's lease is gone without a fence (a crash, or an operator's revoke): the record is still held.
    a.revoke_lease(&first.lease_id).await.expect("revoke the lease");
    let err = a.acquire().await.expect_err("a revoked lease alone must not allow a takeover");
    assert!(err.starts_with("fence_required"), "{err}");

    // The fence is recorded (the holder is stopped in this test), and only then the takeover succeeds.
    assert!(a.fence_current().await.expect("fence"));
    assert!(!a.fence_current().await.expect("fence again"));
    let second = a.acquire().await.expect("acquisition after the recorded fence");
    assert!(second.epoch > first.epoch);
}
