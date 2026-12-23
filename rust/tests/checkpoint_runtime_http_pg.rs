//! The checkpoint and independent-anchoring gate in the running service: the real router and handler, a PostgreSQL ledger, a
//! witness receipt store on disk, and the environment an operator would set. Opt-in (`--ignored`); needs AIGOV_TEST_PG_ADMIN_URL.
//!
//! The cycle: with the interval at 2 and anchoring required, two events are appended and a checkpoint is recorded; a third append
//! is refused (503) until the checkpoint is witnessed; a receipt opens the gate; a corrupted receipt store fails closed; a
//! receipt for the next checkpoint opens it again. The database verifier then checks every checkpoint.
mod common;

use aigov_audit::crypto_trust::{load_trust, public_keys_for_seeds, TrustStore};
use aigov_audit::ledger_checkpoint::{Checkpoint, CheckpointSigner};
use aigov_audit::pg_checkpoints::verify_db_checkpoints;
use aigov_audit::witness::{SubmitOutcome, WitnessStore};
use aigov_audit::{build_app_state, build_router};
use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use base64::{engine::general_purpose::STANDARD, Engine};
use chrono::{DateTime, Utc};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use sqlx::postgres::PgPoolOptions;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use tower::ServiceExt;

const OP_ED: [u8; 32] = [0x71; 32];
const OP_ML: [u8; 32] = [0x72; 32];
const W_ED: [u8; 32] = [0x73; 32];
const W_ML: [u8; 32] = [0x74; 32];

fn key(ed: &[u8; 32], ml: &[u8; 32], purpose: &str) -> Value {
    let (e, m) = public_keys_for_seeds(ed, ml).unwrap();
    json!({"profile": "hybrid-v1", "ed25519_public_key_base64": STANDARD.encode(e), "ml_dsa_65_public_key_base64": STANDARD.encode(m), "purposes": [purpose], "active_from_utc": "2020-01-01T00:00:00Z", "active_until_utc": null, "revoked_at_utc": null})
}

fn at(s: &str) -> DateTime<Utc> {
    s.parse().unwrap()
}

fn event(id: &str) -> Value {
    json!({"event_id": id, "event_type": "ai_discovery_reported", "ts_utc": "2026-11-29T10:00:00Z", "actor": "a", "system": "s", "run_id": "run-cp-http", "payload": {}})
}

async fn post(app: &axum::Router, body: &Value) -> (StatusCode, Value) {
    let req = Request::builder()
        .method("POST")
        .uri("/evidence")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, "Bearer agent-k")
        .body(Body::from(body.to_string()))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

fn write_private(path: &Path, text: &str) {
    fs::write(path, text).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

/// The witness signs a receipt for a checkpoint chain (the witness host's job; here, in the test, with the witness seeds).
fn witness_receipt(
    store: &Path,
    chain: &[Checkpoint],
    op_trust: &TrustStore,
    wt: &TrustStore,
) -> SubmitOutcome {
    // The runtime verifies receipts at the current time, so the witness signs at the current time too.
    let now = Utc::now();
    let stamp = now.format("%Y-%m-%dT%H:%M:%SZ").to_string();
    let s = WitnessStore::open(store).unwrap();
    let signer = CheckpointSigner {
        issuer_id: "witness",
        signer: "witness-1",
        created_at_utc: &stamp,
        ed25519_seed: &W_ED,
        ml_dsa_65_seed: &W_ML,
        trust: wt,
        now,
    };
    s.submit(chain, op_trust, &signer, ("witness-1", &stamp), now, now)
        .unwrap()
        .0
}

#[tokio::test]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn the_running_service_gates_appends_on_witness_receipts() {
    let Some(url) = common::fresh_database_url().await else {
        panic!("AIGOV_TEST_PG_ADMIN_URL is required (fail closed)");
    };
    let dir = tempfile::tempdir().unwrap();
    let p = |n: &str| dir.path().join(n).to_string_lossy().to_string();

    // Trust roots and seeds, as separate files: the operator's (seeds and public trust) and the witness's (its own trust).
    write_private(
        &dir.path().join("op-seeds.txt"),
        &format!("{}\n{}\n", hex::encode(OP_ED), hex::encode(OP_ML)),
    );
    fs::write(dir.path().join("op-trust.json"), json!({"schema": "aigov.crypto_trust.v2", "issuers": [{"issuer_id": "ops", "keys": [key(&OP_ED, &OP_ML, "ledger_checkpoint")]}]}).to_string()).unwrap();
    fs::write(dir.path().join("w-trust.json"), json!({"schema": "aigov.crypto_trust.v2", "issuers": [{"issuer_id": "witness", "keys": [key(&W_ED, &W_ML, "ledger_anchor")]}]}).to_string()).unwrap();
    let op_trust = load_trust(
        &serde_json::from_str(&fs::read_to_string(dir.path().join("op-trust.json")).unwrap())
            .unwrap(),
    )
    .unwrap();
    let w_trust = load_trust(
        &serde_json::from_str(&fs::read_to_string(dir.path().join("w-trust.json")).unwrap())
            .unwrap(),
    )
    .unwrap();

    std::env::set_var("AIGOV_LEDGER_BACKEND", "postgres");
    std::env::set_var("AIGOV_DATABASE_URL", &url);
    std::env::set_var("AIGOV_AUTO_MIGRATE", "true");
    std::env::set_var("AIGOV_ENVIRONMENT", "dev");
    std::env::set_var("AIGOV_POLICY_DIR", env!("CARGO_MANIFEST_DIR"));
    std::env::set_var("AIGOV_API_USAGE_STORE", "memory");
    std::env::set_var("AIGOV_API_KEYS", "agent-k");
    std::env::set_var("AIGOV_API_KEYS_JSON", r#"{"agent-k":"t1"}"#);
    std::env::set_var("AIGOV_LEDGER_DIR", dir.path());
    std::env::set_var("AIGOV_LEDGER_CHECKPOINT_INTERVAL", "2");
    std::env::set_var("AIGOV_CHECKPOINT_SEED_FILE", p("op-seeds.txt"));
    std::env::set_var("AIGOV_CHECKPOINT_TRUST_FILE", p("op-trust.json"));
    std::env::set_var("AIGOV_REQUIRE_INDEPENDENT_ANCHOR", "1");
    std::env::set_var("AIGOV_WITNESS_TRUST_FILE", p("w-trust.json"));
    std::env::set_var("AIGOV_WITNESS_RECEIPTS_FILE", p("receipts.jsonl"));

    let state = build_app_state()
        .await
        .expect("app state with checkpoint runtime");
    let pool = state.pool.clone();
    let app = build_router(state);

    // 1. Two events: the second reaches the interval and a checkpoint is recorded.
    for i in 1..=2 {
        let (s, b) = post(&app, &event(&format!("e{i}"))).await;
        assert_eq!(s, StatusCode::OK, "append e{i}: {b}");
    }
    let (count,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM ledger_checkpoints WHERE tenant_id = 't1'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(count, 1, "a checkpoint was recorded at the interval");

    // 2. The third append is refused until that checkpoint is witnessed (fail closed).
    let (s, b) = post(&app, &event("e3")).await;
    assert_eq!(
        s,
        StatusCode::SERVICE_UNAVAILABLE,
        "unwitnessed growth must be refused: {b}"
    );
    assert_eq!(
        b.pointer("/error/code").and_then(Value::as_str),
        Some("INDEPENDENT_ANCHOR_REQUIRED"),
        "{b}"
    );
    let (events,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM ledger_events WHERE tenant_id = 't1'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(events, 2, "a refused append writes nothing");

    // 3. The witness receipts checkpoint 0; the gate opens.
    let cp0: (String,) = sqlx::query_as(
        "SELECT checkpoint_json FROM ledger_checkpoints WHERE tenant_id = 't1' AND sequence = 0",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let chain0 = vec![serde_json::from_str::<Value>(&cp0.0)
        .map(|v| Checkpoint {
            envelope: v["envelope"].clone(),
            payload: v["payload"].clone(),
        })
        .unwrap()];
    assert_eq!(
        witness_receipt(
            &dir.path().join("receipts.jsonl"),
            &chain0,
            &op_trust,
            &w_trust
        ),
        SubmitOutcome::Issued
    );
    let (s, b) = post(&app, &event("e3")).await;
    assert_eq!(
        s,
        StatusCode::OK,
        "witnessed checkpoint opens the gate: {b}"
    );
    let (s, b) = post(&app, &event("e4")).await;
    assert_eq!(s, StatusCode::OK, "append e4: {b}");

    // 4. A tampered receipt store fails closed: the gate cannot trust it, so growth is refused.
    let store = dir.path().join("receipts.jsonl");
    let good = fs::read_to_string(&store).unwrap();
    fs::write(
        &store,
        good.replacen("\"record_count\":2", "\"record_count\":9", 1),
    )
    .unwrap();
    let (s, b) = post(&app, &event("e5")).await;
    assert_eq!(
        s,
        StatusCode::SERVICE_UNAVAILABLE,
        "a store that does not verify must not open the gate: {b}"
    );
    fs::write(&store, &good).unwrap();

    // 5. The checkpoint at 4 is recorded; growth past it is refused until it is witnessed; then a receipt opens it.
    let (count,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM ledger_checkpoints WHERE tenant_id = 't1'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(count, 2, "the checkpoint at 4 was recorded");
    let (s, _) = post(&app, &event("e5")).await;
    assert_eq!(
        s,
        StatusCode::SERVICE_UNAVAILABLE,
        "the checkpoint at 4 is not yet witnessed"
    );
    let cp: Vec<Checkpoint> = {
        let rows: Vec<(String,)> = sqlx::query_as("SELECT checkpoint_json FROM ledger_checkpoints WHERE tenant_id = 't1' ORDER BY sequence").fetch_all(&pool).await.unwrap();
        rows.iter()
            .map(|r| {
                let v: Value = serde_json::from_str(&r.0).unwrap();
                Checkpoint {
                    envelope: v["envelope"].clone(),
                    payload: v["payload"].clone(),
                }
            })
            .collect()
    };
    assert_eq!(
        witness_receipt(&store, &cp, &op_trust, &w_trust),
        SubmitOutcome::Issued
    );
    let (s, b) = post(&app, &event("e5")).await;
    assert_eq!(
        s,
        StatusCode::OK,
        "the witnessed checkpoint at 4 opens the gate: {b}"
    );

    // 6. The database verifier accepts every checkpoint against the ledger.
    let now = Utc::now();
    let v = verify_db_checkpoints(&pool, "t1", &op_trust, now, now)
        .await
        .unwrap();
    assert_eq!((v.checkpoints, v.ledger_records), (2, 5));
    let _ = PgPoolOptions::new();
}
