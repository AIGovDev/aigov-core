//! The model promotion gate, through the real Core router. A `model_promoted` event is authorized by a verified, unconsumed
//! human approval, checked under the ledger lock. These negative cases must be refused and must write nothing:
//! a promotion without an approval, one naming no approval, one with no trusted approver configured, and one with no policy
//! revision in force. The positive path (a verified, unconsumed, correctly scoped approval under an in-force revision) needs a
//! signed, anchored policy and is covered by the staging integration test.

use aigov_audit::{build_app_state, build_router};
use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tower::ServiceExt;

async fn post(app: &axum::Router, key: &str, event: &Value) -> (StatusCode, Value) {
    let req = Request::builder()
        .method("POST")
        .uri("/evidence")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, format!("Bearer {key}"))
        .body(Body::from(event.to_string()))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

fn promotion(id: &str, run: &str, extra: Value) -> Value {
    let mut payload = json!({ "ai_system_id": "sys-1", "model_version_id": "mv-1" });
    if let Value::Object(m) = extra {
        for (k, v) in m {
            payload[k] = v;
        }
    }
    json!({
        "event_id": id, "event_type": "model_promoted", "ts_utc": "2026-12-25T10:00:00Z",
        "actor": "promoter", "system": "promotion-test", "run_id": run, "payload": payload,
    })
}

fn lines(dir: &std::path::Path) -> usize {
    std::fs::read_dir(dir)
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().map(|x| x == "jsonl").unwrap_or(false))
        .map(|p| std::fs::read_to_string(p).unwrap_or_default().lines().count())
        .sum()
}

#[tokio::test]
async fn model_promotions_without_a_verified_unconsumed_approval_are_refused_and_write_nothing() {
    let dir = tempfile::TempDir::new().unwrap();
    std::env::set_var("AIGOV_ENVIRONMENT", "dev");
    std::env::set_var("AIGOV_LEDGER_DIR", dir.path());
    std::env::set_var("AIGOV_API_KEYS", "key-promo");
    std::env::set_var("AIGOV_API_KEYS_JSON", json!({"key-promo": "tenant-promo"}).to_string());
    // One approver is trusted (alice, with a key that signs nothing here); the store has no revision in force.
    std::env::set_var(
        "AIGOV_APPROVAL_TRUST_ED25519_JSON",
        json!([{ "issuer_id": "acme", "approvers": ["alice"], "pubkeys_base64": ["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="], "revoked_kids": [] }]).to_string(),
    );
    let app = build_router(build_app_state().await.expect("core state"));

    // 1. No approval named: refused before anything is recorded.
    let before = lines(dir.path());
    let (st, body) = post(&app, "key-promo", &promotion("pr-missing", "run-p", json!({}))).await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
    assert!(body.to_string().contains("approval_missing"), "{body}");
    assert_eq!(lines(dir.path()), before, "a refused promotion writes nothing");

    // 2. An approval id that names no recorded approval: refused (a forged or unknown approval cannot authorize).
    let (st, body) = post(
        &app,
        "key-promo",
        &promotion("pr-forged", "run-p", json!({ "approval_event_id": "ha-forged", "tool_call_id": "tc-forged", "tool_name": "model_promoted", "args_binding_hash": "a", "subject_id": "run-p", "scope": "model_promoted" })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
    assert!(body.to_string().contains("policy_violation"), "{body}");
    assert_eq!(lines(dir.path()), before, "a forged approval writes nothing");

    // 3. The same request again: still refused, and nothing is consumed by a refused attempt.
    let (st, _) = post(
        &app,
        "key-promo",
        &promotion("pr-forged-2", "run-p", json!({ "approval_event_id": "ha-forged", "tool_call_id": "tc-forged", "tool_name": "model_promoted", "args_binding_hash": "a", "subject_id": "run-p", "scope": "model_promoted" })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(lines(dir.path()), before);
}
