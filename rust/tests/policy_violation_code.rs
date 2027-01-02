//! A policy refusal states its stable rule code as a top-level `policy_code`, so clients need not parse the message. The code is the
//! rule that refused the event (here `missing_data_registered`), and the envelope keeps its earlier fields.
//!
//! One process-wide configuration, so the scenario runs from one test function.

use aigov_audit::{build_app_state, build_router};
use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tower::ServiceExt;

async fn post(app: &axum::Router, key: &str, body: &Value) -> (StatusCode, Value) {
    let req = Request::builder()
        .method("POST")
        .uri("/evidence")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, format!("Bearer {key}"))
        .body(Body::from(body.to_string()))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

#[tokio::test]
async fn a_policy_refusal_states_its_rule_code_as_policy_code() {
    let dir = tempfile::tempdir().unwrap();
    let ledger = dir.path().join("ledger");
    std::fs::create_dir_all(&ledger).unwrap();
    for k in ["AIGOV_POLICY_FILE", "AIGOV_POLICY_DIR", "AIGOV_KEY_REGISTRY_PATH", "AIGOV_ENVIRONMENT", "AIGOV_ENV", "AIGOV_LEDGER_DIR"] {
        std::env::remove_var(k);
    }
    std::env::set_var("AIGOV_ENV", "dev");
    std::env::set_var("AIGOV_LEDGER_DIR", &ledger);
    std::env::set_var("AIGOV_API_KEYS", "agent-k");
    std::env::set_var("AIGOV_API_KEYS_JSON", r#"{"agent-k":"t1"}"#);
    std::env::set_var(
        "AIGOV_PRINCIPALS_JSON",
        r#"{"agent-k":{"principal":"agent:policy-code","identity":"agent:policy-code","role":"agent","tenant":"t1"}}"#,
    );
    let state = build_app_state().await.expect("core state");
    let app = build_router(state);

    // A model is trained for a run that has no data registration: the dev policy refuses it, by rule.
    let event = json!({
        "event_id": "pc-train-1",
        "event_type": "model_trained",
        "ts_utc": "2026-01-01T00:00:00Z",
        "actor": "test",
        "system": "test",
        "run_id": "run-pc",
        "payload": {
            "model_version_id": "mv-pc",
            "ai_system_id": "as-pc",
            "dataset_id": "ds-pc",
            "model_type": "test",
            "artifact_path": "registry://test/model",
            "artifact_sha256": "abc1234567890123456789012345678901234567890123456789012345678901234"
        }
    });
    let (status, body) = post(&app, "agent-k", &event).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"]["code"], "policy_violation", "{body}");
    assert_eq!(body["policy_code"], "missing_data_registered", "the rule's stable code: {body}");
    // A refusal that names no rule states no code (the field is null, not absent).
    let (_, unnamed) = post(&app, "agent-k", &json!({"event_id": "pc-bad-1", "event_type": "model_trained", "ts_utc": "2026-01-01T00:00:00Z", "actor": "test", "system": "test", "run_id": "run-pc", "payload": {}})).await;
    assert!(unnamed.get("policy_code").is_some() && unnamed["policy_code"].is_null(), "{unnamed}");
    assert!(!body["error"]["message"].as_str().unwrap_or("").trim().is_empty(), "{body}");
    assert!(!body["error"]["hint"].as_str().unwrap_or("").trim().is_empty(), "{body}");
}
