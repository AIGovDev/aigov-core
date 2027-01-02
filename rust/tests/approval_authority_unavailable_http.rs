//! W4, the refusal of the approval endpoints when no approval authority is configured (contract section 3, `APPROVAL_AUTHORITY_UNAVAILABLE`
//! in place of the contract's `CORE_TRUST_UNAVAILABLE`). In-process HTTP; this file is its own binary because it sets the environment.

use aigov_audit::{build_app_state, build_router};
use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tower::ServiceExt;

const KEY: &str = "test-key-authority-unavailable-0001";

async fn call(app: &axum::Router, method: &str, uri: &str, body: Option<&Value>) -> (StatusCode, Value) {
    let mut b = Request::builder().method(method).uri(uri).header("Authorization", format!("Bearer {KEY}"));
    let req = match body {
        Some(v) => {
            b = b.header("content-type", "application/json");
            b.body(Body::from(serde_json::to_vec(v).unwrap())).unwrap()
        }
        None => b.body(Body::empty()).unwrap(),
    };
    let resp = app.clone().oneshot(req).await.expect("response");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap_or(json!({})))
}

#[tokio::test]
async fn approval_endpoints_refuse_with_authority_unavailable_when_no_authority_is_configured() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::env::set_var("AIGOV_LEDGER_DIR", dir.path());
    std::env::set_var("AIGOV_API_KEYS", KEY);
    std::env::set_var("AIGOV_API_KEYS_JSON", format!(r#"{{"{KEY}":"tenant-a"}}"#));
    std::env::set_var("AIGOV_ENVIRONMENT", "dev");
    std::env::set_var("AIGOV_POLICY_DIR", env!("CARGO_MANIFEST_DIR"));
    std::env::set_var("AIGOV_POLICY_FILE", concat!(env!("CARGO_MANIFEST_DIR"), "/policy.dev.json"));
    std::env::set_var("AIGOV_API_USAGE_STORE", "memory");
    for v in ["AIGOV_AUTHORIZATION_SEED_FILE", "AIGOV_TRUST_MANIFEST_FILE", "AIGOV_TRUST_ROOT_FILE", "AIGOV_DATABASE_URL", "DATABASE_URL"] {
        std::env::remove_var(v);
    }
    let app = build_router(build_app_state().await.expect("app state"));

    let (status, body) = call(&app, "POST", "/v1/approvals", Some(&json!({"promotion_payload": {}, "approval": {}}))).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["error"]["code"], json!("APPROVAL_AUTHORITY_UNAVAILABLE"), "{body}");

    let (status, body) = call(&app, "GET", "/v1/approvals/approval-x", None).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["error"]["code"], json!("APPROVAL_AUTHORITY_UNAVAILABLE"), "{body}");

    // The contract's unversioned paths are aliases of the same handlers: the same refusal, with nothing weaker behind them.
    let (status, body) = call(&app, "POST", "/approvals", Some(&json!({"promotion_payload": {}, "approval": {}}))).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["error"]["code"], json!("APPROVAL_AUTHORITY_UNAVAILABLE"), "{body}");
    let (status, body) = call(&app, "GET", "/approvals/approval-x", None).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["error"]["code"], json!("APPROVAL_AUTHORITY_UNAVAILABLE"), "{body}");
    let (status, body) = call(&app, "POST", "/authorizations", Some(&json!({}))).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    let (status, body) = call(&app, "POST", "/approval-revocations", Some(&json!({}))).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
}
