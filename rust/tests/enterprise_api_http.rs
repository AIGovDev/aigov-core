//! HTTP tests for the enterprise team API (`/api/me`, `/api/assessments`, `/api/compliance-workflow*`).
//!
//! Requires `DATABASE_URL` (a disposable PostgreSQL database; the test runs migrations on it) and `openssl` on PATH. A loopback
//! JWKS server stands in for Supabase. Run with `cargo test --test enterprise_api_http -- --ignored`.
//! Nothing here touches the Core audit ledger.

use aigov_audit::{build_app_state, build_router};
use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use axum::routing::get;
use axum::Json;
use base64::Engine;
use http_body_util::BodyExt;
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use serde_json::{json, Value};
use tower::ServiceExt;
use uuid::Uuid;

const KID: &str = "sb-test-key";

fn key_material() -> &'static (String, String) {
    static KEY: std::sync::OnceLock<(String, String)> = std::sync::OnceLock::new();
    KEY.get_or_init(|| {
        let dir = tempfile::tempdir().expect("temp dir");
        let key = dir.path().join("k.pem");
        let key_s = key.to_str().unwrap();
        let st = std::process::Command::new("openssl")
            .args(["genrsa", "-out", key_s, "2048"])
            .status()
            .expect("openssl");
        assert!(st.success());
        let out = std::process::Command::new("openssl")
            .args(["rsa", "-in", key_s, "-noout", "-modulus"])
            .output()
            .expect("openssl");
        let hex = String::from_utf8(out.stdout).unwrap();
        let hex = hex.trim().trim_start_matches("Modulus=");
        let n: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        (
            std::fs::read_to_string(&key).unwrap(),
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(n),
        )
    })
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

/// A Supabase-style access token: RS256, `iss` = the configured Supabase issuer, `sub` = the user id.
fn sb_token(issuer: &str, user: Uuid) -> String {
    let mut h = Header::new(Algorithm::RS256);
    h.kid = Some(KID.into());
    let claims =
        json!({ "sub": user.to_string(), "iss": issuer, "iat": now(), "exp": now() + 300 });
    encode(
        &h,
        &claims,
        &EncodingKey::from_rsa_pem(key_material().0.as_bytes()).unwrap(),
    )
    .unwrap()
}

struct Fixture {
    team_a: Uuid,
    team_b: Uuid,
    alice: Uuid,      // admin in A
    bob: Uuid,        // viewer in A
    reviewer: Uuid,   // reviewer in A
    compliance: Uuid, // compliance_officer in A
    carol: Uuid,      // compliance_officer in A, viewer in B (two teams)
    eve: Uuid,        // admin in B
    dave: Uuid,       // no membership
}

async fn seed(pool: &sqlx::PgPool) -> Fixture {
    let f = Fixture {
        team_a: Uuid::new_v4(),
        team_b: Uuid::new_v4(),
        alice: Uuid::new_v4(),
        bob: Uuid::new_v4(),
        reviewer: Uuid::new_v4(),
        compliance: Uuid::new_v4(),
        carol: Uuid::new_v4(),
        eve: Uuid::new_v4(),
        dave: Uuid::new_v4(),
    };
    for (id, name) in [(f.team_a, "Team A"), (f.team_b, "Team B")] {
        sqlx::query("insert into public.teams (id, name) values ($1, $2)")
            .bind(id)
            .bind(name)
            .execute(pool)
            .await
            .unwrap();
    }
    for (team, user, role) in [
        (f.team_a, f.alice, "admin"),
        (f.team_a, f.bob, "viewer"),
        (f.team_a, f.reviewer, "reviewer"),
        (f.team_a, f.compliance, "compliance_officer"),
        (f.team_a, f.carol, "compliance_officer"),
        (f.team_b, f.carol, "viewer"),
        (f.team_b, f.eve, "admin"),
    ] {
        sqlx::query("insert into public.team_members (team_id, user_id, role) values ($1, $2, $3)")
            .bind(team)
            .bind(user)
            .bind(role)
            .execute(pool)
            .await
            .unwrap();
    }
    f
}

async fn call(
    app: &axum::Router,
    method: &str,
    uri: &str,
    token: Option<&str>,
    team: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut b = Request::builder().method(method).uri(uri);
    if let Some(t) = token {
        b = b.header(header::AUTHORIZATION, format!("Bearer {t}"));
    }
    if let Some(t) = team {
        b = b.header("x-aigov-team-id", t);
    }
    let payload = match body {
        Some(v) => {
            b = b.header(header::CONTENT_TYPE, "application/json");
            Body::from(v.to_string())
        }
        None => Body::empty(),
    };
    let resp = app.clone().oneshot(b.body(payload).unwrap()).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let parsed = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()));
    (status, parsed)
}

fn code(body: &Value) -> &str {
    body.pointer("/error/code")
        .and_then(|v| v.as_str())
        .unwrap_or("")
}

#[tokio::test]
#[ignore = "requires DATABASE_URL (disposable PostgreSQL) and openssl"]
async fn enterprise_team_api_membership_rbac_and_workflow() {
    let Ok(database_url) = std::env::var("DATABASE_URL") else {
        panic!("set DATABASE_URL to a disposable PostgreSQL database");
    };
    let pool = sqlx::PgPool::connect(&database_url)
        .await
        .expect("connect to DATABASE_URL");
    sqlx::migrate!("./migrations")
        .run(&pool)
        .await
        .expect("migrations");

    // Loopback Supabase stand-in: serves the JWKS at the path the verifier fetches.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let supabase = format!("http://127.0.0.1:{port}");
    let issuer = format!("{supabase}/auth/v1");
    let jwks = json!({"keys": [{"kid": KID, "kty": "RSA", "alg": "RS256", "use": "sig", "n": key_material().1, "e": "AQAB"}]});
    let jwks_app = axum::Router::new().route(
        "/auth/v1/.well-known/jwks.json",
        get(move || {
            let j = jwks.clone();
            async move { Json(j) }
        }),
    );
    tokio::spawn(async move {
        axum::serve(listener, jwks_app).await.unwrap();
    });

    let ledger = tempfile::Builder::new()
        .prefix("enterprise-ledger-")
        .tempdir()
        .unwrap();
    std::env::set_var("AIGOV_LEDGER_DIR", ledger.path());
    std::env::set_var("SUPABASE_URL", &supabase);
    std::env::remove_var("SUPABASE_JWT_AUD");
    std::env::remove_var("AIGOV_API_KEYS");
    std::env::remove_var("AIGOV_API_KEYS_JSON");

    let app = build_router(build_app_state().await.expect("core state"));
    let f = seed(&pool).await;
    let (ta, tb) = (f.team_a.to_string(), f.team_b.to_string());
    let tok = |u: Uuid| sb_token(&issuer, u);

    // 1. Authentication: a missing or unverifiable token never reaches a route.
    let (s, b) = call(&app, "GET", "/api/me", None, None, None).await;
    assert_eq!(
        (s, code(&b)),
        (StatusCode::UNAUTHORIZED, "MISSING_AUTH_TOKEN")
    );
    let mut forged = sb_token(&issuer, f.alice);
    forged.push('x');
    let (s, _) = call(&app, "GET", "/api/me", Some(&forged), None, None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    // 2. /api/me lists only the caller's stored memberships.
    let (s, b) = call(&app, "GET", "/api/me", Some(&tok(f.alice)), None, None).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(b["teams"].as_array().unwrap().len(), 1);
    assert_eq!(b["teams"][0]["id"], ta);
    assert_eq!(b["teams"][0]["role"], "admin");
    let (s, b) = call(&app, "GET", "/api/me", Some(&tok(f.carol)), None, None).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let teams = b["teams"].as_array().unwrap();
    assert_eq!(teams.len(), 2);
    let a = teams.iter().find(|t| t["id"] == ta).expect("team A");
    let b = teams.iter().find(|t| t["id"] == tb).expect("team B");
    assert_eq!(a["role"], "compliance_officer");
    assert_eq!(a["permissions"]["promotion_action"], true);
    assert_eq!(b["role"], "viewer");
    assert_eq!(b["permissions"]["promotion_action"], false);
    assert_eq!(b["permissions"]["decision_submit"], false);

    // 3. Membership: no membership is denied; several memberships need an explicit selector; a malformed selector is refused.
    let (s, b) = call(
        &app,
        "GET",
        "/api/assessments",
        Some(&tok(f.dave)),
        None,
        None,
    )
    .await;
    assert_eq!((s, code(&b)), (StatusCode::FORBIDDEN, "NO_TEAM_MEMBERSHIP"));
    let (s, b) = call(
        &app,
        "GET",
        "/api/assessments",
        Some(&tok(f.carol)),
        None,
        None,
    )
    .await;
    assert_eq!(
        (s, code(&b)),
        (StatusCode::BAD_REQUEST, "TEAM_SELECTION_REQUIRED")
    );
    let (s, b) = call(
        &app,
        "GET",
        "/api/assessments",
        Some(&tok(f.carol)),
        Some("not-a-uuid"),
        None,
    )
    .await;
    assert_eq!((s, code(&b)), (StatusCode::BAD_REQUEST, "INVALID_TEAM_ID"));

    // 4. Cross-team denial: a selector never proves membership.
    let (s, b) = call(
        &app,
        "GET",
        "/api/assessments",
        Some(&tok(f.alice)),
        Some(&tb),
        None,
    )
    .await;
    assert_eq!((s, code(&b)), (StatusCode::FORBIDDEN, "NOT_A_TEAM_MEMBER"));
    let (s, _) = call(
        &app,
        "GET",
        "/api/assessments",
        Some(&tok(f.carol)),
        Some(&ta),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);

    // 5. Role permissions: a viewer reads but cannot submit; the denial names the permission.
    let (s, _) = call(
        &app,
        "GET",
        "/api/assessments",
        Some(&tok(f.bob)),
        None,
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let assessment = json!({"system_name": "Credit scorer", "intended_purpose": "Pre-screen applications", "risk_class": "high"});
    let (s, b) = call(
        &app,
        "POST",
        "/api/assessments",
        Some(&tok(f.bob)),
        None,
        Some(assessment.clone()),
    )
    .await;
    assert_eq!((s, code(&b)), (StatusCode::FORBIDDEN, "INSUFFICIENT_ROLE"));
    assert_eq!(b["error"]["details"]["required"], "decision_submit");
    let (s, b) = call(
        &app,
        "POST",
        "/api/assessments",
        Some(&tok(f.alice)),
        None,
        Some(assessment),
    )
    .await;
    assert_eq!(
        (s, b["team_id"].clone()),
        (StatusCode::CREATED, json!(f.team_a)),
        "{b}"
    );
    let (s, b) = call(
        &app,
        "POST",
        "/api/assessments",
        Some(&tok(f.alice)),
        None,
        Some(json!({"system_name": " ", "intended_purpose": "x", "risk_class": "high"})),
    )
    .await;
    assert_eq!(
        (s, code(&b)),
        (StatusCode::BAD_REQUEST, "INVALID_ASSESSMENT")
    );

    // 6. Workflow registration is idempotent and needs decision_submit.
    let (s, b) = call(
        &app,
        "POST",
        "/api/compliance-workflow",
        Some(&tok(f.bob)),
        None,
        Some(json!({"run_id": "run-1"})),
    )
    .await;
    assert_eq!((s, code(&b)), (StatusCode::FORBIDDEN, "INSUFFICIENT_ROLE"));
    let (s, first) = call(
        &app,
        "POST",
        "/api/compliance-workflow",
        Some(&tok(f.alice)),
        None,
        Some(json!({"run_id": "run-1"})),
    )
    .await;
    assert_eq!(
        (
            s,
            first["state"].clone(),
            first["ledger_authoritative"].clone()
        ),
        (StatusCode::OK, json!("pending_review"), json!(false))
    );
    let (_, again) = call(
        &app,
        "POST",
        "/api/compliance-workflow",
        Some(&tok(f.alice)),
        None,
        Some(json!({"run_id": "run-1"})),
    )
    .await;
    assert_eq!(
        again["id"], first["id"],
        "a repeated registration returns the existing row"
    );

    // 7. Review: reviewer may approve; the row moves once; a second review is a state conflict.
    let (s, b) = call(
        &app,
        "POST",
        "/api/compliance-workflow/run-1/review",
        Some(&tok(f.reviewer)),
        None,
        Some(json!({"decision": "allow"})),
    )
    .await;
    assert_eq!((s, code(&b)), (StatusCode::BAD_REQUEST, "INVALID_DECISION"));
    let (s, b) = call(
        &app,
        "POST",
        "/api/compliance-workflow/run-1/review",
        Some(&tok(f.reviewer)),
        None,
        Some(json!({"decision": "approve"})),
    )
    .await;
    assert_eq!(
        (s, b["state"].clone()),
        (StatusCode::OK, json!("approved")),
        "{b}"
    );
    let (s, b) = call(
        &app,
        "POST",
        "/api/compliance-workflow/run-1/review",
        Some(&tok(f.reviewer)),
        None,
        Some(json!({"decision": "reject"})),
    )
    .await;
    assert_eq!((s, code(&b)), (StatusCode::CONFLICT, "INVALID_STATE"));

    // 8. Promotion: needs promotion_action (the reviewer lacks it), only from approved, and is one-way.
    let (s, b) = call(
        &app,
        "POST",
        "/api/compliance-workflow/run-1/promotion",
        Some(&tok(f.reviewer)),
        None,
        Some(json!({"decision": "allow"})),
    )
    .await;
    assert_eq!((s, code(&b)), (StatusCode::FORBIDDEN, "INSUFFICIENT_ROLE"));
    let (s, b) = call(
        &app,
        "POST",
        "/api/compliance-workflow/run-1/promotion",
        Some(&tok(f.compliance)),
        None,
        Some(json!({"decision": "allow"})),
    )
    .await;
    assert_eq!(
        (s, b["state"].clone()),
        (StatusCode::OK, json!("promotion_allowed")),
        "{b}"
    );
    let (s, b) = call(
        &app,
        "POST",
        "/api/compliance-workflow/run-1/promotion",
        Some(&tok(f.compliance)),
        None,
        Some(json!({"decision": "block"})),
    )
    .await;
    assert_eq!((s, code(&b)), (StatusCode::CONFLICT, "INVALID_STATE"));
    let (s, b) = call(
        &app,
        "POST",
        "/api/compliance-workflow/run-missing/promotion",
        Some(&tok(f.compliance)),
        None,
        Some(json!({"decision": "allow"})),
    )
    .await;
    assert_eq!((s, code(&b)), (StatusCode::NOT_FOUND, "WORKFLOW_NOT_FOUND"));
    call(
        &app,
        "POST",
        "/api/compliance-workflow",
        Some(&tok(f.alice)),
        None,
        Some(json!({"run_id": "run-2"})),
    )
    .await;
    let (s, b) = call(
        &app,
        "POST",
        "/api/compliance-workflow/run-2/promotion",
        Some(&tok(f.compliance)),
        None,
        Some(json!({"decision": "allow"})),
    )
    .await;
    assert_eq!(
        (s, code(&b)),
        (StatusCode::CONFLICT, "INVALID_STATE"),
        "promotion from pending_review is refused"
    );

    // 9. Team boundary on the queue: team A's runs are invisible to team B, and the state filter is validated.
    call(
        &app,
        "POST",
        "/api/compliance-workflow",
        Some(&tok(f.eve)),
        None,
        Some(json!({"run_id": "run-b"})),
    )
    .await;
    let (s, b) = call(
        &app,
        "GET",
        "/api/compliance-workflow?state=promotion_allowed",
        Some(&tok(f.alice)),
        None,
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let ids: Vec<&str> = b["workflow"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| w["run_id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, vec!["run-1"]);
    let (_, b) = call(
        &app,
        "GET",
        "/api/compliance-workflow",
        Some(&tok(f.carol)),
        Some(&tb),
        None,
    )
    .await;
    let runs_b: Vec<&str> = b["workflow"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| w["run_id"].as_str().unwrap())
        .collect();
    assert_eq!(runs_b, vec!["run-b"], "team B sees only team B's runs");
    let (s, b) = call(
        &app,
        "GET",
        "/api/compliance-workflow?state=bogus",
        Some(&tok(f.alice)),
        None,
        None,
    )
    .await;
    assert_eq!(
        (s, code(&b)),
        (StatusCode::BAD_REQUEST, "INVALID_STATE_FILTER")
    );

    // 10. The team layer does not change the ledger. Core is not called here; its verdict endpoint stays the authority.
    let (s, b) = call(&app, "GET", "/api/me", Some(&tok(f.dave)), None, None).await;
    assert_eq!(
        s,
        StatusCode::OK,
        "a caller with no membership still has an identity: {b}"
    );
    assert!(b["teams"].as_array().unwrap().is_empty());
}
