//! Core audit HTTP surface (ledger ingest, bundle, compliance summary, export).

use crate::aigov_environment::{self, AIGovEnvironment};
use crate::api_error::{api_error, api_error_with};
use crate::api_usage::ApiUsageState;
use crate::audit_api_key::{
    gate_audit_routes_with_state, validate_api_key_allowlist_consistency, AuditApiKeyConfig,
    AuditKeyGateState, ResolvedLedgerTenant,
};
use crate::audit_export::build_audit_export_v1_from_events;
use crate::audit_store::verify_chain;
use crate::bundle::{
    bundle_document_value, bundle_sha256, collect_events_for_run, find_model_artifact_path,
    portable_evidence_digest_v1,
};
use crate::compliance_summary::{
    compliance_summary_error_json, compliance_summary_success_json, derive_verdict_from_state,
};
use crate::db::{self, DbPool};
use crate::http_observability;
use crate::ledger_storage;
use crate::ledger_view::SnapshotLedgerView;
use crate::metering;
use crate::ops_log;
use crate::policy_config::{self, PolicyConfig, PolicySource};
use crate::policy_store::PolicyStore;
use crate::project;
use crate::projection::derive_current_state_from_events_with_context;
use crate::runtime_diagnostics::{self, ProcessStartedAt};
use crate::runtime_metrics;
use crate::schema::EvidenceEvent;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::postgres::PgPoolOptions;
use std::sync::Arc;

const LEDGER_STEM: &str = "audit_log.jsonl";

/// Where the evidence ledger lives. `Filesystem` is the single-host mode (the default). `Postgres` is the database-authoritative
/// mode: independent Core instances share one database and no filesystem.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LedgerBackend {
    Filesystem,
    Postgres,
}

#[derive(Clone)]
pub struct AppState {
    pub deployment_env: AIGovEnvironment,
    pub ledger_backend: LedgerBackend,
    pub request_limits: crate::request_limits::RequestLimits,
    pub policy_store: Arc<PolicyStore>,
    pub legacy_policy: PolicyConfig,
    pub policy_source: PolicySource,
    pub pool: DbPool,
    pub usage: ApiUsageState,
    pub api_key_cfg: AuditApiKeyConfig,
    pub base_url: Option<String>,
    pub started_at: ProcessStartedAt,
    /// Signed checkpoints and independent anchoring on the PostgreSQL ledger. `None` unless configured (checkpoint_runtime.rs).
    pub checkpoint_runtime: Option<std::sync::Arc<crate::checkpoint_runtime::CheckpointRuntime>>,
}

#[derive(Debug, Deserialize)]
struct RunIdQuery {
    run_id: String,
}

/// Bundle digest versions. `aigov.bundle.v2` is the canonical digest: policy version and log label are Core's own.
/// `aigov.bundle.v1` reproduces the digest the Compliance Engine computed before Core was canonical: the caller states
/// the policy version it recorded, and the label is `rust/<ledger path>`. Nothing about the events changes between them.
const BUNDLE_DIGEST_V2: &str = "aigov.bundle.v2";
const BUNDLE_DIGEST_V1: &str = "aigov.bundle.v1";

#[derive(serde::Deserialize)]
struct BundleQuery {
    run_id: String,
    #[serde(default)]
    digest_version: Option<String>,
    #[serde(default)]
    legacy_policy_version: Option<String>,
    #[serde(default)]
    legacy_log_label: Option<String>,
}

#[derive(Clone)]
struct DigestOptions {
    version: &'static str,
    /// For v1 only: the policy version and log label the digest was recorded with. Supplied by the caller, because the
    /// label is a deployment path, not a fact Core can reconstruct. Events always come from this Core's ledger.
    legacy: Option<(String, String)>,
}

fn digest_options(
    version: Option<&str>,
    legacy_policy_version: Option<&str>,
    legacy_log_label: Option<&str>,
) -> Result<DigestOptions, (StatusCode, Json<Value>)> {
    match version.unwrap_or(BUNDLE_DIGEST_V2) {
        v if v == BUNDLE_DIGEST_V2 => Ok(DigestOptions {
            version: BUNDLE_DIGEST_V2,
            legacy: None,
        }),
        v if v == BUNDLE_DIGEST_V1 => {
            let policy = legacy_policy_version
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let label = legacy_log_label.map(str::trim).filter(|s| !s.is_empty());
            match (policy, label) {
                (Some(p), Some(l)) => Ok(DigestOptions {
                    version: BUNDLE_DIGEST_V1,
                    legacy: Some((p.to_string(), l.to_string())),
                }),
                _ => Err((
                    StatusCode::BAD_REQUEST,
                    Json(json!({
                        "ok": false,
                        "error": "legacy_inputs_required",
                        "message": "aigov.bundle.v1 requires legacy_policy_version and legacy_log_label: the inputs the digest was recorded with.",
                    })),
                )),
            }
        }
        other => Err((
            StatusCode::BAD_REQUEST,
            Json(json!({
                "ok": false,
                "error": "unsupported_digest_version",
                "message": format!("digest_version {other:?} is not supported."),
            })),
        )),
    }
}

async fn pool_from_env() -> Result<DbPool, String> {
    if db::postgres_url_configured_nonempty().is_err() {
        // No database is configured. A key lookup that reaches this pool must fail fast, not wait for the default 30 s.
        return PgPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(std::time::Duration::from_secs(2))
            .connect_lazy("postgres://localhost:5432/aigov_unused")
            .map_err(|e| format!("lazy pool: {e}"));
    }
    let pool = db::init_pool_from_env().await?;
    if matches!(
        std::env::var("AIGOV_AUTO_MIGRATE")
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_default()
            .as_str(),
        "1" | "true" | "yes" | "on"
    ) {
        db::run_sqlx_migrations(&pool).await?;
    }
    Ok(pool)
}

/// Whether a signed policy bundle is configured for this environment. Mirrors the loader's lookup:
/// `AIGOV_POLICY_BUNDLE_FILE`, then `policy.bundle.<env>.json` or `policy.bundle.json` in `AIGOV_POLICY_DIR`.
pub fn signed_bundle_configured(env: AIGovEnvironment) -> bool {
    let set = |k: &str| {
        std::env::var(k)
            .map(|v| !v.trim().is_empty())
            .unwrap_or(false)
    };
    let dir = std::env::var("AIGOV_POLICY_DIR")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from("."));
    set("AIGOV_POLICY_BUNDLE_FILE")
        || dir
            .join(format!("policy.bundle.{}.json", env.as_str()))
            .exists()
        || dir.join("policy.bundle.json").exists()
}

/// Staging and production fail closed on the legacy policy path once a signed bundle is configured.
///
/// Production always requires a signed bundle. Staging requires one only when it is configured, so
/// staging without a bundle keeps its existing (opt-in) behavior. Environment overrides and legacy
/// policy files cannot participate in verdicts when the signed bundle governs.
pub fn enforce_signed_bundle_only(env: AIGovEnvironment) -> Result<(), String> {
    let label = match env {
        AIGovEnvironment::Prod => "production",
        AIGovEnvironment::Staging => "staging",
        AIGovEnvironment::Dev => return Ok(()),
    };
    let set = |k: &str| {
        std::env::var(k)
            .map(|v| !v.trim().is_empty())
            .unwrap_or(false)
    };
    if set("AIGOV_POLICY_FILE") {
        return Err(format!(
            "refusing to start: AIGOV_POLICY_FILE is not permitted in {label}; use a signed policy bundle"
        ));
    }
    if std::env::var_os("AIGOV_ALLOW_UNSIGNED_POLICY_FILE").is_some() {
        return Err(format!(
            "refusing to start: AIGOV_ALLOW_UNSIGNED_POLICY_FILE is not permitted in {label}"
        ));
    }
    if set("AIGOV_APPROVER_ALLOWLIST") {
        return Err(format!(
            "refusing to start: AIGOV_APPROVER_ALLOWLIST is not permitted in {label}; express the allowlist in the signed bundle"
        ));
    }
    if matches!(env, AIGovEnvironment::Prod) && !signed_bundle_configured(env) {
        return Err(
            "refusing to start: production requires a signed policy bundle (AIGOV_POLICY_BUNDLE_FILE, or policy.bundle.prod.json / policy.bundle.json in AIGOV_POLICY_DIR)"
                .to_string(),
        );
    }
    // Staging and production both require a signed bundle; neither runs without one.
    if !signed_bundle_configured(env) {
        return Err(format!(
            "refusing to start: {label} requires a signed policy bundle (AIGOV_POLICY_BUNDLE_FILE, or policy.bundle.{}.json / policy.bundle.json in AIGOV_POLICY_DIR)",
            env.as_str()
        ));
    }
    Ok(())
}

/// Staging and production must not run verdicts from an unsigned policy *file*. There is no override.
///
/// Built-in defaults are part of the code and are allowed. A file from `AIGOV_POLICY_FILE` or the
/// environment-named file is refused in staging and production. The former opt-in
/// `AIGOV_ALLOW_UNSIGNED_POLICY_FILE=1` is refused as well: unsigned policy is a development-only
/// convenience (Dev is the only environment that reads a policy file). Migration: sign the policy as a
/// bundle and load it with `AIGOV_POLICY_BUNDLE_FILE` (see docs/operations/policy-signing.md).
pub fn enforce_policy_file_trust(
    deployment_env: AIGovEnvironment,
    source: &policy_config::PolicySource,
) -> Result<(), String> {
    if matches!(deployment_env, AIGovEnvironment::Dev) {
        return Ok(());
    }
    if matches!(source.kind, policy_config::PolicySourceKind::Defaults) {
        return Ok(());
    }
    if std::env::var_os("AIGOV_ALLOW_UNSIGNED_POLICY_FILE").is_some() {
        return Err(format!(
            "refusing to start: AIGOV_ALLOW_UNSIGNED_POLICY_FILE is not permitted in {}; sign the policy as a bundle and set AIGOV_POLICY_BUNDLE_FILE",
            deployment_env.as_str()
        ));
    }
    Err(format!(
        "refusing to start: unsigned policy file ({:?}) in {}; sign the policy as a bundle and set AIGOV_POLICY_BUNDLE_FILE",
        source.kind,
        deployment_env.as_str()
    ))
}

pub async fn build_app_state() -> Result<AppState, String> {
    let deployment_env = aigov_environment::resolve_from_env()?;
    refuse_fault_injection_outside_test(deployment_env)?;
    // Fail closed: a limit that cannot be read stops startup, before any other configuration is used.
    let request_limits = crate::request_limits::RequestLimits::from_env()?;
    // Explicit: an unknown value refuses to start, so a typo cannot silently select the other backend.
    let ledger_backend = ledger_backend_from_env()?;
    crate::principals::init_principals(deployment_env)?;
    let bundle_only = match deployment_env {
        AIGovEnvironment::Prod => true,
        AIGovEnvironment::Staging => true,
        AIGovEnvironment::Dev => false,
    };
    let resolved = if bundle_only {
        // The verified signed bundle is the only policy source. No legacy file is read.
        enforce_signed_bundle_only(deployment_env)?;
        policy_config::ResolvedPolicyConfig {
            config: policy_config::PolicyConfig::default(),
            source: policy_config::PolicySource {
                kind: policy_config::PolicySourceKind::Defaults,
                path: None,
            },
        }
    } else {
        let resolved = policy_config::load_for_deployment(deployment_env)?;
        enforce_policy_file_trust(deployment_env, &resolved.source)?;
        resolved
    };
    let policy_store = Arc::new(PolicyStore::load_for_deployment(
        deployment_env,
        resolved.clone(),
    )?);
    let _ = ledger_storage::validate_startup(deployment_env)?;
    crate::immutable_store::ImmutableStoreConfig::from_env()?
        .validate_startup_wiring(deployment_env)?;
    crate::audit_api_key::init_api_key_tenant_map(deployment_env)?;
    validate_api_key_allowlist_consistency(deployment_env)?;
    // Staging and production authenticate every write. Without configured principals, any holder of a key can post any
    // event type, including approvals and execution evidence, so these environments refuse to start in that configuration.
    if matches!(
        deployment_env,
        AIGovEnvironment::Prod | AIGovEnvironment::Staging
    ) && !crate::principals::principals_configured()
    {
        return Err(format!(
            "Invalid configuration: {} requires AIGOV_PRINCIPALS_JSON (or OIDC); refusing to start without authenticated principals",
            deployment_env.as_str()
        ));
    }
    crate::oidc::init_from_env(deployment_env)?;
    crate::execution_authorization::init_from_env()?;
    if crate::execution_authorization::enabled() && !crate::principals::principals_configured() {
        return Err(
            "Invalid configuration: execution authorization requires AIGOV_PRINCIPALS_JSON (separate agent, approver, and executor keys)"
                .to_string(),
        );
    }
    let pool = pool_from_env().await?;
    if ledger_backend == LedgerBackend::Postgres
        && crate::db::postgres_url_configured_nonempty().is_err()
    {
        return Err(
            "Invalid configuration: AIGOV_LEDGER_BACKEND=postgres requires AIGOV_DATABASE_URL (or DATABASE_URL)".to_string(),
        );
    }
    if crate::db::postgres_url_configured_nonempty().is_ok() {
        crate::tenant_api_keys::check_db_tenants_against_env(&pool).await?;
    }
    let usage = ApiUsageState::from_env(&pool)?;
    let api_key_cfg = AuditApiKeyConfig::from_env();
    let base_url = std::env::var("AIGOV_BASE_URL")
        .or_else(|_| std::env::var("AIGOV_BASE_URL"))
        .ok()
        .filter(|s| !s.trim().is_empty());
    // The policy revision is committed by `crate::run` after the listener is bound, so a bind failure never
    // advances the anchor. See `PolicyStore::commit_revisions`.
    // Fail closed: an inconsistent checkpoint or witness configuration stops startup.
    let checkpoint_runtime =
        crate::checkpoint_runtime::CheckpointRuntime::from_env()?.map(std::sync::Arc::new);
    Ok(AppState {
        checkpoint_runtime,
        request_limits,
        deployment_env,
        ledger_backend,
        policy_store,
        legacy_policy: resolved.config,
        policy_source: resolved.source,
        pool,
        usage,
        api_key_cfg,
        base_url,
        started_at: ProcessStartedAt::now(),
    })
}

fn gate_state(st: &AppState) -> AuditKeyGateState {
    AuditKeyGateState {
        cfg: st.api_key_cfg.clone(),
        usage: st.usage.clone(),
        pool: st.pool.clone(),
        deployment_env: st.deployment_env,
    }
}

/// Admit a request to a slot, or refuse it with 503 OVERLOADED. A refused request was not read past its headers and recorded nothing.
async fn shed_over_limit(
    State(shedder): State<std::sync::Arc<crate::request_limits::Shedder>>,
    req: axum::extract::Request,
    next: middleware::Next,
) -> axum::response::Response {
    match shedder.try_acquire() {
        Some(_slot) => next.run(req).await,
        None => {
            // The body is not read for a refused request, so the connection cannot be reused safely: say so.
            let mut resp = api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "OVERLOADED",
                "The service is at its concurrency limit. Nothing was recorded for this request.",
                "Retry after a short delay. The request was not processed.",
                None,
            )
            .into_response();
            resp.headers_mut().insert(
                axum::http::header::CONNECTION,
                axum::http::HeaderValue::from_static("close"),
            );
            resp.headers_mut().insert(
                axum::http::header::RETRY_AFTER,
                axum::http::HeaderValue::from_static("1"),
            );
            resp
        }
    }
}

pub fn build_router(state: AppState) -> Router {
    let gate = gate_state(&state);
    let limits = state.request_limits;
    let shedder = crate::request_limits::Shedder::new(limits.max_concurrent);
    let ledger_routes = Router::new()
        .route("/evidence", post(post_evidence))
        .route("/approvals", post(approvals_route))
        .route("/authorizations", post(authorizations_route))
        .route("/approval-revocations", post(approval_revocation_route))
        .route("/approvals/{approval_id}", get(approval_status_route))
        .route("/governance-preview", post(post_governance_preview))
        .route("/bundle", get(get_bundle_query))
        .route("/bundle/{run_id}", get(get_bundle_path))
        .route("/bundle-hash", get(get_bundle_hash_query))
        .route("/bundle-hash/{run_id}", get(get_bundle_hash_path))
        .route(
            "/execution-authorizations/{run_id}/{authorization_id}/status",
            get(get_execution_authorization_status),
        )
        .route("/compliance-summary", get(get_compliance_summary_query))
        .route("/evidence-records/{run_id}", get(get_evidence_records))
        .route(
            "/compliance-summary/{run_id}",
            get(get_compliance_summary_path),
        )
        .route("/api/export/{run_id}", get(get_api_export))
        .route("/verify", get(get_verify))
        .route("/verify-log", get(get_verify_log))
        .route("/verify-immutable", get(get_verify_immutable))
        .route("/verify/{run_id}", get(get_verify_run))
        .layer(middleware::from_fn_with_state(
            gate,
            gate_audit_routes_with_state,
        ))
        // No queue. A request that finds the in-flight count at its limit is refused at once with 503 OVERLOADED, before any
        // handler runs, so nothing is recorded for it. Inside that, the time limit covers the body read and the handler.
        .layer(middleware::from_fn_with_state(shedder, shed_over_limit))
        .layer(
            tower::ServiceBuilder::new()
                .layer(tower_http::timeout::TimeoutLayer::with_status_code(
                    StatusCode::REQUEST_TIMEOUT,
                    limits.timeout,
                ))
                .layer(axum::extract::DefaultBodyLimit::max(limits.max_body_bytes)),
        );

    // Team API: Supabase JWT and stored team membership, not the Core gate. It has the same time and body limits.
    let enterprise_routes = crate::enterprise_api::router().layer(
        tower::ServiceBuilder::new()
            .layer(tower_http::timeout::TimeoutLayer::with_status_code(
                StatusCode::REQUEST_TIMEOUT,
                limits.timeout,
            ))
            .layer(axum::extract::DefaultBodyLimit::max(limits.max_body_bytes)),
    );

    Router::new()
        .route("/", get(get_root))
        .route("/health", get(get_health))
        .route("/ready", get(get_ready))
        .route("/status", get(get_status))
        .route("/metrics", get(http_observability::metrics_handler))
        .merge(ledger_routes)
        .merge(enterprise_routes)
        .with_state(state)
}

async fn resolve_tenant(
    st: &AppState,
    headers: &HeaderMap,
    extensions: &axum::http::Extensions,
) -> Result<String, (StatusCode, Json<Value>)> {
    if let Some(ResolvedLedgerTenant(tid)) = extensions.get::<ResolvedLedgerTenant>() {
        return Ok(tid.clone());
    }
    project::require_tenant_id_for_ledger_async(&st.pool, headers, st.deployment_env)
        .await
        .map_err(|e| {
            api_error(
                StatusCode::BAD_REQUEST,
                "TENANT_RESOLUTION_FAILED",
                &e,
                "Configure AIGOV_API_KEYS_JSON mapping api_key -> ledger_tenant_id.",
                None,
            )
        })
}

fn ledger_path_for_tenant(tenant_id: &str) -> String {
    project::resolve_ledger_path(LEDGER_STEM, tenant_id)
}

fn active_policy_version(st: &AppState, tenant_id: &str) -> String {
    // Informational. Ingest refuses an uncovered tenant itself, so this marker is never a verdict.
    st.policy_store
        .resolve_for_request_checked(tenant_id)
        .map(|p| p.version().to_string())
        .unwrap_or_else(|_| "uncovered".to_string())
}

async fn get_root() -> Json<Value> {
    Json(json!({
        "ok": true,
        "service": "aigov_audit",
        "surface": "aigov-core",
    }))
}

/// The source revision this binary was built from. Set at compile time from `AIGOV_BUILD_REVISION` (the container build passes the commit).
/// `unknown` means the binary was built without a revision, so it cannot be traced to a commit.
pub const BUILD_REVISION: &str = match option_env!("AIGOV_BUILD_REVISION") {
    Some(v) => v,
    None => "unknown",
};

async fn get_health() -> Json<Value> {
    Json(json!({ "ok": true, "build_revision": BUILD_REVISION }))
}

async fn get_status(State(st): State<AppState>) -> Json<Value> {
    let mut body =
        runtime_diagnostics::build_status_body(&st, st.started_at, &st.policy_source).await;
    // Additive: the policy revisions in force, so a caller can bind an approval to the revision Core enforces.
    // Clients that ignore unknown fields are unaffected.
    if let Some(obj) = body.as_object_mut() {
        let revisions: Vec<Value> = st
            .policy_store
            .in_force_revisions()
            .iter()
            .map(|a| {
                json!({
                    "policy_id": a.policy_id,
                    "version": a.version_raw,
                    "digest_sha256": a.digest_sha256,
                })
            })
            .collect();
        obj.insert(
            "policy_revisions_in_force".to_string(),
            Value::Array(revisions),
        );
    }
    Json(body)
}

async fn get_ready(State(st): State<AppState>) -> impl IntoResponse {
    let components = runtime_diagnostics::readiness_components(&st).await;
    let database_ping = components
        .get("database_ping")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let migrations_complete = components
        .get("migrations_complete")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    // In database mode the ledger is the database: its writability and readability are the database's, not a directory's.
    let (ledger_writable, ledger_tenant_readable) = match st.ledger_backend {
        LedgerBackend::Filesystem => (
            components
                .get("ledger_writable")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
            components
                .get("ledger_tenant_readable")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
        ),
        LedgerBackend::Postgres => {
            let readable = database_ping
                && sqlx::query_scalar::<_, i64>("SELECT count(*) FROM ledger_heads")
                    .fetch_one(&st.pool)
                    .await
                    .is_ok();
            (database_ping && migrations_complete, readable)
        }
    };

    let checks = json!({
        "database_ping": database_ping,
        "migrations_complete": migrations_complete,
        "ledger_writable": ledger_writable,
        "ledger_tenant_readable": ledger_tenant_readable,
    });

    let ready = database_ping && migrations_complete && ledger_writable && ledger_tenant_readable;
    if ready {
        return (
            StatusCode::OK,
            Json(json!({
                "ok": true,
                "ready": true,
                "checks": checks,
                "runtime_governance_enforcement": runtime_diagnostics::runtime_governance_enforcement_diag(),
            })),
        )
            .into_response();
    }

    api_error(
        StatusCode::SERVICE_UNAVAILABLE,
        "NOT_READY",
        "One or more readiness checks failed.",
        "Verify DATABASE_URL, apply migrations (AIGOV_AUTO_MIGRATE=true), and set AIGOV_LEDGER_DIR.",
        Some(json!({ "checks": checks })),
    )
    .into_response()
}

/// Executor status check for an authorization. Requires the executor principal for this tenant.
/// `revoked` wins over `authorized`. `receipt_recorded` means an execution receipt exists for it.
async fn get_execution_authorization_status(
    State(st): State<AppState>,
    headers: HeaderMap,
    extensions: axum::http::Extensions,
    Path((run_id, authorization_id)): Path<(String, String)>,
) -> impl IntoResponse {
    let tenant_id = match resolve_tenant(&st, &headers, &extensions).await {
        Ok(t) => t,
        Err(e) => return e.into_response(),
    };
    let principal = match crate::principals::request_principal(&headers, &extensions) {
        Some(p) => p,
        None => {
            return api_error(
                StatusCode::UNAUTHORIZED,
                "PRINCIPAL_REQUIRED",
                "Status checks need the executor principal.",
                "Send the executor key.",
                None,
            )
            .into_response();
        }
    };
    if principal.role != crate::principals::Role::Executor || principal.tenant != tenant_id {
        return api_error(
            StatusCode::FORBIDDEN,
            "ROLE_NOT_PERMITTED",
            "Only the executor for this tenant may check authorizations.",
            "Use the executor key.",
            None,
        )
        .into_response();
    }
    let log_path = ledger_path_for_tenant(&tenant_id);
    let events = match read_run_events(&st, &tenant_id, &log_path, &run_id).await {
        Ok(e) => e,
        Err(e) => {
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "LEDGER_READ_ERROR",
                &e,
                "Retry later.",
                None,
            )
            .into_response();
        }
    };
    let Some(issued) = events.iter().find(|e| {
        (e.event_type == "consequential_tool_call" || e.event_type == "tool_call")
            && e.payload
                .get("execution_authorization_id")
                .and_then(|v| v.as_str())
                == Some(authorization_id.as_str())
    }) else {
        return api_error(
            StatusCode::NOT_FOUND,
            "AUTHORIZATION_NOT_FOUND",
            "No authorization with this id in this run.",
            "Check the run and authorization id.",
            None,
        )
        .into_response();
    };
    let field = |k: &str| {
        issued
            .payload
            .get(k)
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string()
    };
    let approval_event_id = field("approval_event_id");
    // File mode: the expiry stamped on the event, judged by this host's clock (as before). Database mode: the expiry the
    // transaction stored from the database clock, judged by the database clock.
    let mut key_revoked = false;
    let mut status_epoch_stale = false;
    let (expires_at, now, expired) = match st.ledger_backend {
        LedgerBackend::Filesystem => {
            let expires_at = field("execution_authorization_expires_at_utc");
            let now = crate::clock::host_now();
            let expired = chrono::DateTime::parse_from_rfc3339(&expires_at)
                .map(|t| now > t.with_timezone(&chrono::Utc))
                .unwrap_or(true);
            (expires_at, now, expired)
        }
        LedgerBackend::Postgres => {
            let now = match crate::pg_ledger::database_now(&st.pool).await {
                Ok(n) => n,
                Err(e) => {
                    return api_error(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "LEDGER_UNAVAILABLE",
                        &e,
                        "Retry when the database is reachable.",
                        None,
                    )
                    .into_response();
                }
            };
            let stored: Option<(Option<chrono::DateTime<chrono::Utc>>, String)> = match sqlx::query_as(
                "SELECT expires_at, authorization_json FROM issued_authorizations WHERE tenant_id = $1 AND event_id = $2",
            )
            .bind(&tenant_id)
            .bind(&issued.event_id)
            .fetch_optional(&st.pool)
            .await
            {
                Ok(v) => v,
                Err(e) => {
                    return api_error(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "LEDGER_UNAVAILABLE",
                        &format!("authorization read failed: {e}"),
                        "Retry when the database is reachable.",
                        None,
                    )
                    .into_response();
                }
            };
            let (expires, authorization_json) = match stored {
                Some((expires, json)) => (expires, Some(json)),
                None => (None, None),
            };
            // Fencing: an authorization minted in an epoch that is no longer the authority must not be reported as usable.
            if let Some(json) = &authorization_json {
                let epoch = serde_json::from_str::<Value>(json)
                    .ok()
                    .and_then(|v| v["payload"]["fencing_epoch"].as_u64());
                if let Some(epoch) = epoch {
                    match crate::fencing::epoch_is_current(epoch).await {
                        Ok(true) => {}
                        Ok(false) => status_epoch_stale = true,
                        Err(m) => {
                            return api_error(
                                StatusCode::SERVICE_UNAVAILABLE,
                                "AUTHORITY_UNCONFIRMED",
                                &m,
                                "The fencing authority could not be confirmed. Retry when the quorum is reachable; do not execute.",
                                None,
                            )
                            .into_response();
                        }
                    }
                }
            }
            let expired = expires.is_none_or(|e| now >= e);
            let expires_at = expires.map(|e| e.to_rfc3339()).unwrap_or_default();
            // The signing key's state in the registry, as of this check. A key revoked after the authorization was issued (at its
            // compromise time, or at its revocation time when no compromise time is recorded) makes the authorization invalid.
            if let Some(json) = &authorization_json {
                let signed: Value = serde_json::from_str(json).unwrap_or(Value::Null);
                let kid = signed["payload"]["signing_key_id"]
                    .as_str()
                    .unwrap_or("")
                    .to_string();
                let issued_at = signed["payload"]["issued_at_utc"]
                    .as_str()
                    .unwrap_or("")
                    .to_string();
                if !kid.is_empty() {
                    match crate::execution_authorization::registry_key_record(&kid).await {
                        Ok(Some(rec)) if rec.status == "revoked" => {
                            let effective = rec
                                .compromised_from_utc
                                .clone()
                                .or(rec.revoked_at_utc.clone())
                                .unwrap_or_default();
                            let issued_t = chrono::DateTime::parse_from_rfc3339(&issued_at).ok();
                            let effective_t = chrono::DateTime::parse_from_rfc3339(&effective).ok();
                            if let (Some(i), Some(e)) = (issued_t, effective_t) {
                                if i >= e {
                                    key_revoked = true;
                                }
                            }
                        }
                        Ok(_) => {}
                        Err(e) => {
                            return api_error(
                                StatusCode::SERVICE_UNAVAILABLE,
                                "KEY_REGISTRY_UNAVAILABLE",
                                &e,
                                "The key registry could not be verified. Retry when it is current on this host.",
                                None,
                            )
                            .into_response();
                        }
                    }
                }
            }
            (expires_at, now, expired)
        }
    };
    let revoked = !approval_event_id.is_empty()
        && events.iter().any(|e| {
            e.event_type == "human_approval_revoked"
                && e.payload.get("approval_event_id").and_then(|v| v.as_str())
                    == Some(approval_event_id.as_str())
        });
    let receipted = events.iter().any(|e| {
        e.event_type == "execution_receipt"
            && e.payload
                .get("execution_authorization_id")
                .and_then(|v| v.as_str())
                == Some(authorization_id.as_str())
    });
    let state = if receipted {
        "receipt_recorded"
    } else if status_epoch_stale {
        "epoch_stale"
    } else if key_revoked {
        "key_revoked"
    } else if revoked {
        "revoked"
    } else if expired {
        "expired"
    } else {
        "authorized"
    };
    (
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "authorization_id": authorization_id,
            "state": state,
            "run_id": run_id,
            "approval_event_id": approval_event_id,
            "tool_name": field("tool_name"),
            "args_binding_hash": field("args_binding_hash"),
            "expires_at_utc": expires_at,
            "checked_at_utc": now.to_rfc3339(),
        })),
    )
        .into_response()
}

/// The ledger backend from `AIGOV_LEDGER_BACKEND`: `filesystem` (default) or `postgres`. Anything else refuses to start.
pub fn ledger_backend_from_env() -> Result<LedgerBackend, String> {
    let raw = std::env::var("AIGOV_LEDGER_BACKEND").unwrap_or_default();
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "filesystem" => Ok(LedgerBackend::Filesystem),
        "postgres" => Ok(LedgerBackend::Postgres),
        other => Err(format!("Invalid configuration: AIGOV_LEDGER_BACKEND must be filesystem or postgres, got {other:?}")),
    }
}

/// Test-only process-termination points for the issuance path. Compiled only with the `fault-injection` Cargo feature, which
/// is off by default and is not enabled by the Dockerfile or any release build. Without the feature, `crash_point` is a
/// no-op and a set `AIGOV_TEST_FAULT_INJECTION` makes Core refuse to start.
#[cfg(feature = "fault-injection")]
fn crash_point(name: &str) {
    if std::env::var("AIGOV_TEST_FAULT_INJECTION").as_deref() != Ok("1") {
        return;
    }
    if std::env::var("AIGOV_TEST_CRASH_AT").as_deref() == Ok(name) {
        std::process::exit(137);
    }
}

#[cfg(not(feature = "fault-injection"))]
#[inline(always)]
fn crash_point(_name: &str) {}

/// Refuse to start with fault injection enabled: outside a test build, or outside the dev environment.
#[cfg(feature = "fault-injection")]
fn refuse_fault_injection_outside_test(deployment_env: AIGovEnvironment) -> Result<(), String> {
    let enabled = std::env::var("AIGOV_TEST_FAULT_INJECTION").as_deref() == Ok("1");
    // Policy anchoring runs only outside dev, so the activation crash points need a non-dev test start. That is allowed only when the
    // test names staging explicitly. prod is never allowed. This branch exists only in the fault-injection build.
    let staging_test = std::env::var("AIGOV_TEST_FAULT_ALLOW_ENV").as_deref() == Ok("staging")
        && matches!(deployment_env, AIGovEnvironment::Staging);
    if enabled && !matches!(deployment_env, AIGovEnvironment::Dev) && !staging_test {
        return Err("AIGOV_TEST_FAULT_INJECTION is set; refusing to start outside the dev environment (or staging with AIGOV_TEST_FAULT_ALLOW_ENV=staging)".to_string());
    }
    Ok(())
}

#[cfg(not(feature = "fault-injection"))]
fn refuse_fault_injection_outside_test(_deployment_env: AIGovEnvironment) -> Result<(), String> {
    if std::env::var("AIGOV_TEST_FAULT_INJECTION").is_ok()
        || std::env::var("AIGOV_TEST_CRASH_AT").is_ok()
    {
        return Err("fault-injection variables are set but this build has no fault-injection feature; refusing to start".to_string());
    }
    Ok(())
}

async fn post_evidence(
    State(st): State<AppState>,
    headers: HeaderMap,
    extensions: axum::http::Extensions,
    Json(mut event): Json<EvidenceEvent>,
) -> impl IntoResponse {
    // The digest of the request as submitted, before any stamping. A retry is the same request only if this matches.
    let request_digest = crate::canonical_json::sha256_hex_bytes(
        &crate::canonical_json::canonical_json_bytes(&event),
    );
    let tenant_id = match resolve_tenant(&st, &headers, &extensions).await {
        Ok(t) => t,
        Err(e) => return e.into_response(),
    };
    let log_path = ledger_path_for_tenant(&tenant_id);
    let policy_version = active_policy_version(&st, &tenant_id);

    // Authenticated principals. When configured, the caller's key decides the principal, its role, and the event
    // types it may post. Core writes the authenticated fields itself, so a client cannot choose its own identity.
    // A model promotion is authorized only by the hybrid authorization layer, verified and persisted at the commit boundary
    // (pg_authorization::append_authorized). It never takes the legacy path below.
    if event.event_type == "model_promoted" {
        return promotion_via_hybrid(&st, &tenant_id, &headers, &extensions, event, &request_digest, &policy_version).await;
    }
    let principal = if crate::principals::principals_configured() {
        match crate::principals::request_principal(&headers, &extensions) {
            Some(p) => Some(p),
            None => {
                return api_error(
                    StatusCode::UNAUTHORIZED,
                    "PRINCIPAL_REQUIRED",
                    "This ingest requires an authenticated principal configured in AIGOV_PRINCIPALS_JSON.",
                    "Send the API key assigned to your role.",
                    None,
                )
                .into_response();
            }
        }
    } else {
        None
    };
    if let Some(p) = &principal {
        if p.tenant != tenant_id {
            return api_error(
                StatusCode::FORBIDDEN,
                "TENANT_MISMATCH",
                "The principal is not configured for this ledger tenant.",
                "Use the key configured for this tenant.",
                None,
            )
            .into_response();
        }
        if !crate::principals::role_may_post(p.role, event.event_type.as_str()) {
            return api_error(
                StatusCode::FORBIDDEN,
                "ROLE_NOT_PERMITTED",
                &format!(
                    "role {} may not post event_type {}",
                    p.role.as_str(),
                    event.event_type
                ),
                "Post with the key for the role that owns this event type.",
                None,
            )
            .into_response();
        }
        // A human approval belongs to the tenant of the credential that records it. An approver of one tenant cannot record an
        // approval that names another tenant.
        if event.event_type == "human_approved" {
            if let Some(named) = event.payload.get("tenant_id").and_then(|v| v.as_str()) {
                if named != tenant_id {
                    return api_error(
                        StatusCode::FORBIDDEN,
                        "TENANT_MISMATCH",
                        "The approval names another tenant than the credential that records it.",
                        "Record approvals with the approver key of the tenant the approval names.",
                        None,
                    )
                    .into_response();
                }
            }
        }
        let Some(payload) = event.payload.as_object_mut() else {
            return api_error(
                StatusCode::BAD_REQUEST,
                "PAYLOAD_NOT_OBJECT",
                "Authenticated events must carry a JSON object payload.",
                "Send payload as a JSON object.",
                None,
            )
            .into_response();
        };
        payload.insert("authenticated_principal".into(), json!(p.principal_id));
        payload.insert("authenticated_identity".into(), json!(p.identity));
        payload.insert("authenticated_role".into(), json!(p.role.as_str()));
        if matches!(
            event.event_type.as_str(),
            "consequential_tool_call" | "tool_approval_requested" | "tool_call"
        ) {
            // Stamped by Core: approvals must claim the revision that is actually in force.
            payload.insert("policy_revision".into(), json!(policy_version));
        }
    }
    // A process that serves a superseded revision (or cannot confirm its revision) writes nothing. Checked before the append.
    if !st.policy_store.in_force_revisions().is_empty() {
        match crate::policy_anchor::check_in_force_not_superseded(
            &st.pool,
            st.policy_store.in_force_revisions(),
        )
        .await
        {
            Ok(()) => {}
            Err(crate::policy_anchor::InForceCheckError::Superseded(m)) => {
                return api_error(
                    StatusCode::CONFLICT,
                    "POLICY_REVISION_SUPERSEDED",
                    &m,
                    "Restart this process on the anchored revision, or send the event to a process that serves it.",
                    None,
                )
                .into_response();
            }
            Err(crate::policy_anchor::InForceCheckError::Unavailable(m)) => {
                return api_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "POLICY_ANCHOR_UNAVAILABLE",
                    &m,
                    "Retry when the database is reachable and the policy anchor is in place.",
                    None,
                )
                .into_response();
            }
        }
    }
    // The authorization id and its times are fixed before the append, so the accepted record carries them.
    let principal_id = principal
        .as_ref()
        .map(|p| p.principal_id.clone())
        .unwrap_or_default();
    let issuance_eligible = principal.is_some()
        && (event.event_type == "consequential_tool_call" || event.event_type == "tool_call");
    // Database mode reads the key and the registry head here, and the transaction pins the head before it signs. The file mode
    // keeps its existing preparation.
    let (prepared, plan) = if !issuance_eligible {
        (None, None)
    } else if st.ledger_backend == LedgerBackend::Postgres {
        match crate::execution_authorization::plan_issuance(crate::clock::host_now()).await {
            Ok(Some(plan)) => (Some(plan.prepared.clone()), Some(plan)),
            Ok(None) => (None, None),
            Err(e) => {
                return api_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "AUTHORIZATION_KEY_UNAVAILABLE",
                    &e,
                    "Activate an execution authorization key in the trusted key registry, then retry.",
                    None,
                )
                .into_response();
            }
        }
    } else {
        match crate::execution_authorization::prepare(crate::clock::host_now()).await {
            Ok(p) => (p, None),
            // Refused before the append: no record is written for a call that cannot be authorized.
            Err(e) => {
                return api_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "AUTHORIZATION_KEY_UNAVAILABLE",
                    &e,
                    "Activate an execution authorization key in the trusted key registry, then retry.",
                    None,
                )
                .into_response();
            }
        }
    };
    if let (Some(prep), Some(payload)) = (&prepared, event.payload.as_object_mut()) {
        payload.insert(
            "execution_authorization_id".into(),
            json!(prep.authorization_id),
        );
        // File mode keeps its payload field. Database mode does not: the authoritative expiry is the database-clock value in
        // issued_authorizations, which is not known until the transaction runs.
        if st.ledger_backend == LedgerBackend::Filesystem {
            payload.insert(
                "execution_authorization_expires_at_utc".into(),
                json!(prep.expires_at.to_rfc3339()),
            );
        }
    }

    let existing = match read_run_events(&st, &tenant_id, &log_path, &event.run_id).await {
        Ok(e) => e,
        Err(e) => {
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "LEDGER_READ_ERROR",
                &e,
                "Retry later or contact the operator.",
                None,
            )
            .into_response();
        }
    };

    // An execution receipt is evidence that an authorized call ran. It is accepted only from an authenticated executor
    // principal, and only for an authorization that Core issued for this run. Without these checks any key could record a
    // receipt for an authorization that never existed, or for a real one it did not execute.
    if event.event_type == "execution_receipt" {
        let authenticated_executor = principal
            .as_ref()
            .is_some_and(|p| p.role == crate::principals::Role::Executor);
        if !authenticated_executor {
            return api_error(
                StatusCode::FORBIDDEN,
                "RECEIPT_REQUIRES_EXECUTOR",
                "An execution receipt must come from an authenticated executor principal.",
                "Configure AIGOV_PRINCIPALS_JSON and send the executor key.",
                None,
            )
            .into_response();
        }
        let receipt_auth = event
            .payload
            .get("execution_authorization_id")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let issued_for_run = existing.iter().any(|e| {
            (e.event_type == "consequential_tool_call" || e.event_type == "tool_call")
                && !receipt_auth.is_empty()
                && e.payload
                    .get("execution_authorization_id")
                    .and_then(|v| v.as_str())
                    == Some(receipt_auth)
        });
        if !issued_for_run {
            return api_error(
                StatusCode::UNPROCESSABLE_ENTITY,
                "RECEIPT_FOR_UNISSUED_AUTHORIZATION",
                "The receipt names an execution authorization that Core did not issue for this run.",
                "Send the receipt for the authorization returned to the executor.",
                None,
            )
            .into_response();
        }
    }
    if let Err(e) = aigov_environment::stamp_event_environment_for_ingest(
        &mut event,
        st.deployment_env,
        &existing,
    ) {
        return policy_violation_response(&policy_version, &e);
    }

    if let Err(e) = crate::decision_trace::validate_trace_event(&event, &existing) {
        return policy_violation_response(
            &policy_version,
            &format!("policy_violation: invalid_decision_trace {e}"),
        );
    }

    // The run's history was read above and any read error already refused the request, so the policy check never sees an
    // empty history by accident.
    let ledger_view = SnapshotLedgerView::from_run_events(&event.run_id, existing.clone());
    if let Err(v) = st
        .policy_store
        .enforce_ingest_for_request(&tenant_id, &event, &ledger_view)
    {
        return policy_violation_response_coded(&policy_version, &v.code, &v.message);
    }

    // Events gated on an approval are checked again under the ledger lock, so a single approval cannot be
    // consumed twice by concurrent requests. Other events keep the existing path.
    let needs_locked_check = principal.is_some()
        || st
            .policy_store
            .event_type_requires_unconsumed_approval(&tenant_id, &event.event_type);
    if st.ledger_backend == LedgerBackend::Postgres {
        return append_postgres(
            &st,
            &tenant_id,
            &policy_version,
            event,
            plan,
            needs_locked_check,
            &request_digest,
            &principal_id,
        )
        .await;
    }
    crash_point("before_append");
    // The append waits on the ledger lock and on disk. It runs on the blocking pool, so a request waiting for it does not hold
    // a runtime worker, and the in-flight limit counts it. The check that runs under the lock is an owned copy of the one that
    // was used before.
    let check_store = st.policy_store.clone();
    let check_tenant = tenant_id.clone();
    let check_event = event.clone();
    let check_prepared = prepared.clone();
    let check_needed = needs_locked_check;
    let append_path = log_path.clone();
    let append_event = event.clone();
    let append_digest = request_digest.clone();
    let append_join = tokio::task::spawn_blocking(move || {
        let locked_check = move |path: &str| -> Result<(), String> {
            if !check_needed {
                return Ok(());
            }
            let run_events = collect_events_for_run(path, &check_event.run_id)
                .map_err(|e| format!("policy_violation: ledger history could not be read: {e}"))?;
            let view = SnapshotLedgerView::from_run_events(&check_event.run_id, run_events.clone());
            check_store
                .enforce_ingest_for_request(&check_tenant, &check_event, &view)
                .map_err(|v| v.to_string())?;
            // With issuance enabled, Core issues an authorization only for a consequential call that names a real approval,
            // whatever the policy says. Checked under the lock, so two calls cannot both use one approval.
            if check_prepared.is_some() && check_event.event_type == "consequential_tool_call" {
                let in_force: Vec<(String, String)> = check_store
                    .in_force_revisions()
                    .iter()
                    .map(|a| (a.policy_id.clone(), a.digest_sha256.clone()))
                    .collect();
                if let Some(reason) = crate::approval_evidence::refusal_for_tenant(
                    &run_events,
                    &check_event,
                    &check_tenant,
                    &in_force,
                )
                .map_err(|e| {
                    format!("policy_violation: approval trust configuration invalid: {e}")
                })? {
                    return Err(format!(
                        "policy_violation: a human approval is required reason={reason}"
                    ));
                }
            }
            Ok(())
        };
        crate::audit_store::append_record_idempotent(
            &append_path,
            append_event,
            &append_digest,
            &locked_check,
        )
    })
    .await;
    let append_result = match append_join {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(crate::audit_store::CheckedAppendError::Rejected(msg))) => {
            return policy_violation_response(&policy_version, &msg);
        }
        Ok(Err(crate::audit_store::CheckedAppendError::Store(msg))) => Err(msg),
        // A retry or a conflicting reuse of an event_id. Nothing is written, and no authorization is issued again.
        Ok(Err(crate::audit_store::CheckedAppendError::Duplicate(d))) => {
            return duplicate_outcome(
                &st,
                &tenant_id,
                &d.record_hash,
                d.request_digest.as_deref(),
                &request_digest,
                &policy_version,
            );
        }
        // The blocking task did not finish. Whether the record was written is then unknown to the client: say so.
        Err(join_err) => {
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "LEDGER_WRITE_ABORTED",
                &format!("the ledger write did not complete: {join_err}"),
                "The outcome is not confirmed. Retry with the same event_id; a duplicate is refused rather than recorded twice.",
                None,
            )
            .into_response();
        }
    };
    match append_result {
        Ok((rec, pre_count)) => {
            crash_point("after_append_before_sign");
            runtime_metrics::inc_evidence_ingest("appended");
            ops_log::evidence_ingest("appended", 200, &tenant_id);
            let mut body = json!({
                "ok": true,
                "record_hash": rec.record_hash,
                "policy_version": policy_version,
                "environment": st.deployment_env.as_str(),
            });
            if let Some(prep) = &prepared {
                let str_field =
                    |k: &str| event.payload.get(k).and_then(|v| v.as_str()).unwrap_or("");
                let call = crate::execution_authorization::CallBinding {
                    run_id: &event.run_id,
                    tool_name: str_field("tool_name"),
                    args_binding_hash: str_field("args_binding_hash"),
                    policy_revision: &policy_version,
                    approval_event_id: str_field("approval_event_id"),
                    consequential_record_hash: &rec.record_hash,
                };
                match crate::execution_authorization::sign_prepared(prep, &call).await {
                    Ok(Some(signed)) => body["execution_authorization"] = json!(signed),
                    Ok(None) => {}
                    // The record is already appended, but no authorization is issued: the executor will not run the call.
                    Err(e) => {
                        return api_error(
                            StatusCode::SERVICE_UNAVAILABLE,
                            "AUTHORIZATION_SIGNING_REFUSED",
                            &e,
                            "The record was accepted but no execution authorization was issued. Do not execute this call; resolve the key state and resubmit under a new event id.",
                            Some(json!({ "record_hash": rec.record_hash })),
                        )
                        .into_response();
                    }
                }
            }
            crash_point("after_sign_before_response");
            if metering::metering_enabled() {
                if let Some(extra) =
                    metering::ingest_success_extras(&tenant_id, &event.run_id, pre_count as u64)
                        .as_object()
                {
                    for (k, v) in extra {
                        body[k] = v.clone();
                    }
                }
            }
            (StatusCode::OK, Json(body)).into_response()
        }
        Err(e) if e.contains("duplicate event_id") => api_error(
            StatusCode::CONFLICT,
            "DUPLICATE_EVENT_ID",
            &e,
            "Use a new event_id or treat this ingest as idempotent no-op on the client.",
            Some(json!({ "policy_version": policy_version })),
        )
        .into_response(),
        Err(e) => api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "LEDGER_APPEND_ERROR",
            &e,
            "Retry the request; if the failure persists, check ledger storage.",
            None,
        )
        .into_response(),
    }
}

/// The events of one run, from the configured ledger backend. An error refuses the request: the caller never proceeds on a
/// history it could not read.
async fn read_run_events(
    st: &AppState,
    tenant_id: &str,
    log_path: &str,
    run_id: &str,
) -> Result<Vec<crate::schema::EvidenceEvent>, String> {
    match st.ledger_backend {
        LedgerBackend::Filesystem => collect_events_for_run(log_path, run_id),
        LedgerBackend::Postgres => {
            crate::pg_ledger::events_for_run(&st.pool, tenant_id, run_id).await
        }
    }
}

/// The chain positions of a run's records, from the configured backend.
async fn read_chain_refs(
    st: &AppState,
    tenant_id: &str,
    log_path: &str,
    run_id: &str,
) -> Result<Vec<crate::audit_export::ChainRef>, String> {
    match st.ledger_backend {
        LedgerBackend::Filesystem => crate::audit_export::chain_refs_from_file(log_path, run_id),
        LedgerBackend::Postgres => {
            crate::pg_ledger::chain_refs_for_run(&st.pool, tenant_id, run_id).await
        }
    }
}

/// The ledger identity a bundle or export records. In file mode this is the ledger path, as before. In database mode the path is
/// a host detail that differs between instances, so the identity is the tenant's ledger in the database.
fn ledger_label(st: &AppState, tenant_id: &str, log_path: &str) -> String {
    match st.ledger_backend {
        LedgerBackend::Filesystem => log_path.to_string(),
        LedgerBackend::Postgres => format!("postgres://ledger_events/tenant/{tenant_id}"),
    }
}

/// The consequential ingest on the database ledger. One transaction: the pins, the policy check against the run's events, the
/// single-use approval, the chained record, and the signed authorization. A refusal anywhere records nothing.
// Eight inputs, each a distinct part of the decision: the app state, the tenant, the policy version, the event, the issuance plan, the
// locked-check flag, the request digest, and the principal. Grouping them would change this function's callers without changing behaviour.
#[allow(clippy::too_many_arguments)]
async fn append_postgres(
    st: &AppState,
    tenant_id: &str,
    policy_version: &str,
    event: crate::schema::EvidenceEvent,
    plan: Option<crate::execution_authorization::IssuancePlan>,
    needs_locked_check: bool,
    request_digest: &str,
    principal_id: &str,
) -> axum::response::Response {
    use crate::pg_ledger::{AppendError, Pins, PolicyPin, RegistryPin, Request, Signed};

    let payload_str = |k: &str| {
        event
            .payload
            .get(k)
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string()
    };
    let tool_name = payload_str("tool_name");
    let args_hash = payload_str("args_binding_hash");
    let approval = payload_str("approval_event_id");
    let consumes = (event.event_type == "consequential_tool_call" && !approval.is_empty())
        .then(|| approval.clone());

    let policy_raw: Result<Vec<(String, u64, String)>, String> = st
        .policy_store
        .in_force_revisions()
        .iter()
        .map(|a| {
            a.version_raw
                .parse::<u64>()
                .map(|v| (a.policy_id.clone(), v, a.digest_sha256.clone()))
                .map_err(|_| a.policy_id.clone())
        })
        .collect();
    let policy_raw = match policy_raw {
        Ok(v) => v,
        Err(pid) => {
            return api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "POLICY_ANCHOR_UNAVAILABLE",
                &format!("policy {pid} is in force at a revision that is not a number"),
                "Correct the policy revision record, then retry.",
                None,
            )
            .into_response();
        }
    };
    let policy_pins: Vec<PolicyPin<'_>> = policy_raw
        .iter()
        .map(|(id, rev, digest)| PolicyPin {
            policy_id: id,
            revision: *rev,
            digest_sha256: digest,
        })
        .collect();
    let registry_raw = plan
        .as_ref()
        .and_then(|p| p.registry.as_ref())
        .map(|r| (r.registry_id.clone(), r.version, r.head_hash.clone()));
    let registry_pin = registry_raw
        .as_ref()
        .map(|(id, version, head)| RegistryPin {
            registry_id: id,
            version: *version,
            head_hash: head,
        });
    let pins = Pins {
        policies: &policy_pins,
        registry: registry_pin,
        authorization: None,
    };

    let has_plan = plan.is_some();
    let check_store = st.policy_store.clone();
    let check_event = event.clone();
    let check_tenant = tenant_id.to_string();
    let check = move |run_events: &[crate::schema::EvidenceEvent]| -> Result<(), String> {
        if !needs_locked_check {
            return Ok(());
        }
        let view = SnapshotLedgerView::from_run_events(&check_event.run_id, run_events.to_vec());
        check_store
            .enforce_ingest_for_request(&check_tenant, &check_event, &view)
            .map_err(|v| v.to_string())?;
        if has_plan && check_event.event_type == "consequential_tool_call" {
            let in_force: Vec<(String, String)> = check_store
                .in_force_revisions()
                .iter()
                .map(|a| (a.policy_id.clone(), a.digest_sha256.clone()))
                .collect();
            if let Some(reason) = crate::approval_evidence::refusal_for_tenant(
                run_events,
                &check_event,
                &check_tenant,
                &in_force,
            )
            .map_err(|e| format!("policy_violation: approval trust configuration invalid: {e}"))?
            {
                return Err(format!(
                    "policy_violation: a human approval is required reason={reason}"
                ));
            }
        }
        Ok(())
    };

    let rev = policy_version.to_string();
    let run_id = event.run_id.clone();
    // Fencing: for a consequential call, the Core reads the authority before anything is recorded. If the authority cannot be
    // confirmed, nothing is appended and no authorization is issued (fail closed). The epoch is then bound into the signed payload.
    let fencing_epoch: Option<u64> = if plan.is_some() {
        match crate::fencing::epoch_for_issuance().await {
            Ok(e) => e,
            Err(m) => {
                return api_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "AUTHORIZATION_SIGNING_REFUSED",
                    &m,
                    "No record was written and no authorization was issued. Restore the fencing authority, then resubmit under a new event id.",
                    None,
                )
                .into_response();
            }
        }
    } else {
        None
    };
    let sign = plan.as_ref().map(|p| {
        move |record_hash: &str,
              issued_at: chrono::DateTime<chrono::Utc>|
              -> Result<Signed, String> {
            let call = crate::execution_authorization::CallBinding {
                run_id: &run_id,
                tool_name: &tool_name,
                args_binding_hash: &args_hash,
                policy_revision: &rev,
                approval_event_id: &approval,
                consequential_record_hash: record_hash,
            };
            let (signed, expires_at) =
                crate::execution_authorization::sign_planned_at(p, &call, issued_at, fencing_epoch);
            let authorization_json = serde_json::to_string(&signed).map_err(|e| e.to_string())?;
            Ok(Signed {
                authorization_json,
                expires_at,
            })
        }
    });

    // The event is stamped inside the transaction, with the database issue time, so the recorded expiry is the authorization's expiry.
    let ttl_seconds = plan.as_ref().map(|p| p.ttl_seconds);
    let stamp_event = event.clone();
    let stamp = move |now: chrono::DateTime<chrono::Utc>| -> Result<String, String> {
        let mut stamped = stamp_event;
        if let (Some(ttl), Some(payload)) = (ttl_seconds, stamped.payload.as_object_mut()) {
            payload.insert(
                "execution_authorization_expires_at_utc".into(),
                json!((now + chrono::Duration::seconds(ttl)).to_rfc3339()),
            );
        }
        serde_json::to_string(&stamped).map_err(|e| e.to_string())
    };

    // Independent anchoring: refuse (fail closed) before appending if the gate says the ledger has outrun its witness.
    if let Some(cp) = &st.checkpoint_runtime {
        if let Err(e) = cp.before_append(&st.pool, tenant_id).await {
            return api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "INDEPENDENT_ANCHOR_REQUIRED",
                "The ledger cannot accept events until its latest checkpoint is witnessed.",
                &e,
                None,
            )
            .into_response();
        }
    }
    let result = crate::pg_ledger::append_stamped(
        &st.pool,
        Request {
            tenant: tenant_id,
            run_id: &event.run_id,
            event_id: &event.event_id,
            event_type: &event.event_type,
            event_json: "",
            consumes_approval: consumes.as_deref(),
            request_digest,
            principal_id,
        },
        pins,
        check,
        stamp,
        sign,
    )
    .await;

    match result {
        Ok(appended) => {
            // The event is committed. A checkpoint that cannot be recorded does not undo it; the gate refuses further growth
            // until a witnessed checkpoint exists, so the failure is surfaced by the next request rather than carried forward.
            if let Some(cp) = &st.checkpoint_runtime {
                if let Err(e) = cp.after_append(&st.pool, tenant_id).await {
                    ops_log::evidence_ingest("checkpoint_failed", 200, tenant_id);
                    eprintln!("checkpoint not recorded for tenant {tenant_id}: {e}");
                }
            }
            runtime_metrics::inc_evidence_ingest("appended");
            ops_log::evidence_ingest("appended", 200, tenant_id);
            let mut body = json!({
                "ok": true,
                "record_hash": appended.record_hash,
                "policy_version": policy_version,
                "environment": st.deployment_env.as_str(),
            });
            if let Some(auth) = &appended.authorization_json {
                match serde_json::from_str::<Value>(auth) {
                    Ok(v) => body["execution_authorization"] = v,
                    Err(e) => {
                        return api_error(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "LEDGER_APPEND_ERROR",
                            &format!("the stored authorization is not valid JSON: {e}"),
                            "Contact the operator; the record was accepted and no authorization is returned.",
                            None,
                        )
                        .into_response();
                    }
                }
            }
            if metering::metering_enabled() {
                if let Some(extra) = metering::ingest_success_extras(tenant_id, &event.run_id, appended.run_events_before as u64).as_object() {
                    for (k, v) in extra {
                        body[k] = v.clone();
                    }
                }
            }
            (StatusCode::OK, Json(body)).into_response()
        }
        Err(AppendError::Duplicate(stored)) => {
            // The same tenant and principal, and the same request digest, make a retry. Anything else is a conflict.
            if stored.tenant != tenant_id || stored.principal_id != principal_id {
                return api_error(
                    StatusCode::CONFLICT,
                    "DUPLICATE_EVENT_ID",
                    "this event_id is already recorded for another tenant or principal",
                    "Use a new event_id.",
                    Some(json!({ "policy_version": policy_version })),
                )
                .into_response();
            }
            duplicate_outcome(st, tenant_id, &stored.record_hash, Some(stored.request_digest.as_str()), request_digest, policy_version)
        }
        Err(AppendError::ApprovalConsumed) => policy_violation_response(policy_version, "policy_violation: approval_already_consumed"),
        Err(AppendError::ApprovalNotFound) => policy_violation_response(policy_version, "policy_violation: approval_not_found"),
        Err(AppendError::AuthorizationRefused(reason)) => api_error(
            StatusCode::FORBIDDEN,
            "AUTHORIZATION_REFUSED",
            "The authorization for this operation did not verify. Nothing was recorded.",
            "Present a valid, unexpired, unrevoked authorization for this exact call, linked to a valid, unconsumed approval.",
            Some(json!({ "reason": reason, "policy_version": policy_version })),
        )
        .into_response(),
        Err(AppendError::PolicyRejected(msg)) => policy_violation_response(policy_version, &msg),
        Err(AppendError::AnchorSuperseded(m)) => api_error(
            StatusCode::CONFLICT,
            "POLICY_REVISION_SUPERSEDED",
            &m,
            "Restart this process on the anchored revision, or send the event to a process that serves it.",
            None,
        )
        .into_response(),
        Err(AppendError::AnchorUnavailable(m)) => api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "POLICY_ANCHOR_UNAVAILABLE",
            &m,
            "Retry when the database is reachable and the anchors are in place.",
            None,
        )
        .into_response(),
        Err(AppendError::DurabilityUnverified(m)) => api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "DURABILITY_UNVERIFIED",
            &m,
            "Restore a synchronous standby, or deploy explicitly with AIGOV_DB_DURABILITY=single_node (not zero-loss HA). Nothing was recorded.",
            None,
        )
        .into_response(),
        Err(AppendError::DurabilityNotConfirmed(m)) => api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "DURABILITY_NOT_CONFIRMED",
            &m,
            "No authorization was disclosed. Retry the same request: the retry is idempotent and returns the stored result once a synchronous standby confirms it.",
            None,
        )
        .into_response(),
        Err(AppendError::RegistryStale(m)) => api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "REGISTRY_STALE",
            &m,
            "The key registry changed while this request ran. Retry; nothing was recorded.",
            None,
        )
        .into_response(),
        Err(AppendError::TenantRetired) => api_error(
            StatusCode::LOCKED,
            "LEDGER_TENANT_RETIRED",
            "this tenant was retired from the database ledger; the filesystem ledger is authoritative for it",
            "Send the call to the filesystem host that serves this tenant. Nothing was recorded here.",
            None,
        )
        .into_response(),
        Err(AppendError::Store(m)) => {
            let code = if m.starts_with("signing refused") { "AUTHORIZATION_SIGNING_REFUSED" } else { "LEDGER_UNAVAILABLE" };
            api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                code,
                &m,
                "Nothing was recorded. Retry with the same event_id once the database and the signing keys are available.",
                None,
            )
            .into_response()
        }
    }
}

/// The hybrid trust root, read from this server's configuration (AIGOV_AUTHORIZATION_TRUST_FILE). Never from a request.
fn hybrid_trust_from_env() -> Result<crate::crypto_trust::TrustStore, String> {
    let path = std::env::var("AIGOV_AUTHORIZATION_TRUST_FILE").map_err(|_| "AIGOV_AUTHORIZATION_TRUST_FILE is not set".to_string())?;
    let text = std::fs::read_to_string(&path).map_err(|e| format!("{path}: {e}"))?;
    let doc: serde_json::Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    crate::crypto_trust::load_trust(&doc).map_err(|e| e.reason.as_str().to_string())
}

fn executor_audience_from_env() -> Result<String, String> {
    std::env::var("AIGOV_EXECUTOR_AUDIENCE")
        .ok()
        .map(|a| a.trim().to_string())
        .filter(|a| !a.is_empty())
        .ok_or_else(|| "AIGOV_EXECUTOR_AUDIENCE is not set".to_string())
}

fn stamp_utc(t: chrono::DateTime<chrono::Utc>) -> String {
    t.format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

/// The promotion's argument binding and its executor action, from the server's context. The tool is fixed by the server.
fn promotion_args(payload: &Value) -> Result<String, String> {
    let obj = payload.as_object().ok_or("promotion_payload must be a JSON object")?;
    let mut bound = obj.clone();
    bound.remove("authorization");
    bound.remove("approval");
    crate::authorization_hybrid::args_binding(&Value::Object(bound))
}

/// `POST /approvals`: an approver credential records a human approval for a promotion. The approval must be signed by the
/// approver named in it, and that approver must be the authenticated principal: an approver credential cannot record an
/// approval in another person's name. The argument binding and the executor are computed here, not taken from the request.
async fn approvals_route(
    State(st): State<AppState>,
    headers: HeaderMap,
    extensions: axum::http::Extensions,
    Json(body): Json<Value>,
) -> axum::response::Response {
    use crate::authorization_hybrid::{Action, Signed as HSigned, Times};
    let p = match crate::principals::request_principal(&headers, &extensions) {
        Some(p) if crate::principals::principals_configured() => p,
        _ => {
            return api_error(StatusCode::UNAUTHORIZED, "PRINCIPAL_REQUIRED", "An approval requires an authenticated approver principal.", "Send the approver key assigned to this tenant.", None).into_response();
        }
    };
    if p.role != crate::principals::Role::Approver {
        return api_error(StatusCode::FORBIDDEN, "ROLE_NOT_PERMITTED", "Only an approver principal may record a human approval.", "Use the approver key of this tenant.", None).into_response();
    }
    if st.ledger_backend != LedgerBackend::Postgres {
        return api_error(StatusCode::SERVICE_UNAVAILABLE, "AUTHORIZATION_UNAVAILABLE", "Hybrid approvals need the PostgreSQL ledger backend.", "Run on PostgreSQL.", None).into_response();
    }
    let (Some(promotion), Some(approval)) = (body.get("promotion_payload"), body.get("approval")) else {
        return api_error(StatusCode::BAD_REQUEST, "APPROVAL_INVALID", "An approval names a promotion_payload and carries the signed approval.", "Send promotion_payload and approval.", None).into_response();
    };
    let signed = HSigned {
        envelope: approval.get("envelope").cloned().unwrap_or(Value::Null),
        payload: approval.get("payload").cloned().unwrap_or(Value::Null),
    };
    let trust = match hybrid_trust_from_env() {
        Ok(t) => t,
        Err(e) => return api_error(StatusCode::SERVICE_UNAVAILABLE, "AUTHORIZATION_UNAVAILABLE", "The authorization trust root is not usable.", "Configure AIGOV_AUTHORIZATION_TRUST_FILE.", Some(json!({ "raw": e }))).into_response(),
    };
    let audience = match executor_audience_from_env() {
        Ok(a) => a,
        Err(e) => return api_error(StatusCode::SERVICE_UNAVAILABLE, "AUTHORIZATION_UNAVAILABLE", "The executor audience is not configured.", "Set AIGOV_EXECUTOR_AUDIENCE.", Some(json!({ "raw": e }))).into_response(),
    };
    let args = match promotion_args(promotion) {
        Ok(h) => h,
        Err(e) => return api_error(StatusCode::BAD_REQUEST, "AUTHORIZATION_BINDING_INVALID", "The promotion payload could not be bound.", "Send a JSON object.", Some(json!({ "raw": e }))).into_response(),
    };
    let now = crate::clock::host_now();
    // Human identity: the verified (issuer, subject) of the approver, bound by Core's own registry. The approval's approver_id
    // and signing issuer must be the ones registered for that human. Transport credentials never name the human.
    let Some(assertion) = body.get("identity_assertion") else {
        return api_error(StatusCode::UNAUTHORIZED, "IDENTITY_REQUIRED", "A human approval must carry a verified identity assertion.", "Submit through the approval gateway with the approver's identity.", None).into_response();
    };
    let (keys, bindings) = match (std::env::var("AIGOV_IDENTITY_KEYS_JSON"), std::env::var("AIGOV_HUMAN_BINDINGS_JSON")) {
        (Ok(k), Ok(b)) => match (crate::identity_assertion::load_keys(&k), crate::identity_assertion::load_bindings(&b)) {
            (Ok(k), Ok(b)) => (k, b),
            (Err(e), _) | (_, Err(e)) => return api_error(StatusCode::SERVICE_UNAVAILABLE, "IDENTITY_UNAVAILABLE", "The identity configuration is not usable.", "Fix the identity keys and bindings.", Some(json!({ "raw": e }))).into_response(),
        },
        _ => return api_error(StatusCode::SERVICE_UNAVAILABLE, "IDENTITY_UNAVAILABLE", "No identity keys and bindings are configured. Approvals are refused.", "Configure AIGOV_IDENTITY_KEYS_JSON and AIGOV_HUMAN_BINDINGS_JSON.", None).into_response(),
    };
    let verified = match crate::identity_assertion::verify(assertion, &keys, &crate::identity_assertion::Expect { now, tenant: &p.tenant, tool_name: "model_promoted", args_binding_hash: &args }) {
        Ok(v) => v,
        Err(reason) => return api_error(StatusCode::FORBIDDEN, "IDENTITY_REFUSED", "The identity assertion did not verify. Nothing was recorded.", "Obtain a fresh assertion for this approval.", Some(json!({ "reason": reason }))).into_response(),
    };
    let binding = match crate::identity_assertion::binding_for(&bindings, &verified.issuer, &verified.subject) {
        Ok(Some(b)) => b.clone(),
        Ok(None) => return api_error(StatusCode::FORBIDDEN, "IDENTITY_NOT_BOUND", "This human is not registered as an approver with Core.", "Register the approver explicitly.", None).into_response(),
        Err(e) => return api_error(StatusCode::SERVICE_UNAVAILABLE, "IDENTITY_UNAVAILABLE", "The identity bindings are ambiguous.", "Fix the bindings.", Some(json!({ "raw": e }))).into_response(),
    };
    if binding.tenant != p.tenant {
        return api_error(StatusCode::FORBIDDEN, "CROSS_TENANT_DELEGATION", "This human is not an approver of this tenant.", "Use the approver of this tenant.", None).into_response();
    }
    if signed.payload["approver_id"].as_str() != Some(binding.principal.as_str()) {
        return api_error(StatusCode::FORBIDDEN, "APPROVER_IMPERSONATION", "The approval names an approver other than the verified human.", "Record approvals only in your own name.", None).into_response();
    }
    if signed.envelope["issuer_id"].as_str() != Some(binding.signer_issuer_id.as_str()) {
        return api_error(StatusCode::FORBIDDEN, "APPROVER_IMPERSONATION", "The approval is not signed with the signing key registered for this human.", "Sign with your own registered key.", None).into_response();
    }
    let action = Action { tenant: &p.tenant, tool_name: "model_promoted", args_binding_hash: &args, executor_audience: &audience };
    match crate::pg_authorization::record_approval(&st.pool, &p.tenant, &signed, &trust, Times { now, key_time: now }, &action).await {
        Ok(record_hash) => (
            StatusCode::OK,
            Json(json!({ "ok": true, "approval_id": signed.payload["approval_id"], "record_hash": record_hash })),
        )
            .into_response(),
        Err(reason) => api_error(StatusCode::FORBIDDEN, "APPROVAL_REFUSED", "The approval did not verify. Nothing was recorded.", "Sign the approval for this exact promotion with a trusted approver key.", Some(json!({ "reason": reason }))).into_response(),
    }
}

/// `POST /authorizations`: an agent principal asks for the authorization of a promotion that a recorded, verified approval
/// permits. Core signs it with its own execution-authorization key; the key and the signer identity come from this server's
/// configuration. The authorization is bound to this tenant, the promotion's arguments, the executor audience, and the
/// approval, and it expires no later than the approval.
/// `POST /approval-revocations`: the human who approved a promotion revokes that approval. The revoker is identified by a verified
/// identity assertion and must be the principal the approval names (approver_id). A revoked approval authorizes nothing new, and
/// a promotion that presents it is refused. A revocation after the approval has authorized an operation is refused.
/// The authoritative state of an approval of the caller's tenant. Read-only; only the tenant's agent principal may ask.
async fn approval_status_route(
    State(st): State<AppState>,
    headers: HeaderMap,
    extensions: axum::http::Extensions,
    Path(approval_id): Path<String>,
) -> axum::response::Response {
    let p = match crate::principals::request_principal(&headers, &extensions) {
        Some(p) if crate::principals::principals_configured() => p,
        _ => {
            return api_error(StatusCode::UNAUTHORIZED, "PRINCIPAL_REQUIRED", "An approval status read requires an authenticated principal.", "Send the agent key of the tenant.", None).into_response();
        }
    };
    if p.role != crate::principals::Role::Agent {
        return api_error(StatusCode::FORBIDDEN, "ROLE_NOT_PERMITTED", "Only the agent principal of a tenant may read its approvals.", "Use the agent key of this tenant.", None).into_response();
    }
    if st.ledger_backend != LedgerBackend::Postgres {
        return api_error(StatusCode::SERVICE_UNAVAILABLE, "AUTHORIZATION_UNAVAILABLE", "Approval status needs the PostgreSQL ledger backend.", "Run Core on the PostgreSQL ledger backend.", None).into_response();
    }
    match crate::pg_authorization::approval_status(&st.pool, &p.tenant, &approval_id).await {
        Ok(Some(s)) => (
            StatusCode::OK,
            Json(json!({ "ok": true, "approval_id": approval_id, "recorded": true, "approver": s.approver, "revoked": s.revoked, "consumed": s.consumed })),
        )
            .into_response(),
        Ok(None) => api_error(StatusCode::NOT_FOUND, "APPROVAL_NOT_RECORDED", "No approval with this id is recorded for this tenant.", "Check the approval id and the tenant.", None).into_response(),
        Err(_) => api_error(StatusCode::SERVICE_UNAVAILABLE, "STORE_UNAVAILABLE", "The approval could not be read.", "Retry.", None).into_response(),
    }
}

async fn approval_revocation_route(
    State(st): State<AppState>,
    headers: HeaderMap,
    extensions: axum::http::Extensions,
    Json(body): Json<Value>,
) -> axum::response::Response {
    let p = match crate::principals::request_principal(&headers, &extensions) {
        Some(p) if crate::principals::principals_configured() => p,
        _ => {
            return api_error(StatusCode::UNAUTHORIZED, "PRINCIPAL_REQUIRED", "A revocation requires an authenticated approver principal.", "Send the approver key assigned to this tenant.", None).into_response();
        }
    };
    if p.role != crate::principals::Role::Approver {
        return api_error(StatusCode::FORBIDDEN, "ROLE_NOT_PERMITTED", "Only an approver principal may revoke an approval.", "Use the approver key of this tenant.", None).into_response();
    }
    if st.ledger_backend != LedgerBackend::Postgres {
        return api_error(StatusCode::SERVICE_UNAVAILABLE, "AUTHORIZATION_UNAVAILABLE", "Approval revocation needs the PostgreSQL ledger backend.", "Run on PostgreSQL.", None).into_response();
    }
    let Some(approval_id) = body.get("approval_id").and_then(Value::as_str).filter(|s| !s.is_empty()) else {
        return api_error(StatusCode::BAD_REQUEST, "APPROVAL_REVOCATION_INVALID", "A revocation names the approval_id.", "Send approval_id.", None).into_response();
    };
    let reason: String = body.get("reason").and_then(Value::as_str).unwrap_or("").chars().take(500).collect();
    let Some(assertion) = body.get("identity_assertion") else {
        return api_error(StatusCode::UNAUTHORIZED, "IDENTITY_REQUIRED", "A revocation must carry a verified identity assertion.", "Submit through the approval gateway with the approver's identity.", None).into_response();
    };
    let approver = match crate::pg_authorization::recorded_approver(&st.pool, &p.tenant, approval_id).await {
        Ok(Some(a)) => a,
        Ok(None) => return api_error(StatusCode::NOT_FOUND, "APPROVAL_NOT_RECORDED", "No approval with this id is recorded for this tenant.", "Check the approval id.", None).into_response(),
        Err(e) => return api_error(StatusCode::SERVICE_UNAVAILABLE, "STORE_UNAVAILABLE", "The approval could not be read.", "Retry.", Some(json!({ "raw": e }))).into_response(),
    };
    // The assertion binds the revocation to this approval id (not to promotion arguments).
    let args = crate::identity_assertion::revocation_binding(approval_id);
    let (keys, bindings) = match (std::env::var("AIGOV_IDENTITY_KEYS_JSON"), std::env::var("AIGOV_HUMAN_BINDINGS_JSON")) {
        (Ok(k), Ok(b)) => match (crate::identity_assertion::load_keys(&k), crate::identity_assertion::load_bindings(&b)) {
            (Ok(k), Ok(b)) => (k, b),
            (Err(e), _) | (_, Err(e)) => return api_error(StatusCode::SERVICE_UNAVAILABLE, "IDENTITY_UNAVAILABLE", "The identity configuration is not usable.", "Fix the identity keys and bindings.", Some(json!({ "raw": e }))).into_response(),
        },
        _ => return api_error(StatusCode::SERVICE_UNAVAILABLE, "IDENTITY_UNAVAILABLE", "No identity keys and bindings are configured. Revocations are refused.", "Configure AIGOV_IDENTITY_KEYS_JSON and AIGOV_HUMAN_BINDINGS_JSON.", None).into_response(),
    };
    let now = crate::clock::host_now();
    let verified = match crate::identity_assertion::verify(assertion, &keys, &crate::identity_assertion::Expect { now, tenant: &p.tenant, tool_name: crate::identity_assertion::REVOCATION_TOOL, args_binding_hash: &args }) {
        Ok(v) => v,
        Err(reason) => return api_error(StatusCode::FORBIDDEN, "IDENTITY_REFUSED", "The identity assertion did not verify. Nothing was revoked.", "Obtain a fresh assertion.", Some(json!({ "reason": reason }))).into_response(),
    };
    let binding = match crate::identity_assertion::binding_for(&bindings, &verified.issuer, &verified.subject) {
        Ok(Some(b)) => b.clone(),
        Ok(None) => return api_error(StatusCode::FORBIDDEN, "IDENTITY_NOT_BOUND", "This human is not registered as an approver with Core.", "Register the approver explicitly.", None).into_response(),
        Err(e) => return api_error(StatusCode::SERVICE_UNAVAILABLE, "IDENTITY_UNAVAILABLE", "The identity bindings are ambiguous.", "Fix the bindings.", Some(json!({ "raw": e }))).into_response(),
    };
    if binding.tenant != p.tenant {
        return api_error(StatusCode::FORBIDDEN, "CROSS_TENANT_DELEGATION", "This human is not an approver of this tenant.", "Use the approver of this tenant.", None).into_response();
    }
    // Only the human the approval names may revoke it.
    if approver != binding.principal {
        return api_error(StatusCode::FORBIDDEN, "APPROVER_IMPERSONATION", "Only the approver who recorded this approval may revoke it.", "Revoke with your own approval identity.", None).into_response();
    }
    match crate::pg_authorization::record_approval_revocation(&st.pool, &p.tenant, approval_id, &reason, now).await {
        Ok(record_hash) => (StatusCode::OK, Json(json!({ "ok": true, "approval_id": approval_id, "revoked": true, "record_hash": record_hash }))).into_response(),
        Err(crate::pg_authorization::Refusal::ApprovalNotRecorded) => api_error(StatusCode::NOT_FOUND, "APPROVAL_NOT_RECORDED", "No approval with this id is recorded for this tenant.", "Check the approval id.", None).into_response(),
        Err(crate::pg_authorization::Refusal::Invalid(reason)) => api_error(StatusCode::FORBIDDEN, "APPROVAL_REVOCATION_REFUSED", "The approval cannot be revoked. Nothing was recorded.", "An approval that has authorized an operation is not revocable.", Some(json!({ "reason": reason }))).into_response(),
        Err(_) => api_error(StatusCode::SERVICE_UNAVAILABLE, "STORE_UNAVAILABLE", "The revocation could not be recorded. Retry.", "Retry.", None).into_response(),
    }
}

async fn authorizations_route(
    State(st): State<AppState>,
    headers: HeaderMap,
    extensions: axum::http::Extensions,
    Json(body): Json<Value>,
) -> axum::response::Response {
    use crate::authorization_hybrid::{args_binding as _ab, build_authorization, sign_authorization, Action, AuthorizationFields, Times};
    let _ = _ab;
    let p = match crate::principals::request_principal(&headers, &extensions) {
        Some(p) if crate::principals::principals_configured() => p,
        _ => {
            return api_error(StatusCode::UNAUTHORIZED, "PRINCIPAL_REQUIRED", "An authorization requires an authenticated principal.", "Send the agent key of this tenant.", None).into_response();
        }
    };
    if p.role != crate::principals::Role::Agent {
        return api_error(StatusCode::FORBIDDEN, "ROLE_NOT_PERMITTED", "Only the agent principal of a tenant may request a promotion authorization.", "Use the agent key of this tenant.", None).into_response();
    }
    if st.ledger_backend != LedgerBackend::Postgres {
        return api_error(StatusCode::SERVICE_UNAVAILABLE, "AUTHORIZATION_UNAVAILABLE", "Hybrid authorization needs the PostgreSQL ledger backend.", "Run on PostgreSQL.", None).into_response();
    }
    let (Some(promotion), Some(approval_id), Some(run_id)) = (
        body.get("promotion_payload"),
        body.get("approval_id").and_then(Value::as_str),
        body.get("run_id").and_then(Value::as_str),
    ) else {
        return api_error(StatusCode::BAD_REQUEST, "AUTHORIZATION_INVALID", "An authorization names promotion_payload, approval_id and run_id.", "Send promotion_payload, approval_id and run_id.", None).into_response();
    };
    let approval = match crate::pg_authorization::load_approval(&st.pool, &p.tenant, approval_id).await {
        Ok(Some(a)) => a,
        Ok(None) => return api_error(StatusCode::NOT_FOUND, "APPROVAL_NOT_RECORDED", "No approval with this id is recorded for this tenant.", "Record the approval first.", None).into_response(),
        Err(e) => return api_error(StatusCode::SERVICE_UNAVAILABLE, "STORE_UNAVAILABLE", "The approval could not be read.", "Retry.", Some(json!({ "raw": e }))).into_response(),
    };
    let trust = match hybrid_trust_from_env() {
        Ok(t) => t,
        Err(e) => return api_error(StatusCode::SERVICE_UNAVAILABLE, "AUTHORIZATION_UNAVAILABLE", "The authorization trust root is not usable.", "Configure AIGOV_AUTHORIZATION_TRUST_FILE.", Some(json!({ "raw": e }))).into_response(),
    };
    let audience = match executor_audience_from_env() {
        Ok(a) => a,
        Err(e) => return api_error(StatusCode::SERVICE_UNAVAILABLE, "AUTHORIZATION_UNAVAILABLE", "The executor audience is not configured.", "Set AIGOV_EXECUTOR_AUDIENCE.", Some(json!({ "raw": e }))).into_response(),
    };
    let args = match promotion_args(promotion) {
        Ok(h) => h,
        Err(e) => return api_error(StatusCode::BAD_REQUEST, "AUTHORIZATION_BINDING_INVALID", "The promotion payload could not be bound.", "Send a JSON object.", Some(json!({ "raw": e }))).into_response(),
    };
    let now = crate::clock::host_now();
    let action = Action { tenant: &p.tenant, tool_name: "model_promoted", args_binding_hash: &args, executor_audience: &audience };
    match crate::pg_authorization::approval_revoked(&st.pool, &p.tenant, approval_id).await {
        Ok(false) => {}
        Ok(true) => return api_error(StatusCode::FORBIDDEN, "APPROVAL_REVOKED", "This approval was revoked. No authorization is issued.", "Obtain a new approval.", None).into_response(),
        Err(e) => return api_error(StatusCode::SERVICE_UNAVAILABLE, "STORE_UNAVAILABLE", "The revocation state could not be read. Nothing was issued.", "Retry.", Some(json!({ "raw": e }))).into_response(),
    }
    // The approval must still verify now: a revoked, expired or otherwise invalid approval authorizes nothing.
    if let Err(reason) = crate::authorization_hybrid::verify_approval(&approval, &trust, now, now, &action) {
        return api_error(StatusCode::FORBIDDEN, "APPROVAL_REFUSED", "The approval does not verify now. No authorization is issued.", "Obtain a valid approval for this promotion.", Some(json!({ "reason": reason }))).into_response();
    }
    let approval_expiry: Option<chrono::DateTime<chrono::Utc>> = approval.payload["expires_at_utc"].as_str().and_then(|s| crate::policy_signing::parse_rfc3339_utc(s).ok());
    let ttl = std::env::var("AIGOV_AUTHORIZATION_TTL_SECONDS").ok().and_then(|v| v.trim().parse::<i64>().ok()).filter(|t| *t > 0).unwrap_or(300);
    let mut expires = now + chrono::Duration::seconds(ttl);
    if let Some(ae) = approval_expiry {
        if ae < expires {
            expires = ae;
        }
    }
    let seed_path = match std::env::var("AIGOV_AUTHORIZATION_SIGNER_SEEDS_FILE") {
        Ok(p) if !p.trim().is_empty() => p,
        _ => return api_error(StatusCode::SERVICE_UNAVAILABLE, "AUTHORIZATION_UNAVAILABLE", "The authorization signing key is not configured.", "Set AIGOV_AUTHORIZATION_SIGNER_SEEDS_FILE.", None).into_response(),
    };
    let (ed_seed, ml_seed) = match crate::checkpoint_runtime::read_seed_file(&seed_path) {
        Ok(s) => s,
        Err(e) => return api_error(StatusCode::SERVICE_UNAVAILABLE, "AUTHORIZATION_UNAVAILABLE", "The authorization signing key could not be read.", "Check AIGOV_AUTHORIZATION_SIGNER_SEEDS_FILE.", Some(json!({ "raw": e }))).into_response(),
    };
    let authorization_id = format!("auth-{}", uuid::Uuid::new_v4().simple());
    let stamp = stamp_utc(now);
    let fields = AuthorizationFields {
        authorization_id: &authorization_id,
        tenant: &p.tenant,
        run_id,
        tool_name: "model_promoted",
        args_binding_hash: &args,
        executor_audience: &audience,
        approval_id,
        issued_at_utc: &stamp,
        expires_at_utc: &stamp_utc(expires),
    };
    let signer = crate::ledger_checkpoint::CheckpointSigner {
        issuer_id: "core",
        signer: "core",
        created_at_utc: &stamp,
        ed25519_seed: &ed_seed,
        ml_dsa_65_seed: &ml_seed,
        trust: &trust,
        now,
    };
    let signed = match sign_authorization(&build_authorization(&fields), &signer) {
        Ok(s) => s,
        Err(e) => return api_error(StatusCode::SERVICE_UNAVAILABLE, "AUTHORIZATION_SIGNING_REFUSED", "Core could not sign the authorization. Nothing was issued.", "Check the authorization key is registered for this tenant.", Some(json!({ "raw": e }))).into_response(),
    };
        (
        StatusCode::OK,
        Json(json!({ "ok": true, "authorization": { "envelope": signed.envelope, "payload": signed.payload } })),
    )
        .into_response()
}

/// `model_promoted` through the hybrid authorization layer (Phase 4), at the authoritative commit boundary. Fail closed at every
/// step: the backend must support hybrid authorization, the caller must be an authenticated agent principal of this tenant, the
/// trust root and the executor audience must come from this server's configuration, and the presented artifacts must verify under
/// the ledger lock. Nothing is written by a refusal, and an identical retry returns the stored record without reissuing anything.
async fn promotion_via_hybrid(
    st: &AppState,
    tenant_id: &str,
    headers: &HeaderMap,
    extensions: &axum::http::Extensions,
    mut event: crate::schema::EvidenceEvent,
    request_digest: &str,
    policy_version: &str,
) -> axum::response::Response {
    use crate::authorization_hybrid::{args_binding, Action, Signed as HSigned, Times};
    use crate::pg_authorization::{append_authorized, Commit, Presented, Refusal};

    // 1. The backend. Hybrid authorization is enforced by the PostgreSQL commit boundary only. The filesystem backend refuses
    // the operation rather than authorize it weaker.
    if st.ledger_backend != LedgerBackend::Postgres {
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "AUTHORIZATION_UNAVAILABLE",
            "Model promotion needs hybrid authorization, which this ledger backend does not enforce. Nothing was recorded.",
            "Run this operation on the PostgreSQL ledger backend.",
            Some(json!({ "backend": "filesystem", "policy_version": policy_version })),
        )
        .into_response();
    }
    // 2. The authenticated principal. Least privilege: an agent principal of this tenant, and nothing else.
    if !crate::principals::principals_configured() {
        return api_error(
            StatusCode::UNAUTHORIZED,
            "PRINCIPAL_REQUIRED",
            "Model promotion requires an authenticated principal configured in AIGOV_PRINCIPALS_JSON.",
            "Send the API key assigned to the promoting agent.",
            None,
        )
        .into_response();
    }
    let Some(p) = crate::principals::request_principal(headers, extensions) else {
        return api_error(
            StatusCode::UNAUTHORIZED,
            "PRINCIPAL_REQUIRED",
            "This operation requires an authenticated principal.",
            "Send the API key assigned to the promoting agent.",
            None,
        )
        .into_response();
    };
    if p.tenant != tenant_id {
        return api_error(StatusCode::FORBIDDEN, "TENANT_MISMATCH", "The principal is not configured for this ledger tenant.", "Use the key configured for this tenant.", None)
            .into_response();
    }
    if !crate::principals::role_may_post(p.role, "model_promoted") {
        return api_error(StatusCode::FORBIDDEN, "ROLE_NOT_PERMITTED", "This role may not promote a model.", "Promote with the agent key of this tenant.", None)
            .into_response();
    }
    // 3. The trust root and the executor audience come from this server's configuration, never from the request.
    let trust = match std::env::var("AIGOV_AUTHORIZATION_TRUST_FILE")
        .map_err(|_| "AIGOV_AUTHORIZATION_TRUST_FILE is not set".to_string())
        .and_then(|path| std::fs::read_to_string(&path).map_err(|e| format!("{path}: {e}")))
        .and_then(|text| serde_json::from_str::<serde_json::Value>(&text).map_err(|e| e.to_string()))
        .and_then(|doc| crate::crypto_trust::load_trust(&doc).map_err(|e| e.reason.as_str().to_string()))
    {
        Ok(t) => t,
        Err(e) => {
            return api_error(StatusCode::SERVICE_UNAVAILABLE, "AUTHORIZATION_UNAVAILABLE", "The authorization trust root is not usable. Nothing was recorded.", "Configure AIGOV_AUTHORIZATION_TRUST_FILE with a valid trust document.", Some(json!({ "raw": e })))
                .into_response();
        }
    };
    let audience = match std::env::var("AIGOV_EXECUTOR_AUDIENCE").ok().filter(|a| !a.trim().is_empty()) {
        Some(a) => a,
        None => {
            return api_error(StatusCode::SERVICE_UNAVAILABLE, "AUTHORIZATION_UNAVAILABLE", "The executor audience is not configured. Nothing was recorded.", "Set AIGOV_EXECUTOR_AUDIENCE.", None)
                .into_response();
        }
    };
    // 4. The presented artifacts. They are part of the payload the authorization binds to; the binding is over the payload
    // without them, as the caller sent it (before the server stamps any field).
    let (authorization, approval, bound) = {
        let Some(payload) = event.payload.as_object() else {
            return api_error(StatusCode::BAD_REQUEST, "PAYLOAD_NOT_OBJECT", "A model promotion must carry a JSON object payload.", "Send payload as a JSON object.", None)
                .into_response();
        };
        let artifact = |key: &str| -> Option<HSigned> {
            let v = payload.get(key)?;
            Some(HSigned { envelope: v.get("envelope")?.clone(), payload: v.get("payload")?.clone() })
        };
        let (Some(a), Some(ap)) = (artifact("authorization"), artifact("approval")) else {
            return api_error(StatusCode::BAD_REQUEST, "AUTHORIZATION_MISSING", "A model promotion must present its authorization and the approval it is linked to. Nothing was recorded.", "Present the authorization and approval envelopes issued for this promotion.", None)
                .into_response();
        };
        let mut bound = payload.clone();
        bound.remove("authorization");
        bound.remove("approval");
        (a, ap, serde_json::Value::Object(bound))
    };
    let args_hash = match args_binding(&bound) {
        Ok(h) => h,
        Err(e) => {
            return api_error(StatusCode::BAD_REQUEST, "AUTHORIZATION_BINDING_INVALID", "The promotion payload could not be bound to an authorization.", "Send a JSON payload.", Some(json!({ "raw": e })))
                .into_response();
        }
    };
    let now = crate::clock::host_now();
    let times = Times { now, key_time: now };
    let event_json = match serde_json::to_string(&event) {
        Ok(j) => j,
        Err(e) => {
            return api_error(StatusCode::INTERNAL_SERVER_ERROR, "EVENT_ENCODING_FAILED", "The promotion could not be encoded.", "Retry.", Some(json!({ "raw": e.to_string() })))
                .into_response();
        }
    };
    let run_id = event.run_id.clone();
    let event_id = event.event_id.clone();
    let principal_id = p.principal_id.clone();
    let action = Action { tenant: tenant_id, tool_name: "model_promoted", args_binding_hash: &args_hash, executor_audience: &audience };
    let commit = Commit {
        tenant: tenant_id,
        run_id: &run_id,
        event_id: &event_id,
        event_type: "model_promoted",
        event_json: &event_json,
        request_digest,
        principal_id: &principal_id,
        action,
        trust: &trust,
        times,
    };
    let presented = Presented { authorization: &authorization, approval: &approval };
    // 5. The authoritative commit. Verification, revocation, consumption and persistence happen under the tenant's head lock.
    match append_authorized(&st.pool, &commit, &presented).await {
        Ok(record_hash) => (
            StatusCode::OK,
            Json(json!({
                "ok": true,
                "record_hash": record_hash,
                "policy_version": policy_version,
                "environment": st.deployment_env.as_str(),
            })),
        )
            .into_response(),
        Err(Refusal::Duplicate(stored)) => {
            duplicate_outcome(st, tenant_id, &stored.record_hash, Some(stored.request_digest.as_str()), request_digest, policy_version)
        }
        Err(Refusal::Invalid(reason)) => api_error(StatusCode::FORBIDDEN, "AUTHORIZATION_REFUSED", "The authorization did not verify. Nothing was recorded.", "Present a valid, unexpired, unrevoked authorization for this exact promotion, linked to a valid, unconsumed approval.", Some(json!({ "reason": reason, "policy_version": policy_version }))).into_response(),
        Err(Refusal::ApprovalNotRecorded) => api_error(StatusCode::FORBIDDEN, "AUTHORIZATION_REFUSED", "The approval this promotion names is not recorded for this tenant. Nothing was recorded.", "Use an approval that was recorded by AIGov Core for this tenant.", Some(json!({ "reason": "approval_not_recorded", "policy_version": policy_version }))).into_response(),
        Err(Refusal::Replayed) => api_error(StatusCode::CONFLICT, "APPROVAL_CONSUMED", "This approval was already used. Nothing was recorded.", "Request a new approval.", Some(json!({ "reason": "approval_already_consumed", "policy_version": policy_version }))).into_response(),
        Err(Refusal::Store(m)) => api_error(StatusCode::SERVICE_UNAVAILABLE, "STORE_UNAVAILABLE", "The authoritative store did not confirm the promotion. Retry with the same event_id; a retry is not recorded twice.", "Retry with the same event_id.", Some(json!({ "raw": m }))).into_response(),
    }
}

/// The outcome of an ingest whose event_id is already recorded for this run. The rule is the same on every backend:
/// - an identical retry (same tenant, same request digest) returns the original committed record_hash with `duplicate: true`;
/// - a different request under the same event_id is refused;
/// - a record written before request digests were stored cannot be recognized as a retry, so it is refused.
///
/// A duplicate never returns an execution authorization: a consumed authorization is not reissued or reactivated by a retry.
fn duplicate_outcome(
    st: &AppState,
    tenant_id: &str,
    stored_record_hash: &str,
    stored_request_digest: Option<&str>,
    request_digest: &str,
    policy_version: &str,
) -> axum::response::Response {
    match stored_request_digest {
        Some(d) if d == request_digest => (
            StatusCode::OK,
            Json(json!({
                "ok": true,
                "duplicate": true,
                "record_hash": stored_record_hash,
                "policy_version": policy_version,
                "environment": st.deployment_env.as_str(),
            })),
        )
            .into_response(),
        Some(_) => api_error(
            StatusCode::CONFLICT,
            "DUPLICATE_EVENT_ID",
            "this event_id is already recorded with a different request",
            "Use a new event_id. A retry must repeat the original request exactly.",
            Some(json!({ "policy_version": policy_version })),
        )
        .into_response(),
        None => {
            let _ = tenant_id;
            api_error(
                StatusCode::CONFLICT,
                "DUPLICATE_EVENT_ID",
                "this event_id is already recorded, and it was written before retries could be recognized",
                "Use a new event_id. The recorded event is kept as it is.",
                Some(json!({ "policy_version": policy_version })),
            )
            .into_response()
        }
    }
}

/// A policy refusal that carries the policy's own code, so clients can act on which rule refused.
fn policy_violation_response_coded(policy_version: &str, code: &str, message: &str) -> axum::response::Response {
    api_error_with(
        StatusCode::BAD_REQUEST,
        "policy_violation",
        message,
        "Fix the event payload or ordering per policy documentation.",
        Some(json!({ "policy_code": code })),
        Some(json!({
            "code": code,
            "policy_version": policy_version,
            "metering": if metering::metering_enabled() { "on" } else { "off" },
        })),
    )
    .into_response()
}

fn policy_violation_response(policy_version: &str, message: &str) -> axum::response::Response {
    let code = if message.contains("policy_violation:") {
        message
            .split(':')
            .nth(1)
            .map(|s| s.split_whitespace().next().unwrap_or("policy_violation"))
            .unwrap_or("policy_violation")
    } else {
        "policy_violation"
    };
    api_error_with(
        StatusCode::BAD_REQUEST,
        "policy_violation",
        message,
        "Fix the event payload or ordering per policy documentation.",
        None,
        Some(json!({
            "code": code,
            "policy_version": policy_version,
            "metering": if metering::metering_enabled() { "on" } else { "off" },
        })),
    )
    .into_response()
}

async fn get_bundle_query(
    State(st): State<AppState>,
    headers: HeaderMap,
    extensions: axum::http::Extensions,
    Query(q): Query<BundleQuery>,
) -> impl IntoResponse {
    match digest_options(
        q.digest_version.as_deref(),
        q.legacy_policy_version.as_deref(),
        q.legacy_log_label.as_deref(),
    ) {
        Ok(opts) => bundle_for_run(&st, &headers, &extensions, &q.run_id, opts).await,
        Err(e) => e.into_response(),
    }
}

async fn get_bundle_path(
    State(st): State<AppState>,
    headers: HeaderMap,
    extensions: axum::http::Extensions,
    Path(run_id): Path<String>,
) -> impl IntoResponse {
    bundle_for_run(
        &st,
        &headers,
        &extensions,
        &run_id,
        digest_options(None, None, None).unwrap(),
    )
    .await
}

async fn bundle_for_run(
    st: &AppState,
    headers: &HeaderMap,
    extensions: &axum::http::Extensions,
    run_id: &str,
    opts: DigestOptions,
) -> axum::response::Response {
    let tenant_id = match resolve_tenant(st, headers, extensions).await {
        Ok(t) => t,
        Err(e) => return e.into_response(),
    };
    let log_path = ledger_path_for_tenant(&tenant_id);
    let (label, policy_version) = digest_inputs(st, &tenant_id, &log_path, &opts);

    let events = match read_run_events(st, &tenant_id, &log_path, run_id).await {
        Ok(e) => e,
        Err(e) => {
            return Json(json!({
                "ok": false,
                "error": "ledger_read_error",
                "message": e,
                "policy_version": policy_version,
                "run_id": run_id,
            }))
            .into_response();
        }
    };

    if events.is_empty() {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({
                "ok": false,
                "error": "run_not_found",
                "message": "No events for run_id in tenant ledger.",
                "policy_version": policy_version,
                "run_id": run_id,
            })),
        )
            .into_response();
    }

    let doc = bundle_document_value(run_id, &policy_version, &label, &events);
    Json(doc).into_response()
}

/// The two inputs the bundle contract is defined over, for the requested digest version.
fn digest_inputs(
    st: &AppState,
    tenant_id: &str,
    log_path: &str,
    opts: &DigestOptions,
) -> (String, String) {
    match &opts.legacy {
        Some((policy, label)) => (label.clone(), policy.clone()),
        None => (
            ledger_label(st, tenant_id, log_path),
            active_policy_version(st, tenant_id),
        ),
    }
}

async fn get_bundle_hash_query(
    State(st): State<AppState>,
    headers: HeaderMap,
    extensions: axum::http::Extensions,
    Query(q): Query<BundleQuery>,
) -> impl IntoResponse {
    match digest_options(
        q.digest_version.as_deref(),
        q.legacy_policy_version.as_deref(),
        q.legacy_log_label.as_deref(),
    ) {
        Ok(opts) => bundle_hash_for_run(&st, &headers, &extensions, &q.run_id, opts).await,
        Err(e) => e.into_response(),
    }
}

async fn get_bundle_hash_path(
    State(st): State<AppState>,
    headers: HeaderMap,
    extensions: axum::http::Extensions,
    Path(run_id): Path<String>,
) -> impl IntoResponse {
    bundle_hash_for_run(
        &st,
        &headers,
        &extensions,
        &run_id,
        digest_options(None, None, None).unwrap(),
    )
    .await
}

async fn bundle_hash_for_run(
    st: &AppState,
    headers: &HeaderMap,
    extensions: &axum::http::Extensions,
    run_id: &str,
    opts: DigestOptions,
) -> axum::response::Response {
    let tenant_id = match resolve_tenant(st, headers, extensions).await {
        Ok(t) => t,
        Err(e) => return e.into_response(),
    };
    let log_path = ledger_path_for_tenant(&tenant_id);
    let (label, policy_version) = digest_inputs(st, &tenant_id, &log_path, &opts);

    let events = match read_run_events(st, &tenant_id, &log_path, run_id).await {
        Ok(e) => e,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({
                    "ok": false,
                    "error": "ledger_read_error",
                    "message": e,
                })),
            )
                .into_response();
        }
    };

    if events.is_empty() {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({
                "ok": false,
                "error": "run_not_found",
                "message": "No events for run_id in tenant ledger.",
                "policy_version": policy_version,
                "run_id": run_id,
            })),
        )
            .into_response();
    }

    let artifact = find_model_artifact_path(&events);
    let bundle_sha = bundle_sha256(
        run_id,
        &policy_version,
        &label,
        artifact.as_deref(),
        &events,
    );
    let events_content_sha256 = portable_evidence_digest_v1(run_id, &events);

    (
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "run_id": run_id,
            "policy_version": policy_version,
            "digest_version": opts.version,
            "bundle_sha256": bundle_sha,
            "events_content_sha256": events_content_sha256,
        })),
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct GovernancePreviewRequest {
    run_id: String,
}

async fn post_governance_preview(
    State(st): State<AppState>,
    extensions: axum::http::Extensions,
    Json(req): Json<GovernancePreviewRequest>,
) -> impl IntoResponse {
    // This internal preview never uses a tenant header or a client verdict.
    let Some(ResolvedLedgerTenant(tenant_id)) = extensions.get::<ResolvedLedgerTenant>() else {
        return api_error(
            StatusCode::UNAUTHORIZED,
            "TENANT_AUTH_REQUIRED",
            "A resolved authenticated ledger tenant is required.",
            "Authenticate with a tenant-mapped credential.",
            None,
        )
        .into_response();
    };
    if req.run_id.trim().is_empty() {
        return api_error(
            StatusCode::BAD_REQUEST,
            "VALIDATION_ERROR",
            "run_id must not be empty.",
            "Provide an existing run identifier.",
            None,
        )
        .into_response();
    }
    let log_path = ledger_path_for_tenant(tenant_id);
    let events = match read_run_events(&st, tenant_id, &log_path, &req.run_id).await {
        Ok(events) if !events.is_empty() => events,
        Ok(_) => {
            return api_error(
                StatusCode::NOT_FOUND,
                "RUN_NOT_FOUND",
                "No events for this run in the authenticated tenant.",
                "Provide an existing run identifier.",
                None,
            )
            .into_response()
        }
        Err(_) => {
            return api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "LEDGER_READ_ERROR",
                "The tenant ledger could not be read.",
                "Retry after ledger availability is restored.",
                None,
            )
            .into_response()
        }
    };
    let policy_version = active_policy_version(&st, tenant_id);
    let artifact = find_model_artifact_path(&events);
    let bundle_hash = bundle_sha256(
        &req.run_id,
        &policy_version,
        &ledger_label(&st, tenant_id, &log_path),
        artifact.as_deref(),
        &events,
    );
    let current = derive_current_state_from_events_with_context(
        &req.run_id,
        &events,
        Some(bundle_hash),
        events.last().map(|e| e.ts_utc.clone()),
    );
    let outcome = derive_verdict_from_state(&current, &st.legacy_policy);
    let mode = crate::governance_mode::parse_mode(
        &std::env::var("AIGOV_RUNTIME_GOVERNANCE_ENFORCEMENT").unwrap_or_default(),
    );
    let allowlist =
        std::env::var("AIGOV_RUNTIME_GOVERNANCE_ENFORCEMENT_TENANTS").unwrap_or_default();
    Json(crate::governance_preview::preview(
        &req.run_id,
        &outcome.verdict,
        &outcome.reason_codes,
        mode,
        tenant_id,
        &allowlist,
    ))
    .into_response()
}

async fn get_compliance_summary_query(
    State(st): State<AppState>,
    headers: HeaderMap,
    extensions: axum::http::Extensions,
    Query(q): Query<RunIdQuery>,
) -> impl IntoResponse {
    compliance_summary_for_run(&st, &headers, &extensions, &q.run_id).await
}

async fn get_compliance_summary_path(
    State(st): State<AppState>,
    headers: HeaderMap,
    extensions: axum::http::Extensions,
    Path(run_id): Path<String>,
) -> impl IntoResponse {
    compliance_summary_for_run(&st, &headers, &extensions, &run_id).await
}

/// `GET /evidence-records/{run_id}`: a tenant-scoped, read-only, consistent snapshot of one run's authoritative evidence. It
/// carries the run's records with their hashes, the ledger head read in the same snapshot, the existing checkpoint artifact
/// (file ledger) and the events digest that Core computes. Compliance Engine assembles its export and reports from it and
/// computes no authoritative hash or checkpoint of its own.
async fn get_evidence_records(
    State(st): State<AppState>,
    headers: HeaderMap,
    extensions: axum::http::Extensions,
    Path(run_id): Path<String>,
) -> axum::response::Response {
    let tenant_id = match resolve_tenant(&st, &headers, &extensions).await {
        Ok(t) => t,
        Err(e) => return e.into_response(),
    };
    let log_path = ledger_path_for_tenant(&tenant_id);
    // (sequence, event_json, prev_hash, record_hash) per record; sequence is absent for the file ledger.
    let (records, head_seq, head_hash, checkpoint): (Vec<(Option<i64>, String, String, String)>, Option<i64>, String, Value) =
        match st.ledger_backend {
            LedgerBackend::Postgres => match crate::pg_ledger::run_snapshot(&st.pool, &tenant_id, &run_id).await {
                Ok(snap) => (
                    snap.records.into_iter().map(|r| (Some(r.seq), r.event_json, r.prev_hash, r.record_hash)).collect(),
                    Some(snap.head_seq),
                    snap.head_hash,
                    Value::Null,
                ),
                Err(e) => return evidence_records_unavailable(&e),
            },
            LedgerBackend::Filesystem => {
                let snap = match crate::audit_store::run_snapshot_from_file(&log_path, &run_id) {
                    Ok(s) => s,
                    Err(e) => return evidence_records_unavailable(&e),
                };
                let checkpoint = crate::audit_store::latest_checkpoint(&log_path)
                    .ok()
                    .flatten()
                    .and_then(|c| serde_json::to_value(c).ok())
                    .unwrap_or(Value::Null);
                (
                    snap.records.into_iter().map(|r| (None, r.event_json, r.prev_hash, r.record_hash)).collect(),
                    Some(snap.head_record_count as i64),
                    snap.head_hash.unwrap_or_default(),
                    checkpoint,
                )
            }
        };
    if records.is_empty() {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({
                "ok": false,
                "code": "run_not_found",
                "error": "run_not_found",
                "message": "No events for run_id in tenant ledger.",
                "run_id": run_id,
            })),
        )
            .into_response();
    }
    let mut events: Vec<crate::schema::EvidenceEvent> = Vec::with_capacity(records.len());
    let mut out_records: Vec<Value> = Vec::with_capacity(records.len());
    for (seq, event_json, prev_hash, record_hash) in &records {
        let event: crate::schema::EvidenceEvent = match serde_json::from_str(event_json) {
            Ok(e) => e,
            Err(e) => return evidence_records_unavailable(&format!("stored record is not an event: {e}")),
        };
        out_records.push(json!({
            "seq": seq,
            "prev_hash": prev_hash,
            "record_hash": record_hash,
            "event": serde_json::to_value(&event).unwrap_or(Value::Null),
        }));
        events.push(event);
    }
    let events = crate::bundle::canonicalize_evidence_events(events);
    let events_content_sha256 = crate::bundle::portable_evidence_digest_v1(&run_id, &events);
    (
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "schema_version": "aigov.evidence_records.v1",
            "run_id": run_id,
            "ledger_head": { "seq": head_seq, "record_hash": head_hash },
            "checkpoint": checkpoint,
            "records": out_records,
            "events_content_sha256": events_content_sha256,
        })),
    )
        .into_response()
}

fn evidence_records_unavailable(detail: &str) -> axum::response::Response {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(json!({
            "ok": false,
            "code": "evidence_records_unavailable",
            "error": "evidence_records_unavailable",
            "message": "The authoritative evidence could not be read consistently. Nothing was returned; retry.",
            "detail": detail,
        })),
    )
        .into_response()
}

async fn compliance_summary_for_run(
    st: &AppState,
    headers: &HeaderMap,
    extensions: &axum::http::Extensions,
    run_id: &str,
) -> axum::response::Response {
    let tenant_id = match resolve_tenant(st, headers, extensions).await {
        Ok(t) => t,
        Err(e) => return e.into_response(),
    };
    let log_path = ledger_path_for_tenant(&tenant_id);
    let label = ledger_label(st, &tenant_id, &log_path);
    let policy_version = active_policy_version(st, &tenant_id);

    let events = match read_run_events(st, &tenant_id, &log_path, run_id).await {
        Ok(e) => e,
        Err(e) => {
            return Json(compliance_summary_error_json(
                run_id,
                &policy_version,
                "ledger_read_error",
                &e,
                None,
            ))
            .into_response();
        }
    };

    if events.is_empty() {
        return (
            StatusCode::NOT_FOUND,
            Json(compliance_summary_error_json(
                run_id,
                &policy_version,
                "run_not_found",
                "No events for run_id in tenant ledger.",
                None,
            )),
        )
            .into_response();
    }

    let artifact = find_model_artifact_path(&events);
    let bundle_hash = bundle_sha256(
        run_id,
        &policy_version,
        &label,
        artifact.as_deref(),
        &events,
    );
    let exported_at = events.last().map(|e| e.ts_utc.clone());
    let state = derive_current_state_from_events_with_context(
        run_id,
        &events,
        Some(bundle_hash),
        exported_at,
    );
    let outcome = derive_verdict_from_state(&state, &st.legacy_policy);
    runtime_metrics::inc_compliance_summary();
    ops_log::compliance_summary_generated(&tenant_id, run_id.len(), &outcome.verdict);

    Json(compliance_summary_success_json(
        run_id,
        &policy_version,
        &state,
        &outcome,
    ))
    .into_response()
}

async fn get_api_export(
    State(st): State<AppState>,
    headers: HeaderMap,
    extensions: axum::http::Extensions,
    Path(run_id): Path<String>,
) -> impl IntoResponse {
    let tenant_id = match resolve_tenant(&st, &headers, &extensions).await {
        Ok(t) => t,
        Err(e) => return e.into_response(),
    };
    let log_path = ledger_path_for_tenant(&tenant_id);
    let label = ledger_label(&st, &tenant_id, &log_path);
    let policy_version = active_policy_version(&st, &tenant_id);

    let events = match read_run_events(&st, &tenant_id, &log_path, &run_id).await {
        Ok(e) => e,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "ok": false, "error": "export_failed", "message": e, "run_id": run_id })),
            )
                .into_response();
        }
    };
    let chain_refs = match read_chain_refs(&st, &tenant_id, &log_path, &run_id).await {
        Ok(r) => r,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "ok": false, "error": "export_failed", "message": e, "run_id": run_id })),
            )
                .into_response();
        }
    };
    match build_audit_export_v1_from_events(
        &run_id,
        &tenant_id,
        &label,
        &policy_version,
        st.deployment_env,
        &st.legacy_policy,
        &events,
        &chain_refs,
    ) {
        Ok(doc) => (StatusCode::OK, Json(doc)).into_response(),
        Err(e) if e == "run_not_found" => (
            StatusCode::NOT_FOUND,
            Json(json!({
                "ok": false,
                "error": "run_not_found",
                "message": "No events for run_id in tenant ledger.",
                "run_id": run_id,
            })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({
                "ok": false,
                "error": "export_failed",
                "message": e,
                "run_id": run_id,
            })),
        )
            .into_response(),
    }
}

async fn get_verify(
    State(st): State<AppState>,
    headers: HeaderMap,
    extensions: axum::http::Extensions,
) -> impl IntoResponse {
    verify_ledger(st, headers, extensions, None).await
}

async fn get_verify_run(
    State(st): State<AppState>,
    headers: HeaderMap,
    extensions: axum::http::Extensions,
    Path(run_id): Path<String>,
) -> impl IntoResponse {
    verify_ledger(st, headers, extensions, Some(run_id.as_str())).await
}

/// Chain-only verification of the tenant's ledger. The same canonical check `/verify` performs, reported with the
/// error envelope the Compliance Engine serves (`code`, `message`, `raw`). The chain check is the canonical
/// `audit_store::verify_chain`, or the database chain for the Postgres backend.
async fn get_verify_log(
    State(st): State<AppState>,
    headers: HeaderMap,
    extensions: axum::http::Extensions,
) -> impl IntoResponse {
    let tenant_id = match resolve_tenant(&st, &headers, &extensions).await {
        Ok(t) => t,
        Err(e) => return e.into_response(),
    };
    let log_path = ledger_path_for_tenant(&tenant_id);
    let chain = match st.ledger_backend {
        LedgerBackend::Filesystem => verify_chain(&log_path),
        LedgerBackend::Postgres => crate::pg_ledger::verify_chain(&st.pool, &tenant_id)
            .await
            .map(|_| ()),
    };
    match chain {
        Ok(()) => (StatusCode::OK, Json(json!({ "ok": true }))).into_response(),
        Err(raw) => verification_failure(StatusCode::INTERNAL_SERVER_ERROR, "CHAIN_INVALID", raw)
            .into_response(),
    }
}

/// Chain, checkpoints, and the immutable anchor of the latest checkpoint. The sequence and codes follow the canonical
/// verification of the Compliance Engine's `/verify-immutable`, using Core's immutable store.
async fn get_verify_immutable(
    State(st): State<AppState>,
    headers: HeaderMap,
    extensions: axum::http::Extensions,
) -> impl IntoResponse {
    let tenant_id = match resolve_tenant(&st, &headers, &extensions).await {
        Ok(t) => t,
        Err(e) => return e.into_response(),
    };
    let log_path = ledger_path_for_tenant(&tenant_id);
    if let Err(raw) = verify_chain(&log_path) {
        return verification_failure(StatusCode::INTERNAL_SERVER_ERROR, "CHAIN_INVALID", raw)
            .into_response();
    }
    if let Err(raw) = crate::audit_store::verify_checkpoints(&log_path) {
        return verification_failure(StatusCode::INTERNAL_SERVER_ERROR, "CHECKPOINT_INVALID", raw)
            .into_response();
    }
    let cfg = match crate::immutable_store::ImmutableStoreConfig::from_env() {
        Ok(c) => c,
        Err(raw) => {
            return verification_failure(
                StatusCode::INTERNAL_SERVER_ERROR,
                "IMMUTABLE_CONFIG_INVALID",
                raw,
            )
            .into_response()
        }
    };
    if cfg.validate_startup(st.deployment_env).is_err()
        || matches!(
            cfg.kind,
            crate::immutable_store::ImmutableBackendKind::Disabled
        )
    {
        return verification_failure(
            StatusCode::BAD_REQUEST,
            "IMMUTABLE_BACKEND_DISABLED",
            String::new(),
        )
        .into_response();
    }
    let store = match crate::immutable_store::ImmutableStore::init(cfg).await {
        Ok(s) => s,
        Err(raw) => {
            return verification_failure(
                StatusCode::INTERNAL_SERVER_ERROR,
                "IMMUTABLE_BACKEND_INIT_FAILED",
                raw,
            )
            .into_response()
        }
    };
    let cp = match crate::audit_store::latest_checkpoint(&log_path) {
        Ok(Some(cp)) => cp,
        Ok(None) => {
            return verification_failure(StatusCode::NOT_FOUND, "NO_CHECKPOINT", String::new())
                .into_response()
        }
        Err(raw) => {
            return verification_failure(
                StatusCode::INTERNAL_SERVER_ERROR,
                "CHECKPOINT_READ_FAILED",
                raw,
            )
            .into_response()
        }
    };
    let anchor_id = cp.events_content_sha256.clone();
    match store.get_anchor_bytes(&tenant_id, &anchor_id).await {
        Ok(Some(_)) => (
            StatusCode::OK,
            Json(json!({ "ok": true, "tenant_id": tenant_id, "anchor_id": anchor_id })),
        )
            .into_response(),
        Ok(None) => verification_failure(
            StatusCode::NOT_FOUND,
            "IMMUTABLE_ANCHOR_MISSING",
            String::new(),
        )
        .with_details(json!({ "anchor_id": anchor_id }))
        .into_response(),
        Err(raw) => verification_failure(
            StatusCode::INTERNAL_SERVER_ERROR,
            "IMMUTABLE_READ_FAILED",
            raw,
        )
        .into_response(),
    }
}

/// The failure envelope of the verification endpoints: a stable `code` and the raw reason, for the adapter to map.
struct VerificationFailure {
    status: StatusCode,
    code: &'static str,
    raw: String,
    details: Option<Value>,
}

impl VerificationFailure {
    fn with_details(mut self, details: Value) -> Self {
        self.details = Some(details);
        self
    }
}

impl IntoResponse for VerificationFailure {
    fn into_response(self) -> axum::response::Response {
        let mut body = json!({ "ok": false, "code": self.code, "raw": self.raw });
        if let Some(d) = self.details {
            body["details"] = d;
        }
        (self.status, Json(body)).into_response()
    }
}

fn verification_failure(
    status: StatusCode,
    code: &'static str,
    raw: String,
) -> VerificationFailure {
    VerificationFailure {
        status,
        code,
        raw,
        details: None,
    }
}

async fn verify_ledger(
    st: AppState,
    headers: HeaderMap,
    extensions: axum::http::Extensions,
    run_id_filter: Option<&str>,
) -> impl IntoResponse {
    let tenant_id = match resolve_tenant(&st, &headers, &extensions).await {
        Ok(t) => t,
        Err(e) => return e.into_response(),
    };
    let log_path = ledger_path_for_tenant(&tenant_id);

    // The chain is verified over the authoritative store of this mode: the file, or the tenant's rows in the database.
    let chain = match st.ledger_backend {
        LedgerBackend::Filesystem => verify_chain(&log_path),
        LedgerBackend::Postgres => crate::pg_ledger::verify_chain(&st.pool, &tenant_id)
            .await
            .map(|_| ()),
    };
    // Checkpoints are part of the canonical ledger verification (the Compliance Engine verifies them too). They are
    // kept in the filesystem ledger directory, so they are checked for the filesystem backend.
    let chain = match chain {
        Ok(()) if matches!(st.ledger_backend, LedgerBackend::Filesystem) => {
            crate::audit_store::verify_checkpoints(&log_path).map_err(|e| ("checkpoint_invalid", e))
        }
        Ok(()) => Ok(()),
        Err(e) => Err(("chain_invalid", e)),
    };
    match chain {
        Ok(()) => {
            if let Some(rid) = run_id_filter {
                // A read error is an error, not an empty run: "not found" would hide an unreadable history.
                let events = match read_run_events(&st, &tenant_id, &log_path, rid).await {
                    Ok(e) => e,
                    Err(e) => {
                        return api_error(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "LEDGER_READ_ERROR",
                            &e,
                            "Retry later or contact the operator.",
                            None,
                        )
                        .into_response();
                    }
                };
                if events.is_empty() {
                    return (
                        StatusCode::NOT_FOUND,
                        Json(json!({
                            "ok": false,
                            "error": "run_not_found",
                            "message": "No events for run_id in tenant ledger.",
                            "run_id": rid,
                        })),
                    )
                        .into_response();
                }
            }
            Json(json!({ "ok": true, "message": "chain valid" })).into_response()
        }
        Err((code, e)) => Json(json!({
            "ok": false,
            "error": code,
            "message": e,
        }))
        .into_response(),
    }
}
