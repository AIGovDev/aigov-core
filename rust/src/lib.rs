pub mod aigov_env;
pub mod aigov_environment;
pub mod approval_evidence;
pub mod approval_api;
pub mod authorization_keys;
pub mod audit_export_bundle;
pub mod audit_export_signing;
pub mod audit_export_verification;
pub mod audit_store;
pub mod authorization_hybrid;
pub mod bundle;
pub mod canonical_json;
pub mod checkpoint_migration;
pub mod checkpoint_runtime;
pub mod crypto_trust;
pub mod trust_manifest;
pub mod trust_anchor;
pub mod trust_manifest_startup;
pub mod decision_trace;
pub mod evidence_manifest;
pub mod execution_authorization;
pub mod hybrid_export_signing;
pub mod identity_assertion;
pub mod immutable_store;
pub mod key_registry;
pub mod ledger_anchor;
pub mod ledger_checkpoint;
pub mod ledger_storage;
pub mod oidc;
pub mod pg_authorization;
pub mod pg_checkpoints;
pub mod pg_ledger;
pub mod policy;
pub mod policy_anchor;
pub mod policy_config;
pub mod policy_engine;
pub mod policy_historical;
pub mod policy_signing;
pub mod policy_store;
pub mod policy_watermark;
pub mod principals;
pub mod projection;
pub mod registry_snapshot;
pub mod request_limits;
pub mod rfc3161;
pub mod schema;
pub mod state_head;
pub mod verify_chain;
pub mod witness;

pub mod aigov_api;
pub mod audit_export;
pub mod clock;
pub mod compliance_summary;
pub mod epistemic_readiness;
pub mod governance_graph;
pub mod ledger_migration;
pub mod ledger_view;
pub mod lineage_projection;
pub mod lineage_validation;
pub mod metering;
pub mod replay_engine;
pub mod replay_projection;
pub mod replay_validation;
pub mod trace_verification_plan;

pub mod ai_decision_audit;
pub mod ai_decision_integrity;

pub mod api_error;
pub mod audit_api_key;
pub mod auth;
pub mod contracts;
pub mod db;
pub mod enterprise_api;
pub mod fencing;
pub mod governance_mode;
pub mod governance_preview;
pub mod http_observability;
pub mod ops_log;
pub mod project;
pub mod rate_limit;
pub mod rbac;
pub mod runtime_diagnostics;
pub mod runtime_metrics;
pub mod trace_context;

pub mod api_usage;
pub mod tenant_api_keys;

pub use aigov_api::{build_app_state, build_router};

/// Start the audit HTTP server (bind address from `AIGOV_BIND`, default `127.0.0.1:8088`).
pub async fn run() -> Result<(), String> {
    let bind = std::env::var("AIGOV_BIND").unwrap_or_else(|_| "127.0.0.1:8088".to_string());
    let state = build_app_state().await?;
    let pool = state.pool.clone();
    let policy_store = state.policy_store.clone();
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind(&bind)
        .await
        .map_err(|e| format!("bind {bind}: {e}"))?;
    // The activation commits only once the listener is bound. If the commit fails, the process exits before
    // serving, and the anchor is not advanced by the failed activation.
    policy_store.commit_revisions(&pool).await?;
    // Fencing authority: acquired before serving. A node that cannot establish authority does not serve (see fencing.rs).
    crate::fencing::init_from_env().await?;
    // Report the address actually bound. With AIGOV_BIND ending in :0 the system chooses the port, and the caller reads it here.
    let actual = listener
        .local_addr()
        .map(|a| a.to_string())
        .unwrap_or_else(|_| bind.clone());
    eprintln!("aigov listening on http://{actual}");
    axum::serve(listener, app)
        .await
        .map_err(|e| format!("server error: {e}"))?;
    Ok(())
}
