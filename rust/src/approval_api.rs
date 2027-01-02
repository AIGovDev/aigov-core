//! The versioned approval-authority HTTP surface (`/v1`, W4). Authoritative: every decision is made here, from the trust files, the
//! identity gateway trust and the PostgreSQL ledger. Nothing is decided by the caller's copy of any state.
//!
//! Endpoints (all behind the tenant API-key gate; the tenant comes from the credential, never from the body):
//! - POST `/v1/approvals`: records a verified human approval (approver principal; identity assertion; signed approval).
//! - GET  `/v1/approvals/{approval_id}`: the approval's state (recorded, revoked, consumed, expiry).
//! - POST `/v1/authorizations`: issues an execution authorization for a recorded approval (agent principal). Issuance consumes nothing.
//! - POST `/v1/approval-revocations`: revokes an approval for its approver (approver principal; identity assertion bound to the id).
//! - GET  `/v1/evidence-records/{run_id}`: the run's records with their hashes, in ledger order.
//!
//! Fail closed: without a configured authority (see [`ApprovalAuthority::from_env`]) every endpoint refuses with 503. There is no
//! Served under `/v1` only. The contract's unversioned aliases are withdrawn (contract section 6): the Compliance Engine is the only consumer
//! and calls the `/v1` paths at its pinned revision.
//!
//! Serialisation: approval registration and revocation take the tenant's ledger head lock through `pg_authorization`; an authorization is
//! judged at the database time read under that lock at commit (`/evidence`, W5). Issuance itself writes nothing to the ledger.

use crate::aigov_api::{resolve_tenant, AppState};
use crate::authorization_hybrid::{
    args_binding, build_authorization, verify_approval, verify_authorization, Action, AuthorizationFields,
    KnownState, Signed, Times,
};
use crate::authorization_keys::AuthorizationKeys;
use crate::identity_assertion::{self as ia, GatewayTrust};
use crate::pg_authorization::{self, Commit, Presented, Refusal};
use crate::pg_ledger::CheckInput;
use crate::principals::{request_principal, Principal, Role};
use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use chrono::{DateTime, Duration, Utc};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

/// The tool every approval and authorization in this surface is bound to.
pub const TOOL: &str = "model_promoted";
/// The tool named in an approval-revocation identity assertion. Must equal the Compliance Engine's `REVOCATION_TOOL`.
pub const REVOCATION_TOOL: &str = "approval_revocation";
const TTL_ENV: &str = "AIGOV_AUTHORIZATION_TTL_SECONDS";
const DEFAULT_TTL_SECONDS: i64 = 300;

/// The configured authority: the authorization keys (with the trust file) and the identity-gateway trust. Both must load.
pub struct ApprovalAuthority {
    pub keys: AuthorizationKeys,
    pub gateway: GatewayTrust,
    pub ttl_seconds: i64,
    /// Human bindings: a verified human (issuer, subject, tenant) maps to the registered approver principal they act as.
    /// The transport credential is one per tenant; the human is identified by the gateway's assertion, never by the credential.
    pub bindings: Vec<HumanBinding>,
}

/// One registered human: the identity-gateway issuer and subject, for one tenant, and the approver principal they act as.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HumanBinding {
    pub issuer: String,
    pub subject: String,
    pub tenant: String,
    pub principal_id: String,
}

const BINDINGS_ENV: &str = "AIGOV_HUMAN_BINDINGS_JSON";

/// Parses the binding list: a JSON array of {issuer, subject, tenant, principal}. Duplicates are refused.
pub fn parse_bindings(text: &str) -> Result<Vec<HumanBinding>, String> {
    let v: Value = serde_json::from_str(text).map_err(|e| format!("{BINDINGS_ENV}: {e}"))?;
    let arr = v.as_array().ok_or_else(|| format!("{BINDINGS_ENV} must be a JSON array"))?;
    let mut out: Vec<HumanBinding> = Vec::new();
    for e in arr {
        let field = |k: &str| {
            e.get(k).and_then(Value::as_str).filter(|s| !s.is_empty()).map(str::to_string).ok_or_else(|| format!("{BINDINGS_ENV}: {k} missing"))
        };
        let b = HumanBinding { issuer: field("issuer")?, subject: field("subject")?, tenant: field("tenant")?, principal_id: field("principal")? };
        if out.iter().any(|o| o.issuer == b.issuer && o.subject == b.subject && o.tenant == b.tenant) {
            return Err(format!("{BINDINGS_ENV}: duplicate binding for {}/{} in {}", b.issuer, b.subject, b.tenant));
        }
        out.push(b);
    }
    Ok(out)
}

impl ApprovalAuthority {
    /// The approver principal a verified human acts as in this tenant. `None` when the human is not registered there.
    pub fn principal_for(&self, issuer: &str, subject: &str, tenant: &str) -> Option<&str> {
        self.bindings.iter().find(|b| b.issuer == issuer && b.subject == subject && b.tenant == tenant).map(|b| b.principal_id.as_str())
    }
}

fn env_nonempty(name: &str) -> Option<String> {
    std::env::var(name).ok().map(|v| v.trim().to_string()).filter(|v| !v.is_empty())
}

/// The checkpoint seeds, if a checkpoint seed file is configured. Only read here, to refuse a shared key; the checkpoint runtime
/// validates the file itself.
fn checkpoint_seeds() -> Vec<[u8; 32]> {
    let Some(path) = env_nonempty("AIGOV_CHECKPOINT_SEED_FILE") else { return Vec::new() };
    let Ok(text) = std::fs::read_to_string(path) else { return Vec::new() };
    text.lines()
        .take(2)
        .filter_map(|l| hex::decode(l.trim()).ok())
        .filter_map(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
        .collect()
}

impl ApprovalAuthority {
    /// `Ok(None)` when no authorization key is configured (the endpoints then refuse). Set but inconsistent is an error. `installed` is
    /// the authorization and identity-gateway trust that the anchored manifest installed at startup, if one was configured.
    pub fn from_env(now: DateTime<Utc>, installed: Option<(crate::crypto_trust::TrustStore, GatewayTrust)>) -> Result<Option<Self>, String> {
        let (trust, gateway) = match installed {
            Some((t, g)) => (Some(t), g),
            None => (None, GatewayTrust::default()),
        };
        let Some(keys) = AuthorizationKeys::from_env(now, &checkpoint_seeds(), trust)? else { return Ok(None) };
        // The identity-gateway trust comes only from the manifest. Its file is retired, and startup refuses it.
        let ttl_seconds = match env_nonempty(TTL_ENV) {
            None => DEFAULT_TTL_SECONDS,
            Some(v) => v.parse::<i64>().ok().filter(|t| (1..=ia::MAX_TTL_SECONDS).contains(t)).ok_or_else(|| format!("{TTL_ENV} must be 1 to {}", ia::MAX_TTL_SECONDS))?,
        };
        let bindings = parse_bindings(&env_nonempty(BINDINGS_ENV).ok_or_else(|| format!("the approval authority needs {BINDINGS_ENV}"))?)?;
        Ok(Some(Self { keys, gateway, ttl_seconds, bindings }))
    }
}

fn refuse(status: StatusCode, code: &str, message: &str) -> Response {
    (status, Json(json!({"ok": false, "error": {"code": code, "message": message}}))).into_response()
}

/// The run an approval is granted for: the `run_id` of the promotion it binds (contract section 3.2). The approver's signature covers
/// the promotion payload through the argument hash, so this run is authenticated by the approval itself.
pub fn granted_run(promotion: &Value) -> Option<&str> {
    promotion.get("run_id").and_then(Value::as_str).filter(|r| !r.is_empty())
}

/// The run binding of an authorization (contract section 3.2): the run requested must be the run the approval was granted for. An
/// approval that names no run, or a different one, authorizes nothing. Returns the refusal message, or `None` when the runs agree.
pub fn run_binding_refusal(promotion: &Value, requested_run: &str) -> Option<&'static str> {
    match granted_run(promotion) {
        Some(granted) if granted == requested_run => None,
        Some(_) => Some("The authorization names another run than the one the approval was granted for."),
        None => Some("The approval was not granted for a run: its promotion payload names no run_id."),
    }
}

/// The stable code for an approval the verifier refused. A single-algorithm envelope, or a profile other than the hybrid profile, is a
/// downgrade and is refused as `DOWNGRADE_REFUSED` (contract section 3.1). Every other refusal is `APPROVAL_INVALID`.
pub fn approval_refusal_code(message: &str) -> &'static str {
    const DOWNGRADE_REASONS: [&str; 3] = ["profile_not_allowed", "unknown_profile", "signature_missing"];
    if DOWNGRADE_REASONS.iter().any(|r| message.contains(r)) {
        "DOWNGRADE_REFUSED"
    } else {
        "APPROVAL_INVALID"
    }
}

fn unavailable() -> Response {
    refuse(StatusCode::SERVICE_UNAVAILABLE, "APPROVAL_AUTHORITY_UNAVAILABLE", "The approval authority is not configured on this AIGov Core.")
}

fn iso(t: DateTime<Utc>) -> String {
    t.format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

/// The database clock, read once per request. Time-based decisions on reads use it; registration and revocation use the clock read
/// under the head lock.
async fn db_now(pool: &crate::db::DbPool) -> Result<DateTime<Utc>, Response> {
    sqlx::query_as::<_, (DateTime<Utc>,)>("SELECT clock_timestamp()")
        .fetch_one(pool)
        .await
        .map(|r| r.0)
        .map_err(|_| refuse(StatusCode::SERVICE_UNAVAILABLE, "CORE_STORE_UNAVAILABLE", "The ledger database could not be read. Nothing was decided."))
}

/// The authenticated tenant and principal. A request without a principal, or whose principal belongs to another tenant, is refused.
async fn caller(st: &AppState, headers: &HeaderMap, extensions: &axum::http::Extensions) -> Result<(String, Principal), Response> {
    let tenant = resolve_tenant(st, headers, extensions).await.map_err(|(s, j)| (s, j).into_response())?;
    let principal = request_principal(headers, extensions)
        .ok_or_else(|| refuse(StatusCode::UNAUTHORIZED, "AUTH_REQUIRED", "A principal credential is required."))?;
    if principal.tenant != tenant {
        return Err(refuse(StatusCode::FORBIDDEN, "PRINCIPAL_TENANT_MISMATCH", "The principal does not belong to this tenant."));
    }
    Ok((tenant, principal))
}

fn require_role(principal: &Principal, role: Role) -> Result<(), Response> {
    if principal.role == role {
        Ok(())
    } else {
        Err(refuse(StatusCode::FORBIDDEN, "ROLE_REQUIRED", "This operation requires a different principal role."))
    }
}

/// The signed approval `{envelope, payload}` from its stored ledger event, with the stored record hash.
async fn recorded_approval(pool: &crate::db::DbPool, tenant: &str, approval_id: &str) -> Result<Option<(Signed, String)>, Response> {
    let row: Option<(String, String)> = sqlx::query_as(
        "SELECT event_json, record_hash FROM ledger_events WHERE tenant_id = $1 AND event_id = $2 AND event_type = 'human_approved'",
    )
    .bind(tenant)
    .bind(approval_id)
    .fetch_optional(pool)
    .await
    .map_err(|_| refuse(StatusCode::SERVICE_UNAVAILABLE, "CORE_STORE_UNAVAILABLE", "The ledger database could not be read. Nothing was decided."))?;
    let Some((json, hash)) = row else { return Ok(None) };
    let event: Value = serde_json::from_str(&json).map_err(|_| refuse(StatusCode::INTERNAL_SERVER_ERROR, "LEDGER_RECORD_INVALID", "A recorded approval is not readable."))?;
    let stored = Signed { envelope: event["payload"]["envelope"].clone(), payload: event["payload"]["approval"].clone() };
    Ok(Some((stored, hash)))
}

/// The approval ids revoked for the tenant at `now`, each stored revocation verified again.
async fn revoked_approvals(pool: &crate::db::DbPool, auth: &ApprovalAuthority, tenant: &str, now: DateTime<Utc>) -> Result<std::collections::HashSet<String>, Response> {
    let rows: Vec<(String,)> = sqlx::query_as("SELECT revocation_json FROM approval_revocations WHERE tenant_id = $1 ORDER BY revocation_id")
        .bind(tenant)
        .fetch_all(pool)
        .await
        .map_err(|_| refuse(StatusCode::SERVICE_UNAVAILABLE, "CORE_STORE_UNAVAILABLE", "The ledger database could not be read. Nothing was decided."))?;
    let mut out = std::collections::HashSet::new();
    for (json,) in rows {
        let v: Value = serde_json::from_str(&json).map_err(|_| refuse(StatusCode::INTERNAL_SERVER_ERROR, "LEDGER_RECORD_INVALID", "A stored revocation is not readable."))?;
        let s = Signed { envelope: v["envelope"].clone(), payload: v["payload"].clone() };
        let ids = crate::authorization_hybrid::approval_revoked_ids(&s, auth.keys.trust(), now, now, tenant)
            .map_err(|_| refuse(StatusCode::INTERNAL_SERVER_ERROR, "LEDGER_RECORD_INVALID", "A stored revocation does not verify."))?;
        out.extend(ids);
    }
    Ok(out)
}

async fn is_consumed(pool: &crate::db::DbPool, tenant: &str, approval_id: &str) -> Result<bool, Response> {
    let row: Option<(i64,)> = sqlx::query_as("SELECT consumed_by_seq FROM approval_consumptions WHERE tenant_id = $1 AND approval_event_id = $2")
        .bind(tenant)
        .bind(approval_id)
        .fetch_optional(pool)
        .await
        .map_err(|_| refuse(StatusCode::SERVICE_UNAVAILABLE, "CORE_STORE_UNAVAILABLE", "The ledger database could not be read. Nothing was decided."))?;
    Ok(row.is_some())
}

/// Revocation binding: SHA-256 of the canonical JSON `{"approval_id": id}`. Matches the Compliance Engine's `revocation_binding`.
pub fn revocation_binding(approval_id: &str) -> String {
    hex::encode(Sha256::digest(crate::canonical_json::canonical_json_bytes(&json!({"approval_id": approval_id}))))
}

// ------------------------------------------------------------------ POST /v1/approvals

async fn register_approval(State(st): State<AppState>, headers: HeaderMap, extensions: axum::http::Extensions, Json(body): Json<Value>) -> Response {
    let Some(auth) = st.approval_authority.clone() else { return unavailable() };
    let (tenant, principal) = match caller(&st, &headers, &extensions).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    if let Err(r) = require_role(&principal, Role::Approver) {
        return r;
    }
    let Some(promotion) = body.get("promotion_payload").filter(|v| v.is_object()) else {
        return refuse(StatusCode::BAD_REQUEST, "MALFORMED", "promotion_payload must be an object.");
    };
    if granted_run(promotion).is_none() {
        return refuse(StatusCode::BAD_REQUEST, "MALFORMED", "promotion_payload.run_id is required: an approval is granted for one run.");
    }
    let (Some(envelope), Some(payload)) = (body["approval"]["envelope"].as_object(), body["approval"]["payload"].as_object()) else {
        return refuse(StatusCode::BAD_REQUEST, "MALFORMED", "approval must be a signed {envelope, payload} object.");
    };
    let approval = Signed { envelope: Value::Object(envelope.clone()), payload: Value::Object(payload.clone()) };
    let args = match args_binding(promotion) {
        Ok(a) => a,
        Err(e) => return refuse(StatusCode::BAD_REQUEST, "MALFORMED", &e),
    };
    let now = match db_now(&st.pool).await {
        Ok(n) => n,
        Err(r) => return r,
    };
    let assertion = match ia::verify(&body["identity_assertion"], &auth.gateway, now, &ia::Expect { tenant: &tenant, tool: TOOL, args_binding_hash: &args }) {
        Ok(v) => v,
        Err(ia::Refusal(reason)) => return refuse(StatusCode::UNAUTHORIZED, "IDENTITY_INVALID", &format!("identity assertion refused: {}", reason.as_str())),
    };
    // The human who authenticated must be the principal's identity, and the approval must name that principal as its approver.
    // The human, as attested by the gateway, must be registered in this tenant, and the approval must name that human's principal.
    let Some(human_principal) = auth.principal_for(&assertion.issuer, &assertion.subject, &tenant) else {
        return refuse(StatusCode::FORBIDDEN, "HUMAN_NOT_REGISTERED", "The verified human is not registered as an approver of this tenant.");
    };
    if approval.payload["approver_id"].as_str() != Some(human_principal) {
        return refuse(StatusCode::FORBIDDEN, "PRINCIPAL_MISMATCH", "The approval does not name the principal of the verified human.");
    }
    // The signed policy's approver allowlist applies to the lifecycle, as it applied to the generic path before Decision B. The verified
    // human's approver principal must be on it (case-insensitive). With no covering policy, approvals are refused.
    match st.policy_store.approver_allowlist(&tenant) {
        Ok(Some(list)) if !list.iter().any(|a| a == &human_principal.to_lowercase()) => {
            return refuse(StatusCode::FORBIDDEN, "APPROVER_NOT_ALLOWLISTED", "The verified human is not on this policy's approver allowlist.");
        }
        Ok(_) => {}
        Err(_) => return refuse(StatusCode::FORBIDDEN, "POLICY_NOT_IN_FORCE", "No policy covers this tenant; approvals are refused."),
    }
    let Some(approval_id) = approval.payload["approval_id"].as_str().map(str::to_string) else {
        return refuse(StatusCode::BAD_REQUEST, "MALFORMED", "the approval has no approval_id.");
    };

    // Idempotent registration: the same approval again is a replay; a different approval under the same id is a conflict.
    if let Ok(Some((stored, hash))) = recorded_approval(&st.pool, &tenant, &approval_id).await {
        if stored.payload == approval.payload && stored.envelope == approval.envelope {
            return (StatusCode::OK, Json(json!({"ok": true, "approval_id": approval_id, "record_hash": hash, "recorded": false}))).into_response();
        }
        return refuse(StatusCode::CONFLICT, "APPROVAL_ID_CONFLICT", "A different approval is already recorded under this id.");
    }

    let action = Action { tenant: &tenant, tool_name: TOOL, args_binding_hash: &args, executor_audience: "" };
    match pg_authorization::record_approval(&st.pool, &tenant, &approval, auth.keys.trust(), Times { now, key_time: now }, &action).await {
        Ok(hash) => (StatusCode::OK, Json(json!({"ok": true, "approval_id": approval_id, "record_hash": hash, "recorded": true}))).into_response(),
        Err(msg) if msg.contains("Duplicate") => {
            // Lost a race with an identical registration: confirm it is the same approval.
            match recorded_approval(&st.pool, &tenant, &approval_id).await {
                Ok(Some((stored, hash))) if stored.payload == approval.payload && stored.envelope == approval.envelope => {
                    (StatusCode::OK, Json(json!({"ok": true, "approval_id": approval_id, "record_hash": hash, "recorded": false}))).into_response()
                }
                _ => refuse(StatusCode::CONFLICT, "APPROVAL_ID_CONFLICT", "A different approval is already recorded under this id."),
            }
        }
        Err(msg) if msg.contains("DurabilityUnverified(") => refuse(StatusCode::SERVICE_UNAVAILABLE, "DURABILITY_UNVERIFIED", &format!("{msg} Nothing was recorded.")),
        Err(msg) if msg.contains("DurabilityNotConfirmed(") => refuse(StatusCode::SERVICE_UNAVAILABLE, "DURABILITY_NOT_CONFIRMED", &msg),
        Err(msg) if msg.contains("Store(") => refuse(StatusCode::SERVICE_UNAVAILABLE, "CORE_STORE_UNAVAILABLE", "The approval was not recorded. Retry."),
        Err(msg) => refuse(StatusCode::UNPROCESSABLE_ENTITY, approval_refusal_code(&msg), &msg),
    }
}

// ------------------------------------------------------------------ GET /v1/approvals/{approval_id}

async fn get_approval(State(st): State<AppState>, headers: HeaderMap, extensions: axum::http::Extensions, Path(approval_id): Path<String>) -> Response {
    let Some(auth) = st.approval_authority.clone() else { return unavailable() };
    let (tenant, _principal) = match caller(&st, &headers, &extensions).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let now = match db_now(&st.pool).await {
        Ok(n) => n,
        Err(r) => return r,
    };
    let (approval, hash) = match recorded_approval(&st.pool, &tenant, &approval_id).await {
        Ok(Some(v)) => v,
        Ok(None) => return refuse(StatusCode::NOT_FOUND, "APPROVAL_NOT_FOUND", "No approval with that id is recorded for this tenant."),
        Err(r) => return r,
    };
    let revoked = match revoked_approvals(&st.pool, &auth, &tenant, now).await {
        Ok(s) => s.contains(&approval_id),
        Err(r) => return r,
    };
    let consumed = match is_consumed(&st.pool, &tenant, &approval_id).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    (StatusCode::OK, Json(json!({
        "ok": true,
        "approval_id": approval_id,
        "tenant": tenant,
        "recorded": true,
        "revoked": revoked,
        "consumed": consumed,
        "expires_at_utc": approval.payload["expires_at_utc"],
        "record_hash": hash,
    })))
        .into_response()
}

// ------------------------------------------------------------------ POST /v1/authorizations

/// Signs an execution authorization. In the fault-injection build only, `AIGOV_TEST_FAIL_SIGN` makes this step fail, so that the
/// SIGNING_UNAVAILABLE refusal can be tested without changing a key: `1` fails every call, `once` fails the first call only. The variable
/// is honoured only when `AIGOV_TEST_FAULT_INJECTION=1` is also set, and a release build refuses to start while it is set. A release build
/// never reads it.
#[cfg(feature = "fault-injection")]
fn sign_execution_authorization(
    keys: &AuthorizationKeys,
    payload: &Value,
    now: DateTime<Utc>,
) -> Result<crate::authorization_hybrid::Signed, String> {
    use std::sync::atomic::{AtomicBool, Ordering};
    static FIRST_CALL_TAKEN: AtomicBool = AtomicBool::new(false);
    if std::env::var("AIGOV_TEST_FAULT_INJECTION").as_deref() == Ok("1") {
        match std::env::var("AIGOV_TEST_FAIL_SIGN").as_deref() {
            Ok("1") => return Err("injected signing failure (AIGOV_TEST_FAIL_SIGN=1)".to_string()),
            Ok("once") if !FIRST_CALL_TAKEN.swap(true, Ordering::SeqCst) => {
                return Err("injected signing failure (AIGOV_TEST_FAIL_SIGN=once)".to_string());
            }
            _ => {}
        }
    }
    keys.sign("execution_authorization", payload, &iso(now), now)
}

#[cfg(not(feature = "fault-injection"))]
fn sign_execution_authorization(
    keys: &AuthorizationKeys,
    payload: &Value,
    now: DateTime<Utc>,
) -> Result<crate::authorization_hybrid::Signed, String> {
    keys.sign("execution_authorization", payload, &iso(now), now)
}

async fn issue_authorization(State(st): State<AppState>, headers: HeaderMap, extensions: axum::http::Extensions, Json(body): Json<Value>) -> Response {
    let Some(auth) = st.approval_authority.clone() else { return unavailable() };
    let (tenant, principal) = match caller(&st, &headers, &extensions).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    if let Err(r) = require_role(&principal, Role::Agent) {
        return r;
    }
    let (Some(promotion), Some(approval_id), Some(run_id), Some(audience)) = (
        body.get("promotion_payload").filter(|v| v.is_object()),
        body["approval_id"].as_str(),
        body["run_id"].as_str().filter(|s| !s.is_empty()),
        body["executor_audience"].as_str().filter(|s| !s.is_empty()),
    ) else {
        return refuse(StatusCode::BAD_REQUEST, "MALFORMED", "promotion_payload, approval_id, run_id and executor_audience are required.");
    };
    let args = match args_binding(promotion) {
        Ok(a) => a,
        Err(e) => return refuse(StatusCode::BAD_REQUEST, "MALFORMED", &e),
    };
    // Run binding (contract section 3.2): the run requested is the run the approval was granted for, before anything else is decided.
    if let Some(msg) = run_binding_refusal(promotion, run_id) {
        return refuse(StatusCode::FORBIDDEN, "BINDING_MISMATCH", msg);
    }
    let now = match db_now(&st.pool).await {
        Ok(n) => n,
        Err(r) => return r,
    };
    let (approval, _hash) = match recorded_approval(&st.pool, &tenant, approval_id).await {
        Ok(Some(v)) => v,
        Ok(None) => return refuse(StatusCode::NOT_FOUND, "APPROVAL_NOT_RECORDED", "No approval with that id is recorded for this tenant."),
        Err(r) => return r,
    };
    // A historical approval (no hybrid envelope) is read-only and cannot authorize an operation (4.10).
    if !is_hybrid_approval(&approval.envelope) {
        return refuse(StatusCode::FORBIDDEN, "APPROVAL_LEGACY_REFUSED", "This approval was recorded before the hybrid contract. It is read-only and cannot authorize an operation.");
    }
    match revoked_approvals(&st.pool, &auth, &tenant, now).await {
        Ok(s) if s.contains(approval_id) => return refuse(StatusCode::FORBIDDEN, "APPROVAL_REVOKED", "The approval is revoked."),
        Ok(_) => {}
        Err(r) => return r,
    }
    match is_consumed(&st.pool, &tenant, approval_id).await {
        Ok(true) => return refuse(StatusCode::CONFLICT, "APPROVAL_ALREADY_CONSUMED", "The approval has already authorized an operation."),
        Ok(false) => {}
        Err(r) => return r,
    }
    // The approval must verify now, for exactly this call. Anything else is refused before an authorization exists.
    let action = Action { tenant: &tenant, tool_name: TOOL, args_binding_hash: &args, executor_audience: audience };
    if let Err(msg) = verify_approval(&approval, auth.keys.trust(), now, now, &action) {
        let code = if msg.contains("approval_expired") || msg.contains("signature_expired") { "APPROVAL_EXPIRED" } else if msg.contains("argument_mismatch") || msg.contains("action_mismatch") { "BINDING_MISMATCH" } else { "APPROVAL_INVALID" };
        return refuse(StatusCode::FORBIDDEN, code, &msg);
    }
    let approval_expiry = match approval.payload["expires_at_utc"].as_str().and_then(|s| chrono::NaiveDateTime::parse_from_str(s, "%Y-%m-%dT%H:%M:%SZ").ok()) {
        Some(n) => n.and_utc(),
        None => return refuse(StatusCode::INTERNAL_SERVER_ERROR, "LEDGER_RECORD_INVALID", "A recorded approval has no expiry."),
    };
    let expires = std::cmp::min(now + Duration::seconds(auth.ttl_seconds), approval_expiry);
    let authorization_id = format!("auth_{}", uuid::Uuid::new_v4().simple());
    // The epoch is read from the quorum before signing (I3, I4). A node that cannot confirm its authority issues nothing.
    let fencing_epoch = match crate::fencing::epoch_for_issuance().await {
        Ok(e) => e,
        Err(m) => return refuse(StatusCode::SERVICE_UNAVAILABLE, "AUTHORITY_UNCONFIRMED", &m),
    };
    let payload = build_authorization(&AuthorizationFields {
        authorization_id: &authorization_id,
        tenant: &tenant,
        run_id,
        tool_name: TOOL,
        args_binding_hash: &args,
        executor_audience: audience,
        approval_id,
        issued_at_utc: &iso(now),
        expires_at_utc: &iso(expires),
        fencing_epoch,
    });
    let signed = match sign_execution_authorization(&auth.keys, &payload, now) {
        Ok(s) => s,
        Err(e) => return refuse(StatusCode::SERVICE_UNAVAILABLE, "SIGNING_UNAVAILABLE", &format!("The authorization could not be signed: {e}")),
    };
    // Self-check: the artifact must verify against the same trust, now, before it is returned.
    let self_state = KnownState { current_epoch: fencing_epoch, ..KnownState::default() };
    if let Err(e) = verify_authorization(&signed, &approval, auth.keys.trust(), Times { now, key_time: now }, &action, &self_state) {
        return refuse(StatusCode::INTERNAL_SERVER_ERROR, "SIGNING_UNAVAILABLE", &format!("The issued authorization did not verify: {e}"));
    }
    (StatusCode::OK, Json(json!({
        "ok": true,
        "authorization": {"envelope": signed.envelope, "payload": signed.payload},
        "approval_id": approval_id,
        "expires_at_utc": iso(expires),
    })))
        .into_response()
}

// ------------------------------------------------------------------ POST /v1/approval-revocations

/// An approval can authorize only if it carries a hybrid envelope recorded under the contract (4.7, 4.10). A historical approval, with no
/// envelope or another profile, is read-only.
pub fn is_hybrid_approval(envelope: &Value) -> bool {
    envelope.get("profile").and_then(Value::as_str) == Some("hybrid-v1")
}

/// The deterministic id of the revocation of one approval in one tenant (contract 3.4: a repeat is not a second write).
pub fn revocation_id_for(tenant: &str, approval_id: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"aigov.approval_revocation_id.v1\0");
    h.update(tenant.as_bytes());
    h.update(b"\0");
    h.update(approval_id.as_bytes());
    format!("rev_{}", hex::encode(h.finalize()))
}

async fn revoke_approval(State(st): State<AppState>, headers: HeaderMap, extensions: axum::http::Extensions, Json(body): Json<Value>) -> Response {
    let Some(auth) = st.approval_authority.clone() else { return unavailable() };
    let (tenant, principal) = match caller(&st, &headers, &extensions).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    if let Err(r) = require_role(&principal, Role::Approver) {
        return r;
    }
    let Some(approval_id) = body["approval_id"].as_str().filter(|s| !s.is_empty()).map(str::to_string) else {
        return refuse(StatusCode::BAD_REQUEST, "MALFORMED", "approval_id is required.");
    };
    // The reason is part of the revocation record (4.6): a string, bounded. Absent means the default.
    let reason = match body.get("reason") {
        None | Some(Value::Null) => "revoked".to_string(),
        Some(Value::String(r)) if r.len() <= crate::authorization_hybrid::MAX_REVOCATION_REASON_BYTES => r.clone(),
        Some(_) => return refuse(StatusCode::BAD_REQUEST, "MALFORMED", "reason must be a string of at most 256 bytes."),
    };
    let now = match db_now(&st.pool).await {
        Ok(n) => n,
        Err(r) => return r,
    };
    let binding = revocation_binding(&approval_id);
    let assertion = match ia::verify(&body["identity_assertion"], &auth.gateway, now, &ia::Expect { tenant: &tenant, tool: REVOCATION_TOOL, args_binding_hash: &binding }) {
        Ok(v) => v,
        Err(ia::Refusal(reason)) => return refuse(StatusCode::UNAUTHORIZED, "IDENTITY_INVALID", &format!("identity assertion refused: {}", reason.as_str())),
    };
    let (approval, _hash) = match recorded_approval(&st.pool, &tenant, &approval_id).await {
        Ok(Some(v)) => v,
        Ok(None) => return refuse(StatusCode::NOT_FOUND, "APPROVAL_NOT_FOUND", "No approval with that id is recorded for this tenant."),
        Err(r) => return r,
    };
    let Some(human_principal) = auth.principal_for(&assertion.issuer, &assertion.subject, &tenant) else {
        return refuse(StatusCode::FORBIDDEN, "HUMAN_NOT_REGISTERED", "The verified human is not registered as an approver of this tenant.");
    };
    if approval.payload["approver_id"].as_str() != Some(human_principal) {
        return refuse(StatusCode::FORBIDDEN, "PRINCIPAL_MISMATCH", "Only the recorded approver of this approval can revoke it.");
    }
    // One revocation per approval: its id derives from the tenant and the approval, so a repeat names the same row. The stored
    // insert is `ON CONFLICT DO NOTHING` under the tenant's head lock, so a repeat, even a concurrent one, writes nothing (3.4).
    let revocation_id = revocation_id_for(&tenant, &approval_id);
    let payload = crate::authorization_hybrid::build_approval_revocation_with_reason(&revocation_id, &tenant, &[approval_id.as_str()], &iso(now), &reason);
    let signed = match auth.keys.sign("approval_revocation", &payload, &iso(now), now) {
        Ok(s) => s,
        Err(e) => return refuse(StatusCode::SERVICE_UNAVAILABLE, "SIGNING_UNAVAILABLE", &format!("The revocation could not be signed: {e}")),
    };
    match pg_authorization::record_approval_revocation(&st.pool, &tenant, &signed, auth.keys.trust(), Times { now, key_time: now }).await {
        Ok(recorded) => (StatusCode::OK, Json(json!({"ok": true, "revoked": true, "approval_id": approval_id, "recorded": recorded}))).into_response(),
        Err(msg) if msg.contains("revocation_conflict") => refuse(StatusCode::CONFLICT, "REVOCATION_CONFLICT", "A different revocation is already recorded for this approval (4.6)."),
        Err(msg) if msg.contains("approval_consumed") => refuse(StatusCode::CONFLICT, "APPROVAL_CONSUMED", "A consumed approval is not revocable."),
        Err(msg) if msg.contains("approval_not_recorded") => refuse(StatusCode::NOT_FOUND, "APPROVAL_NOT_FOUND", "No approval with that id is recorded for this tenant."),
        Err(msg) => refuse(StatusCode::UNPROCESSABLE_ENTITY, "REVOCATION_INVALID", &msg),
    }
}

// ------------------------------------------------------------------ GET /v1/evidence-records/{run_id}

async fn get_evidence_records(State(st): State<AppState>, headers: HeaderMap, extensions: axum::http::Extensions, Path(run_id): Path<String>) -> Response {
    let (tenant, _principal) = match caller(&st, &headers, &extensions).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    // One snapshot: a single statement reads the run's rows in ledger order.
    let rows: Vec<(i64, String, String, String)> = match sqlx::query_as(
        "SELECT seq, record_hash, prev_hash, event_json FROM ledger_events WHERE tenant_id = $1 AND run_id = $2 ORDER BY seq",
    )
    .bind(&tenant)
    .bind(&run_id)
    .fetch_all(&st.pool)
    .await
    {
        Ok(r) => r,
        Err(_) => return refuse(StatusCode::SERVICE_UNAVAILABLE, "CORE_STORE_UNAVAILABLE", "The ledger database could not be read."),
    };
    if rows.is_empty() {
        return (StatusCode::NOT_FOUND, Json(json!({"ok": false, "code": "run_not_found", "error": {"code": "run_not_found", "message": "No records for this run."}}))).into_response();
    }
    let mut records = Vec::with_capacity(rows.len());
    let mut events = Vec::with_capacity(rows.len());
    for (seq, hash, prev, json) in rows {
        let event: crate::schema::EvidenceEvent = match serde_json::from_str(&json) {
            Ok(v) => v,
            Err(_) => return refuse(StatusCode::INTERNAL_SERVER_ERROR, "LEDGER_RECORD_INVALID", "A stored record is not readable."),
        };
        let raw: Value = serde_json::from_str(&json).unwrap_or(Value::Null);
        records.push(json!({"seq": seq, "record_hash": hash, "prev_hash": prev, "event": raw}));
        events.push(event);
    }
    // The same portable digest the other read endpoints publish, so the Compliance Engine can check the records it is given.
    let events_content_sha256 = crate::bundle::portable_evidence_digest_v1(&run_id, &events);
    (StatusCode::OK, Json(json!({
        "ok": true,
        "run_id": run_id,
        "records": records,
        "events_content_sha256": events_content_sha256,
        "checkpoint": Value::Null,
    })))
        .into_response()
}

/// The fields excluded from an operation's argument binding. Exactly these, and nothing else: the Python reference excludes the same five.
pub const EXCLUDED_FROM_BINDING: [&str; 5] = ["authorization", "approval", "authenticated_principal", "authenticated_identity", "authenticated_role"];

/// The argument binding of an operation: SHA-256 of the canonical JSON of its payload without [`EXCLUDED_FROM_BINDING`].
pub fn operation_binding(payload: &serde_json::Map<String, Value>) -> Result<String, String> {
    let mut body = payload.clone();
    for k in EXCLUDED_FROM_BINDING {
        body.remove(k);
    }
    args_binding(&Value::Object(body))
}

/// The consequential commit through `/evidence` (W5): `model_promoted`, or a `consequential_tool_call` naming its tool. It is the only
/// path that consumes an approval.
///
/// Enforced under the tenant's ledger head lock, in one transaction with the ledger append: the authorization verifies (hybrid
/// signature, tenant and key scope, exact tool and argument binding, run, executor audience, validity at the database time, revocation
/// of the authorization and of its approval), the approval is consumed exactly once, and the event is appended. `policy` is the ledger's
/// own policy check for the run, run under the same lock. Any refusal writes nothing.
///
/// The argument binding is the canonical operation payload without `authorization`, `approval` and the server-written
/// `authenticated_*` fields. The executor is the authenticated principal recorded on the event: its role must be `executor`, and its
/// identity must be the authorization's executor audience.
pub(crate) async fn promotion_authorized<P>(st: &AppState, tenant: &str, event: &crate::schema::EvidenceEvent, policy: P) -> Response
where
    P: FnOnce(&CheckInput<'_>) -> Result<(), String>,
{
    let Some(auth) = st.approval_authority.clone() else { return unavailable() };
    let payload = event.payload.as_object().cloned().unwrap_or_default();
    if payload.get("authenticated_role").and_then(Value::as_str) != Some("executor") {
        return refuse(StatusCode::FORBIDDEN, "ROLE_REQUIRED", "A consequential operation must be submitted by an executor principal.");
    }
    let executor = payload.get("authenticated_identity").and_then(Value::as_str).unwrap_or_default().to_string();
    let (Some(authorization), Some(approval)) = (payload.get("authorization"), payload.get("approval")) else {
        return refuse(StatusCode::FORBIDDEN, "HYBRID_AUTHORIZATION_REQUIRED", "A consequential operation must carry its hybrid authorization and approval.");
    };
    let signed = |v: &Value| -> Option<Signed> { Some(Signed { envelope: v.get("envelope")?.clone(), payload: v.get("payload")?.clone() }) };
    let (Some(authorization), Some(approval)) = (signed(authorization), signed(approval)) else {
        return refuse(StatusCode::BAD_REQUEST, "MALFORMED", "authorization and approval must be signed {envelope, payload} objects.");
    };
    if authorization.payload["run_id"].as_str() != Some(event.run_id.as_str()) {
        return refuse(StatusCode::FORBIDDEN, "AUTHORIZATION_INVALID", "The authorization names another run.");
    }
    if authorization.payload["executor_audience"].as_str() != Some(executor.as_str()) {
        return refuse(StatusCode::FORBIDDEN, "AUTHORIZATION_INVALID", "The authorization is for another executor.");
    }
    // The operation's tool: a promotion is always model_promoted; a consequential operation names its tool in its payload.
    let tool: String = if event.event_type == TOOL {
        TOOL.to_string()
    } else {
        match payload.get("tool_name").and_then(Value::as_str).filter(|s| !s.is_empty()) {
            Some(t) => t.to_string(),
            None => return refuse(StatusCode::BAD_REQUEST, "MALFORMED", "A consequential operation must name its tool_name."),
        }
    };
    let args = match operation_binding(&payload) {
        Ok(a) => a,
        Err(e) => return refuse(StatusCode::BAD_REQUEST, "MALFORMED", &e),
    };
    let now = match db_now(&st.pool).await {
        Ok(n) => n,
        Err(r) => return r,
    };
    if let Some(cp) = &st.checkpoint_runtime {
        if let Err(e) = cp.before_append(&st.pool, tenant).await {
            return refuse(StatusCode::SERVICE_UNAVAILABLE, "INDEPENDENT_ANCHOR_REQUIRED", &e);
        }
    }
    let event_json = serde_json::to_string(event).unwrap_or_default();
    let action = Action { tenant, tool_name: &tool, args_binding_hash: &args, executor_audience: &executor };
    let commit = Commit {
        tenant,
        run_id: &event.run_id,
        event_id: &event.event_id,
        event_type: &event.event_type,
        event_json: &event_json,
        action,
        trust: auth.keys.trust(),
        times: Times { now, key_time: now },
    };
    let presented = Presented { authorization: &authorization, approval: &approval };
    match pg_authorization::append_authorized_checked(&st.pool, &commit, &presented, policy).await {
        Ok(hash) => {
            if let Some(cp) = &st.checkpoint_runtime {
                if let Err(e) = cp.after_append(&st.pool, tenant).await {
                    eprintln!("checkpoint not recorded for tenant {tenant}: {e}");
                }
            }
            (StatusCode::OK, Json(json!({"ok": true, "record_hash": hash, "event_id": event.event_id, "authorized": true}))).into_response()
        }
        Err(Refusal::Replayed) => refuse(StatusCode::CONFLICT, "APPROVAL_CONSUMED", "The approval has already authorized an operation. Nothing was written."),
        Err(Refusal::ApprovalNotRecorded) => refuse(StatusCode::CONFLICT, "APPROVAL_NOT_RECORDED", "The approval is not recorded for this tenant. Nothing was written."),
        Err(Refusal::Duplicate) => refuse(StatusCode::CONFLICT, "DUPLICATE_EVENT_ID", "The event id is already recorded. Nothing was written."),
        Err(Refusal::AuthorityUnconfirmed(reason)) => refuse(StatusCode::SERVICE_UNAVAILABLE, "AUTHORITY_UNCONFIRMED", &reason),
        Err(Refusal::Durability(reason)) => refuse(StatusCode::SERVICE_UNAVAILABLE, "DURABILITY_UNVERIFIED", &format!("{reason} Nothing was recorded.")),
        Err(Refusal::DurabilityNotConfirmed(reason)) => refuse(StatusCode::SERVICE_UNAVAILABLE, "DURABILITY_NOT_CONFIRMED", &reason),
        Err(Refusal::Invalid(reason)) if reason.starts_with("policy_violation") => refuse(StatusCode::FORBIDDEN, "POLICY_VIOLATION", &reason),
        Err(Refusal::Invalid(reason)) => refuse(StatusCode::FORBIDDEN, "AUTHORIZATION_INVALID", &reason),
        Err(Refusal::Store(_)) => refuse(StatusCode::SERVICE_UNAVAILABLE, "CORE_STORE_UNAVAILABLE", "The operation was not recorded. Retry."),
    }
}

/// The `/v1` approval-authority routes. They sit behind the tenant API-key gate, like the other ledger routes.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/v1/approvals", post(register_approval))
        .route("/v1/approvals/{approval_id}", get(get_approval))
        .route("/v1/authorizations", post(issue_authorization))
        .route("/v1/approval-revocations", post(revoke_approval))
        .route("/v1/evidence-records/{run_id}", get(get_evidence_records))
        // The contract's unversioned paths (section 3, required for CE compatibility by contract section 6). Each alias serves the same
        // handler with the same checks as its /v1 path; none is a separate or weaker route.
        .route("/approvals", post(register_approval))
        .route("/approvals/{approval_id}", get(get_approval))
        .route("/authorizations", post(issue_authorization))
        .route("/approval-revocations", post(revoke_approval))
        .route("/evidence-records/{run_id}", get(get_evidence_records))
}

#[cfg(test)]
mod argument_binding_vector_tests {
    use super::*;

    const VECTORS: &str = include_str!("../../contracts/argument-binding/vectors.json");

    #[test]
    fn every_shared_argument_binding_vector_matches_the_python_reference() {
        let doc: Value = serde_json::from_str(VECTORS).unwrap();
        let excluded: Vec<&str> = doc["excluded_keys"].as_array().unwrap().iter().map(|v| v.as_str().unwrap()).collect();
        assert_eq!(excluded, EXCLUDED_FROM_BINDING.to_vec());
        for case in doc["cases"].as_array().unwrap() {
            let name = case["name"].as_str().unwrap();
            let payload = case["payload"].as_object().unwrap();
            match case["expect"]["result"].as_str().unwrap() {
                "refused" => {
                    assert!(operation_binding(payload).is_err(), "vector {name} must be refused");
                }
                "binding" => {
                    let canonical = String::from_utf8(crate::canonical_json::canonical_json_bytes(&Value::Object(
                        payload.iter().filter(|(k, _)| !EXCLUDED_FROM_BINDING.contains(&k.as_str())).map(|(k, v)| (k.clone(), v.clone())).collect(),
                    )))
                    .unwrap();
                    assert_eq!(canonical, case["expect"]["canonical"].as_str().unwrap(), "canonical text of {name}");
                    let digest = operation_binding(payload).unwrap();
                    assert_eq!(digest, case["expect"]["sha256"].as_str().unwrap(), "digest of {name}");
                }
                other => panic!("unknown expectation {other}"),
            }
        }
    }
}

#[cfg(test)]
mod refusal_code_tests {
    use super::approval_refusal_code;

    #[test]
    fn a_profile_or_signature_downgrade_is_refused_as_downgrade() {
        assert_eq!(approval_refusal_code("approval: profile_not_allowed"), "DOWNGRADE_REFUSED");
        assert_eq!(approval_refusal_code("approval: unknown_profile"), "DOWNGRADE_REFUSED");
        assert_eq!(approval_refusal_code("approval: signature_missing"), "DOWNGRADE_REFUSED");
    }

    #[test]
    fn other_refusals_stay_approval_invalid() {
        assert_eq!(approval_refusal_code("approval: tenant_mismatch"), "APPROVAL_INVALID");
        assert_eq!(approval_refusal_code("approval: ed25519_invalid"), "APPROVAL_INVALID");
        assert_eq!(approval_refusal_code("approval: payload_digest_mismatch"), "APPROVAL_INVALID");
    }
}

#[cfg(test)]
mod run_binding_tests {
    use super::{granted_run, run_binding_refusal};
    use serde_json::json;

    #[test]
    fn an_approval_is_granted_for_the_run_its_promotion_names() {
        let p = json!({"model_version_id": "mv-1", "run_id": "run-a"});
        assert_eq!(granted_run(&p), Some("run-a"));
        assert_eq!(run_binding_refusal(&p, "run-a"), None);
    }

    #[test]
    fn an_authorization_for_another_run_is_refused() {
        let p = json!({"model_version_id": "mv-1", "run_id": "run-a"});
        assert!(run_binding_refusal(&p, "run-b").is_some());
    }

    #[test]
    fn a_promotion_without_a_run_grants_nothing() {
        let none = json!({"model_version_id": "mv-1"});
        let empty = json!({"model_version_id": "mv-1", "run_id": ""});
        assert_eq!(granted_run(&none), None);
        assert_eq!(granted_run(&empty), None);
        assert!(run_binding_refusal(&none, "run-a").is_some());
        assert!(run_binding_refusal(&empty, "run-a").is_some());
    }
}

#[cfg(test)]
mod revocation_id_tests {
    use super::revocation_id_for;

    #[test]
    fn the_revocation_id_is_the_same_for_every_request_about_one_approval() {
        assert_eq!(revocation_id_for("t1", "appr-1"), revocation_id_for("t1", "appr-1"));
        assert_ne!(revocation_id_for("t1", "appr-1"), revocation_id_for("t1", "appr-2"));
        assert_ne!(revocation_id_for("t1", "appr-1"), revocation_id_for("t2", "appr-1"));
    }
}

#[cfg(test)]
mod historical_approval_tests {
    use super::is_hybrid_approval;
    use serde_json::json;

    #[test]
    fn only_a_hybrid_v1_envelope_can_authorize() {
        assert!(is_hybrid_approval(&json!({"profile": "hybrid-v1"})));
        assert!(!is_hybrid_approval(&serde_json::Value::Null), "a historical approval has no envelope");
        assert!(!is_hybrid_approval(&json!({})));
        assert!(!is_hybrid_approval(&json!({"profile": "ed25519-v1"})), "an Ed25519-only artifact is refused (4.7)");
    }
}
