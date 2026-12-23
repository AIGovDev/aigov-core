//! Commit-time enforcement of hybrid-signed authorizations on the PostgreSQL ledger (Phase 4).
//!
//! Three steps, each fail closed:
//! 1. `record_approval`: a human approval is verified against the trust root and recorded as a `human_approved` ledger event whose
//!    id is the approval id. The existing single-use gate in `pg_ledger::append` then has something to consume.
//! 2. `record_revocation`: a revocation is verified and stored in the append-only `authorization_revocations` table.
//! 3. `append_authorized`: an authorization is verified (signature, tenant scope, binding, expiry, revocation, linked approval) and the
//!    event it allows is appended with the approval consumed in the same transaction. A second use of the approval fails at the database
//!    with `ApprovalConsumed`, so a replay, or a second authorization for one approval, writes nothing.
//!
//! Revocations are read before the append, not under the ledger head lock. A revocation that commits in the window between that read and
//! the append is not seen by that append. This window is stated, not closed; closing it needs the revocation read inside the append transaction.

use crate::authorization_hybrid::{
    revoked_ids, verify_authorization, Action, KnownState, Signed, Times,
};
use crate::crypto_trust::TrustStore;
use crate::db::DbPool;
use crate::pg_ledger::{append_stamped, AppendError, Pins, Request};
use chrono::{DateTime, Utc};
use serde_json::json;
use std::collections::HashSet;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// The artifact did not verify. The reason is the verifier's, for example `authorization_expired` or `tenant_mismatch`.
    Invalid(String),
    /// The approval this authorization names is not recorded for the tenant.
    ApprovalNotRecorded,
    /// The approval was already consumed: a replay, or a second authorization for the same approval. Nothing was written.
    Replayed,
    /// The database did not confirm the write. Nothing was recorded.
    Store(String),
}

/// Record a verified human approval as the ledger event its authorization will consume. Idempotent per approval id: a second record
/// of the same approval is a duplicate event and is reported as such.
pub async fn record_approval(
    pool: &DbPool,
    tenant: &str,
    approval: &Signed,
    trust: &TrustStore,
    times: Times,
    action: &Action<'_>,
) -> Result<String, String> {
    crate::authorization_hybrid::verify_approval(
        approval,
        trust,
        times.now,
        times.key_time,
        action,
    )?;
    let approval_id = approval.payload["approval_id"]
        .as_str()
        .ok_or("approval has no id")?
        .to_string();
    let event = json!({
        "event_id": approval_id,
        "event_type": "human_approved",
        "ts_utc": times.now.to_rfc3339(),
        "actor": approval.payload["approver_id"],
        "system": "aigov-core",
        "run_id": action.tenant,
        "payload": {"approval": approval.payload, "envelope": approval.envelope},
    });
    let json = event.to_string();
    append_stamped(
        pool,
        Request {
            tenant,
            run_id: action.tenant,
            event_id: &approval_id,
            event_type: "human_approved",
            event_json: &json,
            consumes_approval: None,
            request_digest: "approval",
            principal_id: "human-approval",
        },
        Pins::default(),
        |_| Ok(()),
        |_| Ok(json.clone()),
        None::<fn(&str, DateTime<Utc>) -> Result<crate::pg_ledger::Signed, String>>,
    )
    .await
    .map(|a| a.record_hash)
    .map_err(|e| format!("approval not recorded: {e:?}"))
}

/// Verify and store a revocation for a tenant. The revocation must be effective, or not yet effective, under the verifier's times and
/// must name this tenant; an artifact the verifier refuses is not stored.
pub async fn record_revocation(
    pool: &DbPool,
    tenant: &str,
    revocation: &Signed,
    trust: &TrustStore,
    times: Times,
) -> Result<(), String> {
    revoked_ids(revocation, trust, times.now, times.key_time, tenant)?;
    let id = revocation.payload["revocation_id"]
        .as_str()
        .ok_or("revocation has no id")?
        .to_string();
    let json = json!({"envelope": revocation.envelope, "payload": revocation.payload}).to_string();
    sqlx::query("INSERT INTO authorization_revocations (tenant_id, revocation_id, revocation_json) VALUES ($1, $2, $3)")
        .bind(tenant)
        .bind(&id)
        .bind(&json)
        .execute(pool)
        .await
        .map(|_| ())
        .map_err(|e| e.to_string())
}

/// The authorization ids revoked for a tenant as of the verifier's times. Each stored revocation is verified again before it counts.
pub async fn load_revoked(
    pool: &DbPool,
    tenant: &str,
    trust: &TrustStore,
    times: Times,
) -> Result<HashSet<String>, String> {
    let rows: Vec<(String,)> = sqlx::query_as("SELECT revocation_json FROM authorization_revocations WHERE tenant_id = $1 ORDER BY revocation_id")
        .bind(tenant)
        .fetch_all(pool)
        .await
        .map_err(|e| e.to_string())?;
    let mut out = HashSet::new();
    for (json,) in rows {
        let v: serde_json::Value = serde_json::from_str(&json).map_err(|e| e.to_string())?;
        let s = Signed {
            envelope: v["envelope"].clone(),
            payload: v["payload"].clone(),
        };
        out.extend(revoked_ids(&s, trust, times.now, times.key_time, tenant)?);
    }
    Ok(out)
}

/// The event to append and the call it is for, with the trust root and the verifier's times.
pub struct Commit<'a> {
    pub tenant: &'a str,
    pub event_id: &'a str,
    pub event_type: &'a str,
    pub event_json: &'a str,
    pub action: Action<'a>,
    pub trust: &'a TrustStore,
    pub times: Times,
}

/// The artifacts presented for the call.
pub struct Presented<'a> {
    pub authorization: &'a Signed,
    pub approval: &'a Signed,
}

/// Verify an authorization for a call and append the event it allows, consuming the approval in the same transaction.
pub async fn append_authorized(
    pool: &DbPool,
    c: &Commit<'_>,
    p: &Presented<'_>,
) -> Result<String, Refusal> {
    let revoked = load_revoked(pool, c.tenant, c.trust, c.times)
        .await
        .map_err(Refusal::Invalid)?;
    let state = KnownState {
        revoked,
        consumed: HashSet::new(),
    };
    verify_authorization(
        p.authorization,
        p.approval,
        c.trust,
        c.times,
        &c.action,
        &state,
    )
    .map_err(Refusal::Invalid)?;
    let approval_id = p.approval.payload["approval_id"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    let result = append_stamped(
        pool,
        Request {
            tenant: c.tenant,
            run_id: c.action.tenant,
            event_id: c.event_id,
            event_type: c.event_type,
            event_json: c.event_json,
            consumes_approval: Some(&approval_id),
            request_digest: "authorization",
            principal_id: "authorized-executor",
        },
        Pins::default(),
        |_| Ok(()),
        |_| Ok(c.event_json.to_string()),
        None::<fn(&str, DateTime<Utc>) -> Result<crate::pg_ledger::Signed, String>>,
    )
    .await;
    match result {
        Ok(appended) => Ok(appended.record_hash),
        Err(AppendError::ApprovalConsumed) => Err(Refusal::Replayed),
        Err(AppendError::ApprovalNotFound) => Err(Refusal::ApprovalNotRecorded),
        Err(e) => Err(Refusal::Store(format!("{e:?}"))),
    }
}
