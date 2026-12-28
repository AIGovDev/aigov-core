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
use crate::pg_ledger::{append_stamped, AppendError, AuthorizationGate, Pins, Request, Stored};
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
    /// The event id is already recorded. Nothing was written. An identical retry is answered with the stored record.
    Duplicate(Box<Stored>),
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

/// The linearization protocol for revocations and authorizations. Both take the tenant's head row (`ledger_heads FOR UPDATE`).
/// An authorization verifies and appends under that lock, reading the revocations of the tenant in the same transaction. A
/// revocation is written under the same lock. So a revocation that commits before an authorization takes the lock is seen by
/// it, and a revocation that waits for the lock is ordered after the authorization's commit. There is no window between the
/// check and the write: the head lock is held from the check through the commit.
async fn lock_head(tx: &mut sqlx::Transaction<'_, sqlx::Postgres>, tenant: &str) -> Result<(), String> {
    sqlx::query("INSERT INTO ledger_heads (tenant_id, seq, head_hash) VALUES ($1, 0, $2) ON CONFLICT (tenant_id) DO NOTHING")
        .bind(tenant)
        .bind(crate::pg_ledger::GENESIS)
        .execute(&mut **tx)
        .await
        .map_err(|e| e.to_string())?;
    sqlx::query("SELECT seq FROM ledger_heads WHERE tenant_id = $1 FOR UPDATE")
        .bind(tenant)
        .fetch_one(&mut **tx)
        .await
        .map(|_| ())
        .map_err(|e| e.to_string())
}

/// Verify a revocation and store it within the caller's transaction, under the tenant's head lock. The caller commits.
/// Exposed so a test can hold the lock at a chosen point.
pub async fn record_revocation_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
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
    lock_head(tx, tenant).await?;
    sqlx::query("INSERT INTO authorization_revocations (tenant_id, revocation_id, revocation_json) VALUES ($1, $2, $3)")
        .bind(tenant)
        .bind(&id)
        .bind(&json)
        .execute(&mut **tx)
        .await
        .map(|_| ())
        .map_err(|e| e.to_string())
}

/// Verify and store a revocation for a tenant, under the head lock, in one transaction.
pub async fn record_revocation(
    pool: &DbPool,
    tenant: &str,
    revocation: &Signed,
    trust: &TrustStore,
    times: Times,
) -> Result<(), String> {
    let mut tx = pool.begin().await.map_err(|e| e.to_string())?;
    record_revocation_tx(&mut tx, tenant, revocation, trust, times).await?;
    tx.commit().await.map_err(|e| e.to_string())
}

/// The authorization ids revoked for a tenant as of the verifier's times. Each stored revocation is verified again before it counts.
/// This read is for inspection; the authorization path reads the same rows inside its own transaction.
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

/// The event to append and the call it is for, with the trust root and the verifier's times. `request_digest` is the digest of the
/// request as submitted; a retry is recognized only by the same digest. `principal_id` is the authenticated principal.
pub struct Commit<'a> {
    pub tenant: &'a str,
    pub run_id: &'a str,
    pub event_id: &'a str,
    pub event_type: &'a str,
    pub event_json: &'a str,
    pub request_digest: &'a str,
    pub principal_id: &'a str,
    pub action: Action<'a>,
    pub trust: &'a TrustStore,
    pub times: Times,
}

/// The artifacts presented for the call.
pub struct Presented<'a> {
    pub authorization: &'a Signed,
    pub approval: &'a Signed,
}

/// Verify an authorization for a call and append the event it allows, in one transaction. The verification, the revocation
/// read, the approval consumption and the event write all happen under the tenant's head lock, so the record is written only
/// if the authorization was valid, unrevoked and unconsumed at the linearization point. A refusal writes nothing.
pub async fn append_authorized(
    pool: &DbPool,
    c: &Commit<'_>,
    p: &Presented<'_>,
) -> Result<String, Refusal> {
    let approval_id = p.approval.payload["approval_id"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    if approval_id.is_empty() {
        return Err(Refusal::Invalid("approval_fields_missing".to_string()));
    }
    let gate = AuthorizationGate {
        trust: c.trust,
        times: c.times,
        action: c.action,
        authorization: p.authorization,
        approval: p.approval,
    };
    let pins = Pins {
        authorization: Some(gate),
        ..Pins::default()
    };
    let request = Request {
        tenant: c.tenant,
        run_id: c.run_id,
        event_id: c.event_id,
        event_type: c.event_type,
        event_json: c.event_json,
        consumes_approval: Some(&approval_id),
        request_digest: c.request_digest,
        principal_id: c.principal_id,
    };
    let result = append_stamped(
        pool,
        request,
        pins,
        // Core's authoritative prerequisites for a promotion, checked over the run's events under the head lock.
        |events: &[crate::schema::EvidenceEvent]| crate::promotion_prerequisites::check(events, c.event_type, c.event_json),
        |_| Ok(c.event_json.to_string()),
        None::<fn(&str, DateTime<Utc>) -> Result<crate::pg_ledger::Signed, String>>,
    )
    .await;
    match result {
        Ok(appended) => Ok(appended.record_hash),
        Err(AppendError::AuthorizationRefused(reason)) => Err(Refusal::Invalid(reason)),
        Err(AppendError::PolicyRejected(reason)) => Err(Refusal::Invalid(reason)),
        Err(AppendError::ApprovalConsumed) => Err(Refusal::Replayed),
        Err(AppendError::ApprovalNotFound) => Err(Refusal::ApprovalNotRecorded),
        Err(AppendError::Duplicate(stored)) => Err(Refusal::Duplicate(stored)),
        Err(e) => Err(Refusal::Store(format!("{e:?}"))),
    }
}

/// The approval artifact recorded for a tenant under `approval_id`, as `record_approval` stored it. None when no such approval is
/// recorded. Only human_approved records written by `record_approval` carry the artifact.
pub async fn load_approval(pool: &DbPool, tenant: &str, approval_id: &str) -> Result<Option<Signed>, String> {
    let row: Option<(String,)> = sqlx::query_as(
        "SELECT event_json FROM ledger_events WHERE tenant_id = $1 AND event_id = $2 AND event_type = 'human_approved'",
    )
    .bind(tenant)
    .bind(approval_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| e.to_string())?;
    let Some((json,)) = row else { return Ok(None) };
    let v: serde_json::Value = serde_json::from_str(&json).map_err(|e| e.to_string())?;
    let payload = &v["payload"];
    if payload["approval"].is_null() || payload["envelope"].is_null() {
        return Ok(None);
    }
    Ok(Some(Signed { envelope: payload["envelope"].clone(), payload: payload["approval"].clone() }))
}

/// Whether a human has revoked the approval. Revocations are ledger records (`human_approval_revoked`), read where they matter.
pub async fn approval_revoked(pool: &DbPool, tenant: &str, approval_id: &str) -> Result<bool, String> {
    let found: Option<(String,)> = sqlx::query_as(
        "SELECT event_id FROM ledger_events WHERE tenant_id = $1 AND event_id = $2 AND event_type = 'human_approval_revoked'",
    )
    .bind(tenant)
    .bind(format!("revoke-{approval_id}"))
    .fetch_optional(pool)
    .await
    .map_err(|e| format!("revocation read failed: {e}"))?;
    Ok(found.is_some())
}

/// The authoritative state of one approval in one tenant, read from Core's ledger: who recorded it, whether it has been
/// revoked, and whether it has authorized an operation. `None` when the tenant has no such approval.
pub struct ApprovalStatus {
    pub approver: String,
    pub revoked: bool,
    pub consumed: bool,
}

pub async fn approval_status(pool: &DbPool, tenant: &str, approval_id: &str) -> Result<Option<ApprovalStatus>, String> {
    let Some(approver) = recorded_approver(pool, tenant, approval_id).await? else { return Ok(None) };
    let revoked = approval_revoked(pool, tenant, approval_id).await?;
    let consumed: Option<(String,)> = sqlx::query_as(
        "SELECT approval_event_id FROM approval_consumptions WHERE tenant_id = $1 AND approval_event_id = $2",
    )
    .bind(tenant)
    .bind(approval_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| format!("consumption read failed: {e}"))?;
    Ok(Some(ApprovalStatus { approver, revoked, consumed: consumed.is_some() }))
}

/// Records a human's revocation of a recorded approval, once. Repeating it returns the first record. A revocation is refused
/// when the approval has already authorized an operation (checked under the head lock, in the append). Nothing is written on
/// refusal. Authority to revoke is checked by the caller (the approver who approved it, verified by identity).
pub async fn record_approval_revocation(
    pool: &DbPool,
    tenant: &str,
    approval_id: &str,
    reason: &str,
    now: DateTime<Utc>,
) -> Result<String, Refusal> {
    // Any recorded human approval (hybrid or evidence form) with this id is revocable; its approver is checked by the caller.
    match recorded_approver(pool, tenant, approval_id).await {
        Ok(Some(_)) => {}
        Ok(None) => return Err(Refusal::ApprovalNotRecorded),
        Err(e) => return Err(Refusal::Store(e)),
    }
    let event_id = format!("revoke-{approval_id}");
    let json = json!({
        "event_id": event_id,
        "event_type": "human_approval_revoked",
        "ts_utc": now.to_rfc3339(),
        "actor": "human-approval-revocation",
        "system": "aigov-core",
        "run_id": tenant,
        "payload": { "approval_id": approval_id, "reason": reason },
    })
    .to_string();
    match append_stamped(
        pool,
        Request {
            tenant,
            run_id: tenant,
            event_id: &event_id,
            event_type: "human_approval_revoked",
            event_json: &json,
            consumes_approval: None,
            request_digest: "approval-revocation",
            principal_id: "human-approval-revocation",
        },
        Pins::default(),
        |_| Ok(()),
        |_| Ok(json.clone()),
        None::<fn(&str, DateTime<Utc>) -> Result<crate::pg_ledger::Signed, String>>,
    )
    .await
    {
        Ok(appended) => Ok(appended.record_hash),
        Err(AppendError::Duplicate(stored)) => Ok(stored.record_hash),
        Err(AppendError::PolicyRejected(reason)) => Err(Refusal::Invalid(reason)),
        Err(e) => Err(Refusal::Store(format!("{e:?}"))),
    }
}

/// The principal that approved a recorded human approval: the hybrid artifact's approver_id, or the evidence form's approver_id.
pub async fn recorded_approver(pool: &DbPool, tenant: &str, approval_id: &str) -> Result<Option<String>, String> {
    let row: Option<(String,)> = sqlx::query_as(
        "SELECT event_json FROM ledger_events WHERE tenant_id = $1 AND event_id = $2 AND event_type = 'human_approved'",
    )
    .bind(tenant)
    .bind(approval_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| format!("approval read failed: {e}"))?;
    let Some((json,)) = row else { return Ok(None) };
    let v: serde_json::Value = serde_json::from_str(&json).map_err(|e| format!("approval record unreadable: {e}"))?;
    let approver = v["payload"]["approval"]["approver_id"]
        .as_str()
        .or_else(|| v["payload"]["approver_id"].as_str())
        .unwrap_or_default();
    Ok(Some(approver.to_string()))
}
