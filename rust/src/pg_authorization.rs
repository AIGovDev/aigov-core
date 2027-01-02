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
    approval_revoked_ids, revoked_ids, verify_authorization, Action, KnownState, Signed, Times,
};
use crate::crypto_trust::TrustStore;
use crate::db::DbPool;
use crate::pg_ledger::{append_stamped, AppendError, CheckInput, Pins, Request, GENESIS};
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
    /// The event id is already recorded for this tenant. Nothing was written; a retry of the same event is a duplicate, not a new use.
    Duplicate,
    /// The fencing authority could not be confirmed. Nothing was written (fail closed).
    AuthorityUnconfirmed(String),
}

/// Record a verified human approval as the ledger event its authorization will consume. Idempotent per approval id: a second record
/// of the same approval is a duplicate event and is reported as such.
///
/// The approval is verified under the tenant's head lock, at the database time read there (the same linearization point as every
/// other authority decision). `times.key_time` is the verifier's key-validity time; `times.now` is not used.
pub async fn record_approval(
    pool: &DbPool,
    tenant: &str,
    approval: &Signed,
    trust: &TrustStore,
    times: Times,
    action: &Action<'_>,
) -> Result<String, String> {
    let approval_id = approval.payload["approval_id"]
        .as_str()
        .ok_or("approval has no id")?
        .to_string();
    let actor = approval.payload["approver_id"].clone();
    let check = |input: &CheckInput<'_>| -> Result<(), String> {
        crate::authorization_hybrid::verify_approval(approval, trust, input.now, times.key_time, action)
    };
    let stamp = |now: DateTime<Utc>| -> Result<String, String> {
        Ok(json!({
            "event_id": approval_id,
            "event_type": "human_approved",
            "ts_utc": now.to_rfc3339(),
            "actor": actor,
            "system": "aigov-core",
            "run_id": action.tenant,
            "payload": {"approval": approval.payload, "envelope": approval.envelope},
        })
        .to_string())
    };
    append_stamped(
        pool,
        Request {
            tenant,
            run_id: action.tenant,
            event_id: &approval_id,
            event_type: "human_approved",
            event_json: "",
            consumes_approval: None,
            request_digest: "approval",
            principal_id: "human-approval",
        },
        Pins::default(),
        check,
        stamp,
        None::<fn(&str, DateTime<Utc>) -> Result<crate::pg_ledger::Signed, String>>,
    )
    .await
    .map(|a| a.record_hash)
    .map_err(|e| format!("approval not recorded: {e:?}"))
}

/// Takes the tenant's ledger head lock: the same row lock every authorized append takes (`pg_ledger::append_stamped`). Revocation
/// writers call this before they write, so a revocation and an approval consumption for one tenant are totally ordered: the one
/// that takes the lock first is the one the other observes. Creates the head row first if the tenant has none.
async fn lock_tenant_head(tx: &mut sqlx::Transaction<'_, sqlx::Postgres>, tenant: &str) -> Result<(), String> {
    sqlx::query("INSERT INTO ledger_heads (tenant_id, seq, head_hash) VALUES ($1, 0, $2) ON CONFLICT (tenant_id) DO NOTHING")
        .bind(tenant)
        .bind(GENESIS)
        .execute(&mut **tx)
        .await
        .map_err(|e| e.to_string())?;
    sqlx::query("SELECT seq FROM ledger_heads WHERE tenant_id = $1 FOR UPDATE")
        .bind(tenant)
        .fetch_one(&mut **tx)
        .await
        .map_err(|e| e.to_string())?;
    Ok(())
}

fn signed_from_row(row: &str) -> Result<Signed, String> {
    let v: serde_json::Value = serde_json::from_str(row).map_err(|e| e.to_string())?;
    Ok(Signed { envelope: v["envelope"].clone(), payload: v["payload"].clone() })
}

/// Verify and store an authorization revocation for a tenant. The revocation must be effective, or not yet effective, under the
/// verifier's times and must name this tenant; an artifact the verifier refuses is not stored. Serialised with consumption by the
/// tenant's head lock (see `lock_tenant_head`).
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
    let mut tx = pool.begin().await.map_err(|e| e.to_string())?;
    lock_tenant_head(&mut tx, tenant).await?;
    sqlx::query("INSERT INTO authorization_revocations (tenant_id, revocation_id, revocation_json) VALUES ($1, $2, $3)")
        .bind(tenant)
        .bind(&id)
        .bind(&json)
        .execute(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;
    tx.commit().await.map_err(|e| e.to_string())
}

/// Verify and store an approval revocation (`aigov.approval_revocation.v1`) for a tenant. Refused, and nothing stored, when a named
/// approval is not recorded for the tenant or has already been consumed: a consumed approval is not revocable. Idempotent: a repeat
/// of a stored revocation returns `Ok(false)`. Serialised with consumption by the tenant's head lock.
pub async fn record_approval_revocation(
    pool: &DbPool,
    tenant: &str,
    revocation: &Signed,
    trust: &TrustStore,
    times: Times,
) -> Result<bool, String> {
    approval_revoked_ids(revocation, trust, times.now, times.key_time, tenant)?;
    let id = revocation.payload["revocation_id"]
        .as_str()
        .ok_or("approval revocation has no id")?
        .to_string();
    let approvals: Vec<String> = revocation.payload["revoked_approval_ids"]
        .as_array()
        .ok_or("approval revocation: malformed id list")?
        .iter()
        .filter_map(|v| v.as_str().map(str::to_string))
        .collect();
    let json = json!({"envelope": revocation.envelope, "payload": revocation.payload}).to_string();
    let mut tx = pool.begin().await.map_err(|e| e.to_string())?;
    lock_tenant_head(&mut tx, tenant).await?;
    for approval_id in &approvals {
        let recorded: Option<(i64,)> = sqlx::query_as(
            "SELECT seq FROM ledger_events WHERE tenant_id = $1 AND event_id = $2 AND event_type = 'human_approved'",
        )
        .bind(tenant)
        .bind(approval_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;
        if recorded.is_none() {
            return Err(format!("approval_not_recorded: {approval_id}"));
        }
        let consumed: Option<(i64,)> =
            sqlx::query_as("SELECT consumed_by_seq FROM approval_consumptions WHERE tenant_id = $1 AND approval_event_id = $2")
                .bind(tenant)
                .bind(approval_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| e.to_string())?;
        if consumed.is_some() {
            return Err(format!("approval_consumed: {approval_id}"));
        }
    }
    // Contract 3.4: a repeat revocation of an approval is idempotent. If a stored revocation already names one of these approvals,
    // this one writes nothing (a different revocation id is not a second revocation). Checked under the head lock, in Rust.
    let stored: Vec<(String,)> = sqlx::query_as("SELECT revocation_json FROM approval_revocations WHERE tenant_id = $1")
        .bind(tenant)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;
    // A repeat is identified by the reason it recorded (4.6): the same reason is a replay; a different reason, or a stored revocation
    // that never recorded a reason, is a conflict. The stored record is never rewritten.
    let incoming_reason = revocation.payload["reason"].as_str().map(str::to_string);
    for (text,) in &stored {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(text) else { continue };
        let named = v["payload"]["revoked_approval_ids"].as_array().into_iter().flatten().filter_map(|x| x.as_str());
        if named.clone().any(|id| approvals.iter().any(|a| a == id)) {
            let stored_reason = v["payload"]["reason"].as_str().map(str::to_string);
            match (stored_reason, incoming_reason.as_ref()) {
                (Some(recorded), Some(incoming)) if &recorded == incoming => {
                    tx.commit().await.map_err(|e| e.to_string())?;
                    return Ok(false);
                }
                _ => return Err(format!("revocation_conflict: a different revocation is recorded for approval {}", approvals.join(","))),
            }
        }
    }
    let inserted = sqlx::query(
        "INSERT INTO approval_revocations (tenant_id, revocation_id, revocation_json) VALUES ($1, $2, $3) \
         ON CONFLICT (tenant_id, revocation_id) DO NOTHING",
    )
    .bind(tenant)
    .bind(&id)
    .bind(&json)
    .execute(&mut *tx)
    .await
    .map_err(|e| e.to_string())?
    .rows_affected();
    tx.commit().await.map_err(|e| e.to_string())?;
    // The stored revocation is the authority. Its evidence is written by `append_revocation_evidence`. If that write fails here, the
    // revocation stays in force and the evidence stays pending; `reconcile_approval_revocation_evidence` writes it later (at startup,
    // and on every approval revocation). The caller is not told the revocation failed, because it did not.
    if let Err(e) = append_revocation_evidence(pool, tenant, revocation).await {
        eprintln!("approval revocation {id}: evidence pending ({e}); the reconciler will record it");
    }
    Ok(inserted == 1)
}

/// Writes the `human_approval_revoked` evidence of one stored revocation through the ledger's own append, under the tenant's head lock.
/// Idempotent: an event id already recorded is success (a duplicate is not a second record). Returns whether this call inserted the
/// event (`true`) or found it already recorded (`false`).
pub async fn append_revocation_evidence(pool: &DbPool, tenant: &str, revocation: &Signed) -> Result<bool, String> {
    let id = revocation.payload["revocation_id"].as_str().ok_or("approval revocation has no id")?.to_string();
    let approval_ids: Vec<String> = revocation.payload["revoked_approval_ids"]
        .as_array()
        .map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect())
        .unwrap_or_default();
    let first_approval: String = approval_ids.first().cloned().unwrap_or_default();
    let stamp = |now: DateTime<Utc>| -> Result<String, String> {
        Ok(json!({
            "event_id": id,
            "event_type": "human_approval_revoked",
            "ts_utc": now.to_rfc3339(),
            "actor": "approval-revocation",
            "system": "aigov-core",
            "run_id": tenant,
            "payload": {"approval_id": first_approval, "revoked_approval_ids": approval_ids, "revocation": revocation.payload, "envelope": revocation.envelope},
        })
        .to_string())
    };
    match append_stamped(
        pool,
        Request {
            tenant,
            run_id: tenant,
            event_id: &id,
            event_type: "human_approval_revoked",
            event_json: "",
            consumes_approval: None,
            request_digest: "approval-revocation",
            principal_id: "approval-revocation",
        },
        Pins::default(),
        |_: &CheckInput<'_>| -> Result<(), String> { Ok(()) },
        stamp,
        None::<fn(&str, DateTime<Utc>) -> Result<crate::pg_ledger::Signed, String>>,
    )
    .await
    {
        Ok(_) => Ok(true),
        Err(AppendError::Duplicate(_)) => Ok(false),
        Err(e) => Err(format!("{e:?}")),
    }
}

/// Outbox reconciliation: writes the evidence of every stored approval revocation that has none yet, in every tenant. The pending set is
/// derived, not stored: a revocation row with no `human_approval_revoked` event of the same id. Idempotent and safe to run repeatedly;
/// returns how many events this call inserted (an event recorded concurrently by another call is not counted here).
pub async fn reconcile_approval_revocation_evidence(pool: &DbPool) -> Result<usize, String> {
    let pending: Vec<(String, String)> = sqlx::query_as(
        "SELECT r.tenant_id, r.revocation_json FROM approval_revocations r \
         WHERE NOT EXISTS (SELECT 1 FROM ledger_events e WHERE e.tenant_id = r.tenant_id AND e.event_id = r.revocation_id \
                           AND e.event_type = 'human_approval_revoked') ORDER BY r.tenant_id, r.revocation_id",
    )
    .fetch_all(pool)
    .await
    .map_err(|e| e.to_string())?;
    let mut written = 0;
    for (tenant, json) in pending {
        if append_revocation_evidence(pool, &tenant, &signed_from_row(&json)?).await? {
            written += 1;
        }
    }
    Ok(written)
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
        out.extend(revoked_ids(&signed_from_row(&json)?, trust, times.now, times.key_time, tenant)?);
    }
    Ok(out)
}

/// The event to append and the call it is for, with the trust root and the verifier's key time. The authorization is judged at the
/// database time read under the head lock, not at a time the caller supplies (`times.now` is not used for the linearization check).
pub struct Commit<'a> {
    pub tenant: &'a str,
    /// The run the event belongs to. The ledger records the event under this run, not under the tenant.
    pub run_id: &'a str,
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
///
/// Linearization point: the tenant's ledger head lock, taken by `append_stamped`. Under that lock the database time is read, the
/// authorization artifacts are verified at that time, and the authorization and approval revocations committed before the lock are
/// applied (they are read under the lock, see `pg_ledger::CheckInput`). A revocation that commits after the lock waits for this append
/// and is then refused for an approval that is consumed. A failed verification, a replay or a rollback writes nothing.
pub async fn append_authorized(
    pool: &DbPool,
    c: &Commit<'_>,
    p: &Presented<'_>,
) -> Result<String, Refusal> {
    append_authorized_checked(pool, c, p, |_| Ok(())).await
}

/// As [`append_authorized`], and also runs `policy` under the same head lock, against the run's events. The policy's refusal is
/// reported as `Refusal::Invalid("policy_violation: ...")`, and nothing is written. Authorization is verified first.
pub async fn append_authorized_checked<P>(
    pool: &DbPool,
    c: &Commit<'_>,
    p: &Presented<'_>,
    policy: P,
) -> Result<String, Refusal>
where
    P: FnOnce(&CheckInput<'_>) -> Result<(), String>,
{
    let approval_id = p.approval.payload["approval_id"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    // The current fencing epoch is read from the quorum before the record is appended (I3). Not configured: nothing to confirm.
    let current_epoch = crate::fencing::current_epoch_for_commit()
        .await
        .map_err(Refusal::AuthorityUnconfirmed)?;
    let check = |input: &CheckInput<'_>| -> Result<(), String> {
        let times = Times { now: input.now, key_time: c.times.key_time };
        let mut revoked = HashSet::new();
        for row in input.authorization_revocations {
            revoked.extend(revoked_ids(&signed_from_row(row)?, c.trust, times.now, times.key_time, c.tenant)?);
        }
        let mut revoked_approvals = HashSet::new();
        for row in input.approval_revocations {
            revoked_approvals.extend(approval_revoked_ids(&signed_from_row(row)?, c.trust, times.now, times.key_time, c.tenant)?);
        }
        let state = KnownState { revoked, consumed: HashSet::new(), revoked_approvals, current_epoch };
        verify_authorization(p.authorization, p.approval, c.trust, times, &c.action, &state).map(|_| ())?;
        policy(input)
    };
    let result = append_stamped(
        pool,
        Request {
            tenant: c.tenant,
            run_id: c.run_id,
            event_id: c.event_id,
            event_type: c.event_type,
            event_json: c.event_json,
            consumes_approval: Some(&approval_id),
            request_digest: "authorization",
            principal_id: "authorized-executor",
        },
        Pins::default(),
        check,
        |_| Ok(c.event_json.to_string()),
        None::<fn(&str, DateTime<Utc>) -> Result<crate::pg_ledger::Signed, String>>,
    )
    .await;
    match result {
        Ok(appended) => Ok(appended.record_hash),
        Err(AppendError::ApprovalConsumed) => Err(Refusal::Replayed),
        Err(AppendError::ApprovalNotFound) => Err(Refusal::ApprovalNotRecorded),
        Err(AppendError::PolicyRejected(reason)) => Err(Refusal::Invalid(reason)),
        Err(AppendError::Duplicate(_)) => Err(Refusal::Duplicate),
        Err(e) => Err(Refusal::Store(format!("{e:?}"))),
    }
}
