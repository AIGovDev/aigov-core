//! Database-authoritative ledger: the transactional append and the single-use approval gate.
//!
//! This is the core primitive of the multi-host design (docs/architecture/multi-host-core.md). It is not yet wired into the HTTP
//! service: the single-host filesystem ledger remains the default. Every guarantee here comes from the database, not from a lock
//! on this host, so any number of hosts can call `append` against one database.
//!
//! Lock order inside an anchored append (fixed, so transactions cannot deadlock against anchor updates):
//!   1. the policy anchor (`policy_revision_anchor`, `FOR SHARE`);
//!   2. the registry anchor (`key_registry_anchor`, `FOR SHARE`);
//!   3. the tenant's head row (`ledger_heads`, `FOR UPDATE`): one writer per tenant at a time, and the chain tail;
//!   4. the approval consumption row (`approval_consumptions`, unique key): the single-use gate;
//!   5. the event row and the head update (chain);
//!   6. the issued authorization row, after signing.
//! Unanchored `append` starts at the tenant head and is intended for tests and controlled migration paths, not multi-host authorization.
//! The transaction commits last. A failure at any step rolls the whole transaction back: nothing is recorded, nothing is consumed.
//!
//! Not yet covered by this primitive: revocation and argument binding for approvals, importing an existing filesystem ledger, and
//! wiring the transaction into the HTTP authorization path. Anchored appends below lock and compare the already-verified policy
//! and registry snapshots; the caller remains responsible for verifying those snapshots before calling this module.

use crate::db::DbPool;
use chrono::{DateTime, Utc};

pub const GENESIS: &str = "GENESIS";

/// What the caller asks to record.
#[derive(Debug, Clone, Copy)]
pub struct Request<'a> {
    pub tenant: &'a str,
    pub event_id: &'a str,
    pub event_type: &'a str,
    /// The canonical event JSON, exactly as hashed into the chain.
    pub event_json: &'a str,
    /// For a consequential event: the human approval it consumes.
    pub consumes_approval: Option<&'a str>,
}

/// The verified policy and registry state observed by the caller. `append_anchored` checks both values against
/// their PostgreSQL anchors while holding shared row locks through policy evaluation, approval consumption, and append.
#[derive(Debug, Clone, Copy)]
pub struct Anchors<'a> {
    pub policy_id: &'a str,
    pub policy_revision: i64,
    pub policy_digest: &'a str,
    pub registry_id: &'a str,
    pub registry_seq: i64,
    pub registry_head_hash: &'a str,
}

/// A recorded event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Appended {
    pub seq: i64,
    pub record_hash: String,
    /// The signed authorization, for a consequential event that was authorized.
    pub authorization_json: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppendError {
    /// The event id was already recorded. For a consequential event that was authorized, the stored authorization is returned, so a
    /// retry after a lost response gets the same answer without a second consumption.
    Duplicate { authorization_json: Option<String> },
    /// The approval was already consumed for this tenant.
    ApprovalConsumed,
    /// The approval is not recorded for this tenant.
    ApprovalNotFound,
    /// The caller's verified policy snapshot is older than the database anchor.
    PolicySuperseded,
    /// The policy anchor is behind the caller's snapshot; fail closed on a possible database restore.
    PolicyAnchorBehind,
    /// The revision matches but the policy content digest does not.
    PolicyDigestMismatch,
    /// No durable policy anchor exists for this policy.
    PolicyAnchorMissing,
    /// The caller's verified key-registry snapshot is older than the database anchor.
    RegistryStale,
    /// The registry anchor is behind the caller's snapshot; fail closed on a possible database restore.
    RegistryAnchorBehind,
    /// The sequence matches but the registry head hash does not.
    RegistryHeadMismatch,
    /// No durable registry anchor exists for this registry.
    RegistryAnchorMissing,
    /// The supplied policy evaluator rejected the request.
    PolicyRefused(String),
    /// An event id was reused with different event bytes.
    EventIdConflict,
    /// The request identity or type does not match its JSON evidence.
    InvalidRequest,
    /// The database did not confirm the write, or signing refused. Nothing was recorded. A retry with the same event id is safe.
    Store(String),
}

fn store<E: std::fmt::Display>(e: E) -> AppendError {
    AppendError::Store(e.to_string())
}

fn is_unique_violation(e: &sqlx::Error) -> bool {
    e.as_database_error().and_then(|d| d.code()).as_deref() == Some("23505")
}

/// The record hash of the file ledger's format: sha256(prev_hash || "\n" || event_json).
pub fn record_hash(prev_hash: &str, event_json: &str) -> String {
    crate::canonical_json::sha256_hex_bytes(format!("{prev_hash}\n{event_json}").as_bytes())
}

/// Append one event for one tenant. `sign` runs only for a consequential event, inside the transaction, after the record is
/// chained. It receives the record hash and the database's transaction time, and returns the signed authorization. A signing
/// refusal rolls the transaction back.
pub async fn append<F>(
    pool: &DbPool,
    req: Request<'_>,
    sign: Option<F>,
) -> Result<Appended, AppendError>
where
    F: FnOnce(&str, DateTime<Utc>) -> Result<String, String>,
{
    let mut tx = pool.begin().await.map_err(store)?;
    let result = append_in_transaction(&mut tx, req, sign).await?;
    tx.commit().await.map_err(store)?;
    Ok(result)
}

/// Append after checking the caller's verified policy and key-registry snapshots against the durable anchors.
/// The row locks are held while `policy_check` runs and until the event and any authorization commit.
/// This is a lower-level primitive; the HTTP authorization path must still be wired to it before multi-host use is supported.
pub async fn append_anchored<F, P>(
    pool: &DbPool,
    req: Request<'_>,
    anchors: Anchors<'_>,
    policy_check: P,
    sign: Option<F>,
) -> Result<Appended, AppendError>
where
    F: FnOnce(&str, DateTime<Utc>) -> Result<String, String>,
    P: FnOnce(&Request<'_>) -> Result<(), String>,
{
    let mut tx = pool.begin().await.map_err(store)?;
    let policy: Option<(i64, String)> = sqlx::query_as(
        "SELECT revision, digest_sha256 FROM policy_revision_anchor WHERE policy_id = $1 FOR SHARE",
    )
    .bind(anchors.policy_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(store)?;
    let Some((policy_revision, policy_digest)) = policy else {
        return Err(AppendError::PolicyAnchorMissing);
    };
    if policy_revision > anchors.policy_revision {
        return Err(AppendError::PolicySuperseded);
    }
    if policy_revision < anchors.policy_revision {
        return Err(AppendError::PolicyAnchorBehind);
    }
    if policy_digest != anchors.policy_digest {
        return Err(AppendError::PolicyDigestMismatch);
    }

    let registry: Option<(i64, String)> = sqlx::query_as(
        "SELECT seq, head_hash FROM key_registry_anchor WHERE registry_id = $1 FOR SHARE",
    )
    .bind(anchors.registry_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(store)?;
    let Some((registry_seq, registry_head_hash)) = registry else {
        return Err(AppendError::RegistryAnchorMissing);
    };
    if registry_seq > anchors.registry_seq {
        return Err(AppendError::RegistryStale);
    }
    if registry_seq < anchors.registry_seq {
        return Err(AppendError::RegistryAnchorBehind);
    }
    if registry_head_hash != anchors.registry_head_hash {
        return Err(AppendError::RegistryHeadMismatch);
    }

    policy_check(&req).map_err(AppendError::PolicyRefused)?;
    let result = append_in_transaction(&mut tx, req, sign).await?;
    tx.commit().await.map_err(store)?;
    Ok(result)
}

async fn append_in_transaction<F>(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    req: Request<'_>,
    sign: Option<F>,
) -> Result<Appended, AppendError>
where
    F: FnOnce(&str, DateTime<Utc>) -> Result<String, String>,
{
    let event: serde_json::Value =
        serde_json::from_str(req.event_json).map_err(|_| AppendError::InvalidRequest)?;
    if event.get("event_id").and_then(|value| value.as_str()) != Some(req.event_id)
        || event.get("event_type").and_then(|value| value.as_str()) != Some(req.event_type)
    {
        return Err(AppendError::InvalidRequest);
    }

    sqlx::query("INSERT INTO ledger_heads (tenant_id, seq, head_hash) VALUES ($1, 0, $2) ON CONFLICT (tenant_id) DO NOTHING")
        .bind(req.tenant)
        .bind(GENESIS)
        .execute(&mut **tx)
        .await
        .map_err(store)?;
    // 1. The tenant's tail. Concurrent writers for this tenant queue here.
    let (head_seq, head_hash): (i64, String) =
        sqlx::query_as("SELECT seq, head_hash FROM ledger_heads WHERE tenant_id = $1 FOR UPDATE")
            .bind(req.tenant)
            .fetch_one(&mut **tx)
            .await
            .map_err(store)?;

    // Duplicate event ids are refused. A consequential event that was authorized returns its stored authorization.
    let existing: Option<(String,)> = sqlx::query_as(
        "SELECT event_json FROM ledger_events WHERE tenant_id = $1 AND event_id = $2",
    )
    .bind(req.tenant)
    .bind(req.event_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(store)?;
    if let Some((stored_event_json,)) = existing {
        if stored_event_json != req.event_json {
            return Err(AppendError::EventIdConflict);
        }
        let stored: Option<(String,)> = sqlx::query_as(
            "SELECT authorization_json FROM issued_authorizations WHERE tenant_id = $1 AND event_id = $2",
        )
        .bind(req.tenant)
        .bind(req.event_id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(store)?;
        return Err(AppendError::Duplicate {
            authorization_json: stored.map(|s| s.0),
        });
    }

    let next_seq = head_seq + 1;
    // 2. The single-use gate. The approval must be recorded for this tenant, and it can be consumed once.
    if let Some(approval) = req.consumes_approval {
        let found: Option<(String,)> = sqlx::query_as(
            "SELECT event_id FROM ledger_events WHERE tenant_id = $1 AND event_id = $2 AND event_type = 'human_approved'",
        )
        .bind(req.tenant)
        .bind(approval)
        .fetch_optional(&mut **tx)
        .await
        .map_err(store)?;
        if found.is_none() {
            return Err(AppendError::ApprovalNotFound);
        }
        let consumed = sqlx::query(
            "INSERT INTO approval_consumptions (tenant_id, approval_event_id, consumed_by_seq) VALUES ($1, $2, $3)",
        )
        .bind(req.tenant)
        .bind(approval)
        .bind(next_seq)
        .execute(&mut **tx)
        .await;
        match consumed {
            Ok(_) => {}
            Err(e) if is_unique_violation(&e) => return Err(AppendError::ApprovalConsumed),
            Err(e) => return Err(store(e)),
        }
    }

    // 3. The chain: the new record hashes the previous head.
    let hash = record_hash(&head_hash, req.event_json);
    sqlx::query(
        "INSERT INTO ledger_events (tenant_id, seq, event_id, prev_hash, record_hash, event_json, event_type) \
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(req.tenant)
    .bind(next_seq)
    .bind(req.event_id)
    .bind(&head_hash)
    .bind(&hash)
    .bind(req.event_json)
    .bind(req.event_type)
    .execute(&mut **tx)
    .await
    .map_err(store)?;
    sqlx::query(
        "UPDATE ledger_heads SET seq = $2, head_hash = $3, updated_at = now() WHERE tenant_id = $1",
    )
    .bind(req.tenant)
    .bind(next_seq)
    .bind(&hash)
    .execute(&mut **tx)
    .await
    .map_err(store)?;

    // 4. The authorization, signed before commit, so it can never exist without the record it names.
    let mut authorization_json = None;
    if let (Some(sign), true) = (sign, req.consumes_approval.is_some()) {
        let (issued_at,): (DateTime<Utc>,) = sqlx::query_as("SELECT transaction_timestamp()")
            .fetch_one(&mut **tx)
            .await
            .map_err(store)?;
        let auth = sign(&hash, issued_at)
            .map_err(|e| AppendError::Store(format!("signing refused: {e}")))?;
        sqlx::query(
            "INSERT INTO issued_authorizations (tenant_id, event_id, authorization_json, issued_at) VALUES ($1, $2, $3, $4)",
        )
        .bind(req.tenant)
        .bind(req.event_id)
        .bind(&auth)
        .bind(issued_at)
        .execute(&mut **tx)
        .await
        .map_err(store)?;
        authorization_json = Some(auth);
    }

    Ok(Appended {
        seq: next_seq,
        record_hash: hash,
        authorization_json,
    })
}

/// Verify one tenant's chain from the database, in sequence order. Returns the record count.
pub async fn verify_chain(pool: &DbPool, tenant: &str) -> Result<i64, String> {
    let rows: Vec<(i64, String, String, String)> = sqlx::query_as(
        "SELECT seq, prev_hash, record_hash, event_json FROM ledger_events WHERE tenant_id = $1 ORDER BY seq",
    )
    .bind(tenant)
    .fetch_all(pool)
    .await
    .map_err(|e| e.to_string())?;
    let mut prev = GENESIS.to_string();
    for (i, (seq, prev_hash, hash, json)) in rows.iter().enumerate() {
        if *seq != i as i64 + 1 {
            return Err(format!("sequence gap at {seq}"));
        }
        if *prev_hash != prev {
            return Err(format!("chain break at {seq}"));
        }
        if record_hash(prev_hash, json) != *hash {
            return Err(format!("record hash mismatch at {seq}"));
        }
        prev = hash.clone();
    }
    let head: Option<(i64, String)> =
        sqlx::query_as("SELECT seq, head_hash FROM ledger_heads WHERE tenant_id = $1")
            .bind(tenant)
            .fetch_optional(pool)
            .await
            .map_err(|e| e.to_string())?;
    if let Some((seq, head_hash)) = head {
        if seq != rows.len() as i64 || head_hash != prev {
            return Err("head does not match the last record".to_string());
        }
    }
    Ok(rows.len() as i64)
}
