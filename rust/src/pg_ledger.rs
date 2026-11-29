//! Database-authoritative ledger: the consequential transaction, the single-use approval gate, and the pins to the policy and the key
//! registry, all decided inside one PostgreSQL transaction (docs/architecture/multi-host-core.md).
//!
//! Every guarantee here comes from the database, not from a lock on this host, so any number of Core instances can call `append`
//! against one database and no filesystem is shared between them.
//!
//! Order of work inside one transaction (fixed, so transactions cannot deadlock against each other):
//!   1. the tenant's head row (`ledger_heads`, `FOR UPDATE`): one writer per tenant at a time, and the chain tail;
//!   2. the policy revision anchor rows and the registry head anchor row (`FOR SHARE`): a concurrent activation, rotation, or
//!      revocation that commits first is seen; one that waits cannot commit until this transaction ends;
//!   3. the duplicate-event check; then the run's events are read, and the caller's policy check runs against them, under the lock;
//!   4. the approval consumption row (unique key): the single-use gate, for a consequential event;
//!   5. the event row and the head update (chain);
//!   6. the signed authorization, signed before commit with a key the caller verified against the registry head pinned in step 2;
//!   7. commit last. A failure at any step rolls the whole transaction back: nothing is recorded, nothing is consumed.
//!
//! Not yet covered: the revocation of an approval inside the transaction (the caller's policy check covers the existing revocation
//! rule for the events it reads), and the import of an existing filesystem ledger (`scripts/` and the migration tool).

use crate::db::DbPool;
use crate::schema::EvidenceEvent;
use chrono::{DateTime, Utc};

pub const GENESIS: &str = "GENESIS";

/// A policy revision the caller serves. The transaction requires the anchor to name the same revision and digest.
#[derive(Debug, Clone, Copy)]
pub struct PolicyPin<'a> {
    pub policy_id: &'a str,
    pub revision: u64,
    pub digest_sha256: &'a str,
}

/// The key registry head the caller verified. The transaction requires the anchor to name the same sequence and head hash.
#[derive(Debug, Clone, Copy)]
pub struct RegistryPin<'a> {
    pub registry_id: &'a str,
    pub version: u64,
    pub head_hash: &'a str,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct Pins<'a> {
    pub policies: &'a [PolicyPin<'a>],
    pub registry: Option<RegistryPin<'a>>,
}

/// What the caller asks to record.
#[derive(Debug, Clone, Copy)]
pub struct Request<'a> {
    pub tenant: &'a str,
    pub run_id: &'a str,
    pub event_id: &'a str,
    pub event_type: &'a str,
    /// The canonical event JSON, exactly as hashed into the chain (`serde_json::to_string` of the event).
    pub event_json: &'a str,
    /// For a consequential event: the human approval it consumes.
    pub consumes_approval: Option<&'a str>,
}

/// A recorded event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Appended {
    pub seq: i64,
    pub record_hash: String,
    /// The number of events in the run before this one (for metering, as the filesystem path reports it).
    pub run_events_before: usize,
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
    /// The caller's policy check refused the event, against the events of the run read under the lock.
    PolicyRejected(String),
    /// The anchor names a newer revision, or another digest at the same revision, than the caller serves. Refused; nothing is written.
    AnchorSuperseded(String),
    /// The anchor cannot confirm the revision or the registry head (missing row, or behind). Refused; nothing is written.
    AnchorUnavailable(String),
    /// The registry copy this host verified is not the registry head the anchor names. The host must reload before retrying.
    RegistryStale(String),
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

/// The events of one run, in sequence order, from the database.
pub async fn events_for_run(pool: &DbPool, tenant: &str, run_id: &str) -> Result<Vec<EvidenceEvent>, String> {
    let rows: Vec<(String,)> = sqlx::query_as(
        "SELECT event_json FROM ledger_events WHERE tenant_id = $1 AND run_id = $2 ORDER BY seq",
    )
    .bind(tenant)
    .bind(run_id)
    .fetch_all(pool)
    .await
    .map_err(|e| format!("ledger read failed: {e}"))?;
    rows.into_iter()
        .map(|(json,)| serde_json::from_str::<EvidenceEvent>(&json).map_err(|e| format!("ledger record is not an event: {e}")))
        .collect()
}

/// Append one event for one tenant under the pins. `check` runs under the lock against the run's events (the policy gate and the
/// approval rule). `sign` runs only for a consequential event, after the record is chained, with the record hash and the database's
/// transaction time; a signing refusal rolls the transaction back.
pub async fn append<C, F>(
    pool: &DbPool,
    req: Request<'_>,
    pins: Pins<'_>,
    check: C,
    sign: Option<F>,
) -> Result<Appended, AppendError>
where
    C: FnOnce(&[EvidenceEvent]) -> Result<(), String>,
    F: FnOnce(&str, DateTime<Utc>) -> Result<String, String>,
{
    let mut tx = pool.begin().await.map_err(store)?;

    sqlx::query("INSERT INTO ledger_heads (tenant_id, seq, head_hash) VALUES ($1, 0, $2) ON CONFLICT (tenant_id) DO NOTHING")
        .bind(req.tenant)
        .bind(GENESIS)
        .execute(&mut *tx)
        .await
        .map_err(store)?;
    // 1. The tenant's tail. Concurrent writers for this tenant queue here.
    let (head_seq, head_hash): (i64, String) =
        sqlx::query_as("SELECT seq, head_hash FROM ledger_heads WHERE tenant_id = $1 FOR UPDATE")
            .bind(req.tenant)
            .fetch_one(&mut *tx)
            .await
            .map_err(store)?;

    // 2. The pins. Shared locks: a commit that moves an anchor waits for this transaction, and this transaction sees every commit
    //    that finished before it took the lock.
    for pin in pins.policies {
        let row: Option<(i64, String)> = sqlx::query_as(
            "SELECT revision, digest_sha256 FROM policy_revision_anchor WHERE policy_id = $1 FOR SHARE",
        )
        .bind(pin.policy_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| AppendError::AnchorUnavailable(format!("policy anchor read failed: {e}")))?;
        let Some((anchored, digest)) = row else {
            return Err(AppendError::AnchorUnavailable(format!("no policy revision anchor row for {}", pin.policy_id)));
        };
        let anchored = u64::try_from(anchored)
            .map_err(|_| AppendError::AnchorUnavailable(format!("anchored revision for {} is negative", pin.policy_id)))?;
        if anchored > pin.revision {
            return Err(AppendError::AnchorSuperseded(format!(
                "policy {} revision {} is superseded by anchored revision {}",
                pin.policy_id, pin.revision, anchored
            )));
        }
        if anchored == pin.revision && digest != pin.digest_sha256 {
            return Err(AppendError::AnchorSuperseded(format!(
                "policy {} revision {} has a different digest in the anchor",
                pin.policy_id, pin.revision
            )));
        }
        if anchored < pin.revision {
            return Err(AppendError::AnchorUnavailable(format!(
                "the anchor for {} is at revision {} but this host serves {}",
                pin.policy_id, anchored, pin.revision
            )));
        }
    }
    if let Some(reg) = pins.registry {
        let row: Option<(i64, String)> =
            sqlx::query_as("SELECT seq, head_hash FROM key_registry_anchor WHERE registry_id = $1 FOR SHARE")
                .bind(reg.registry_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| AppendError::AnchorUnavailable(format!("registry anchor read failed: {e}")))?;
        let Some((seq, anchored_head)) = row else {
            return Err(AppendError::AnchorUnavailable("no key registry anchor row".to_string()));
        };
        if u64::try_from(seq).ok() != Some(reg.version) || anchored_head != reg.head_hash {
            return Err(AppendError::RegistryStale(format!(
                "the registry copy at sequence {} does not match the anchor at sequence {}",
                reg.version, seq
            )));
        }
    }

    // 3. Duplicate event ids are refused. A consequential event that was authorized returns its stored authorization.
    let existing: Option<(String,)> =
        sqlx::query_as("SELECT record_hash FROM ledger_events WHERE tenant_id = $1 AND event_id = $2")
            .bind(req.tenant)
            .bind(req.event_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(store)?;
    if existing.is_some() {
        let stored: Option<(String,)> = sqlx::query_as(
            "SELECT authorization_json FROM issued_authorizations WHERE tenant_id = $1 AND event_id = $2",
        )
        .bind(req.tenant)
        .bind(req.event_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(store)?;
        return Err(AppendError::Duplicate { authorization_json: stored.map(|s| s.0) });
    }

    // The run's events, read under the lock, and the caller's policy check against them.
    let rows: Vec<(String,)> = sqlx::query_as(
        "SELECT event_json FROM ledger_events WHERE tenant_id = $1 AND run_id = $2 ORDER BY seq",
    )
    .bind(req.tenant)
    .bind(req.run_id)
    .fetch_all(&mut *tx)
    .await
    .map_err(store)?;
    let run_events: Vec<EvidenceEvent> = rows
        .iter()
        .map(|(json,)| serde_json::from_str::<EvidenceEvent>(json).map_err(|e| AppendError::Store(format!("ledger record is not an event: {e}"))))
        .collect::<Result<_, _>>()?;
    let run_events_before = run_events.len();
    check(&run_events).map_err(AppendError::PolicyRejected)?;

    let next_seq = head_seq + 1;
    // 4. The single-use gate. The approval must be recorded for this tenant, and it can be consumed once.
    if let Some(approval) = req.consumes_approval {
        let found: Option<(String,)> = sqlx::query_as(
            "SELECT event_id FROM ledger_events WHERE tenant_id = $1 AND event_id = $2 AND event_type = 'human_approved'",
        )
        .bind(req.tenant)
        .bind(approval)
        .fetch_optional(&mut *tx)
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
        .execute(&mut *tx)
        .await;
        match consumed {
            Ok(_) => {}
            Err(e) if is_unique_violation(&e) => return Err(AppendError::ApprovalConsumed),
            Err(e) => return Err(store(e)),
        }
    }

    // 5. The chain: the new record hashes the previous head.
    let hash = record_hash(&head_hash, req.event_json);
    sqlx::query(
        "INSERT INTO ledger_events (tenant_id, seq, event_id, prev_hash, record_hash, event_json, event_type, run_id) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(req.tenant)
    .bind(next_seq)
    .bind(req.event_id)
    .bind(&head_hash)
    .bind(&hash)
    .bind(req.event_json)
    .bind(req.event_type)
    .bind(req.run_id)
    .execute(&mut *tx)
    .await
    .map_err(store)?;
    sqlx::query("UPDATE ledger_heads SET seq = $2, head_hash = $3, updated_at = now() WHERE tenant_id = $1")
        .bind(req.tenant)
        .bind(next_seq)
        .bind(&hash)
        .execute(&mut *tx)
        .await
        .map_err(store)?;

    // 6. The authorization, signed before commit, so it can never exist without the record it names.
    let mut authorization_json = None;
    if let (Some(sign), true) = (sign, req.consumes_approval.is_some()) {
        let (issued_at,): (DateTime<Utc>,) = sqlx::query_as("SELECT transaction_timestamp()")
            .fetch_one(&mut *tx)
            .await
            .map_err(store)?;
        let auth = sign(&hash, issued_at).map_err(|e| AppendError::Store(format!("signing refused: {e}")))?;
        sqlx::query(
            "INSERT INTO issued_authorizations (tenant_id, event_id, authorization_json, issued_at) VALUES ($1, $2, $3, $4)",
        )
        .bind(req.tenant)
        .bind(req.event_id)
        .bind(&auth)
        .bind(issued_at)
        .execute(&mut *tx)
        .await
        .map_err(store)?;
        authorization_json = Some(auth);
    }

    // 7. Commit last. Until this returns, nothing is visible to any host.
    tx.commit().await.map_err(store)?;
    Ok(Appended { seq: next_seq, record_hash: hash, run_events_before, authorization_json })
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
    let head: Option<(i64, String)> = sqlx::query_as("SELECT seq, head_hash FROM ledger_heads WHERE tenant_id = $1")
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
