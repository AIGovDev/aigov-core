//! Database-authoritative ledger: the consequential transaction, the single-use approval gate, the pins to the policy and the key
//! registry, and the database clock. Every guarantee here comes from the database, so any number of Core instances can call `append`
//! against one database and no filesystem is shared between them (docs/architecture/multi-host-core.md).
//!
//! Order of work inside one transaction (fixed, so transactions cannot deadlock against each other):
//!   1. the tenant's head row (`ledger_heads`, `FOR UPDATE`). This is the linearization point. The database clock is read here
//!      (`clock_timestamp()`), so an authorization's issue time is the time its transaction took its place in the tenant's order.
//!   2. the policy revision anchor rows and the registry head anchor row (`FOR SHARE`).
//!   3. the duplicate check, global across tenants (an event id identifies one record). A duplicate returns what was stored; the
//!      caller decides what to disclose.
//!   4. the run's events are read, and the caller's policy check runs against them, under the lock.
//!   5. the approval consumption row (unique key): the single-use gate, for a consequential event.
//!   6. the event row and the head update (chain).
//!   7. the signed authorization, signed before commit, with the issue time and expiry from step 1.
//!   8. commit last. A failure at any step rolls the whole transaction back: nothing is recorded, nothing is consumed.

use crate::authorization_hybrid::{
    revoked_ids, verify_authorization, Action, KnownState, Signed as AuthSigned, Times,
};
use crate::crypto_trust::TrustStore;
use crate::db::DbPool;
use crate::schema::EvidenceEvent;
use chrono::{DateTime, Utc};

pub const GENESIS: &str = "GENESIS";

/// Test-only process-termination points inside the consequential transaction. Compiled only with the `fault-injection` feature
/// (never in a release build; `make fault-absence-check`). The process exits without running any cleanup, so PostgreSQL rolls back
/// whatever was not committed, which is the failure the points exist to test.
#[cfg(feature = "fault-injection")]
fn crash_point(name: &str) {
    if std::env::var("AIGOV_TEST_FAULT_INJECTION").as_deref() == Ok("1")
        && std::env::var("AIGOV_TEST_CRASH_AT").as_deref() == Ok(name)
    {
        std::process::exit(137);
    }
}

#[cfg(not(feature = "fault-injection"))]
#[inline(always)]
fn crash_point(_name: &str) {}

#[derive(Debug, Clone, Copy)]
pub struct PolicyPin<'a> {
    pub policy_id: &'a str,
    pub revision: u64,
    pub digest_sha256: &'a str,
}

#[derive(Debug, Clone, Copy)]
pub struct RegistryPin<'a> {
    pub registry_id: &'a str,
    pub version: u64,
    pub head_hash: &'a str,
}

/// The hybrid authorization that must verify under the ledger lock, in the same transaction as the append. The revocations
/// of the tenant are read after the lock is taken, so a revocation committed before the lock is seen, and a revocation that
/// waits for the lock is serialized after this append (see the linearization point above).
#[derive(Debug, Clone, Copy)]
pub struct AuthorizationGate<'a> {
    pub trust: &'a TrustStore,
    pub times: Times,
    pub action: Action<'a>,
    pub authorization: &'a AuthSigned,
    pub approval: &'a AuthSigned,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct Pins<'a> {
    pub policies: &'a [PolicyPin<'a>],
    pub registry: Option<RegistryPin<'a>>,
    /// When set, the append verifies this authorization under the lock, before anything is written.
    pub authorization: Option<AuthorizationGate<'a>>,
}

/// What the caller asks to record.
#[derive(Debug, Clone, Copy)]
pub struct Request<'a> {
    pub tenant: &'a str,
    pub run_id: &'a str,
    pub event_id: &'a str,
    pub event_type: &'a str,
    /// The canonical event JSON, exactly as hashed into the chain.
    pub event_json: &'a str,
    /// For a consequential event: the human approval it consumes.
    pub consumes_approval: Option<&'a str>,
    /// sha256 of the request as the caller submitted it (before Core stamps fields).
    pub request_digest: &'a str,
    /// The authenticated principal, or empty when the deployment has none.
    pub principal_id: &'a str,
}

/// A recorded event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Appended {
    pub seq: i64,
    pub record_hash: String,
    /// The number of events in the run before this one.
    pub run_events_before: usize,
    /// The signed authorization, for a consequential event that was authorized.
    pub authorization_json: Option<String>,
    /// The database-clock issue time and expiry of that authorization.
    pub issued_at: Option<DateTime<Utc>>,
    pub expires_at: Option<DateTime<Utc>>,
}

/// The stored record that a duplicate event id refers to. Nothing here reaches a client unless the caller is checked against it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stored {
    pub tenant: String,
    pub seq: i64,
    pub record_hash: String,
    pub request_digest: String,
    pub principal_id: String,
    pub authorization_json: Option<String>,
    pub expires_at: Option<DateTime<Utc>>,
    /// The approval this record consumed, if any.
    pub approval_event_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppendError {
    /// The event id is already recorded (in any tenant). Nothing was written.
    Duplicate(Box<Stored>),
    /// The approval was already consumed for this tenant.
    ApprovalConsumed,
    /// The approval is not recorded for this tenant.
    ApprovalNotFound,
    /// The hybrid authorization did not verify under the lock (signature, scope, expiry, revocation, or the linked approval).
    /// Nothing was written; the transaction was rolled back.
    AuthorizationRefused(String),
    /// The caller's policy check refused the event, against the events of the run read under the lock.
    PolicyRejected(String),
    /// The anchor names a newer revision, or another digest at the same revision, than the caller serves.
    AnchorSuperseded(String),
    /// The anchor cannot confirm the revision (missing row, or behind this host).
    AnchorUnavailable(String),
    /// The registry copy this host verified is not the registry head the anchor names. Reload, then retry.
    RegistryStale(String),
    /// The database did not confirm the write, a unique key raced, or signing refused. Nothing was recorded.
    Store(String),
    /// The tenant was retired back to the filesystem. This database no longer serves it. Nothing was recorded.
    TenantRetired,
    /// The durability configuration could not be verified on the primary, so the write is refused. Nothing was recorded.
    DurabilityUnverified(String),
    /// The write may be recorded, but no synchronous standby confirmed its WAL position in time. No authorization is disclosed. The
    /// caller's retry of the same request is idempotent and returns the stored result once the barrier holds.
    DurabilityNotConfirmed(String),
}

/// How long the acknowledgement barrier waits for a synchronous standby to flush the commit. `AIGOV_DB_CONFIRM_TIMEOUT_MS`, default 5000.
fn confirm_timeout() -> std::time::Duration {
    let ms = std::env::var("AIGOV_DB_CONFIRM_TIMEOUT_MS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(5000);
    std::time::Duration::from_millis(ms)
}

/// The acknowledgement barrier. A response that discloses an authorization may be sent only after a synchronous standby has flushed
/// the WAL position that was current at this point, which is at or after the commit. In single_node mode there is no standby, so
/// there is nothing to wait for. The check runs on every disclosing path, including the duplicate path, so a retry cannot disclose
/// an authorization the standby does not hold. A standby that disconnects, or a configuration change that removes the synchronous
/// requirement, leaves the barrier unmet and the response is refused.
async fn confirm_standby_flush(pool: &DbPool, mode: DurabilityMode) -> Result<(), AppendError> {
    if mode == DurabilityMode::SingleNode {
        return Ok(());
    }
    let timeout = confirm_timeout();
    let started = std::time::Instant::now();
    let (lsn,): (String,) = sqlx::query_as("SELECT pg_current_wal_flush_lsn()::text")
        .fetch_one(pool)
        .await
        .map_err(store)?;
    loop {
        let (confirmed,): (i64,) = sqlx::query_as(
            "SELECT count(*)::bigint FROM pg_stat_replication WHERE sync_state IN ('sync', 'quorum') AND flush_lsn >= $1::pg_lsn",
        )
        .bind(&lsn)
        .fetch_one(pool)
        .await
        .map_err(store)?;
        if confirmed >= 1 {
            return Ok(());
        }
        if started.elapsed() >= timeout {
            return Err(AppendError::DurabilityNotConfirmed(format!(
                "no synchronous standby confirmed WAL position {lsn} within {} ms; nothing is disclosed, retry the same request",
                timeout.as_millis()
            )));
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
}

/// How the database ledger is made durable.
///
/// `Sync` (the default, and the only mode that supports authorization HA): every append verifies, on the primary, that commits wait
/// for a synchronous standby and that one is streaming. If not, the append is refused. Nothing falls back to asynchronous commits.
///
/// `SingleNode`: explicitly no standby. A commit is durable on this server only. This is not zero-loss high availability and is not
/// a failover configuration. It must be chosen deliberately with `AIGOV_DB_DURABILITY=single_node`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DurabilityMode {
    Sync,
    SingleNode,
}

/// Reads `AIGOV_DB_DURABILITY`. Unset or empty means `Sync`. Any other unknown value is an error, so it refuses rather than guessing.
pub fn durability_mode_from_env() -> Result<DurabilityMode, String> {
    match std::env::var("AIGOV_DB_DURABILITY") {
        Err(_) => Ok(DurabilityMode::Sync),
        Ok(v) => match v.trim() {
            "" | "sync" => Ok(DurabilityMode::Sync),
            "single_node" => Ok(DurabilityMode::SingleNode),
            other => Err(format!(
                "AIGOV_DB_DURABILITY={other:?} is not a known mode (use sync or single_node)"
            )),
        },
    }
}

/// Verifies, on the connected server and inside the append transaction, the durability configuration for `mode`.
async fn verify_durability(
    conn: &mut sqlx::PgConnection,
    mode: DurabilityMode,
) -> Result<(), AppendError> {
    let unverified = |m: String| AppendError::DurabilityUnverified(m);
    let (in_recovery,): (bool,) = sqlx::query_as("SELECT pg_is_in_recovery()")
        .fetch_one(&mut *conn)
        .await
        .map_err(store)?;
    if in_recovery {
        return Err(unverified(
            "this server is a standby; it does not issue authorizations".to_string(),
        ));
    }
    let (sync_commit,): (String,) = sqlx::query_as("SHOW synchronous_commit")
        .fetch_one(&mut *conn)
        .await
        .map_err(store)?;
    if !matches!(sync_commit.as_str(), "on" | "remote_write" | "remote_apply") {
        return Err(unverified(format!(
            "synchronous_commit is {sync_commit:?}: commits would be acknowledged without a standby copy"
        )));
    }
    if mode == DurabilityMode::Sync {
        let (names,): (String,) = sqlx::query_as("SHOW synchronous_standby_names")
            .fetch_one(&mut *conn)
            .await
            .map_err(store)?;
        if names.trim().is_empty() {
            return Err(unverified(
                "synchronous_standby_names is empty: no standby is required to acknowledge a commit".to_string(),
            ));
        }
        let (streaming_sync,): (i64,) =
            sqlx::query_as("SELECT count(*)::bigint FROM pg_stat_replication WHERE sync_state IN ('sync', 'quorum')")
                .fetch_one(&mut *conn)
                .await
                .map_err(store)?;
        if streaming_sync == 0 {
            return Err(unverified(
                "no synchronous standby is streaming: refusing rather than committing without one"
                    .to_string(),
            ));
        }
    }
    Ok(())
}

/// The result of signing an authorization inside the transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signed {
    pub authorization_json: String,
    pub expires_at: DateTime<Utc>,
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
pub async fn events_for_run(
    pool: &DbPool,
    tenant: &str,
    run_id: &str,
) -> Result<Vec<EvidenceEvent>, String> {
    let rows: Vec<(String,)> = sqlx::query_as(
        "SELECT event_json FROM ledger_events WHERE tenant_id = $1 AND run_id = $2 ORDER BY seq",
    )
    .bind(tenant)
    .bind(run_id)
    .fetch_all(pool)
    .await
    .map_err(|e| format!("ledger read failed: {e}"))?;
    let mut events: Vec<EvidenceEvent> = rows
        .into_iter()
        .map(|(json,)| {
            serde_json::from_str::<EvidenceEvent>(&json)
                .map_err(|e| format!("ledger record is not an event: {e}"))
        })
        .collect::<Result<_, _>>()?;
    // The same order as the file ledger's readers, so exports and verdicts agree across backends.
    events.sort_by(crate::bundle::stable_event_order);
    Ok(events)
}

/// The database clock, read outside any transaction.
pub async fn database_now(pool: &DbPool) -> Result<DateTime<Utc>, String> {
    let (now,): (DateTime<Utc>,) = sqlx::query_as("SELECT clock_timestamp()")
        .fetch_one(pool)
        .await
        .map_err(|e| format!("database clock unavailable: {e}"))?;
    Ok(now)
}

/// Append one event with a fixed event JSON (`req.event_json`). See `append_stamped`.
pub async fn append<C, F>(
    pool: &DbPool,
    req: Request<'_>,
    pins: Pins<'_>,
    check: C,
    sign: Option<F>,
) -> Result<Appended, AppendError>
where
    C: FnOnce(&[EvidenceEvent]) -> Result<(), String>,
    F: FnOnce(&str, DateTime<Utc>) -> Result<Signed, String>,
{
    let fixed = req.event_json.to_string();
    append_stamped(pool, req, pins, check, move |_| Ok(fixed), sign).await
}

/// Append one event for one tenant under the pins. `check` runs under the lock against the run's events. `stamp` produces the final
/// event JSON from the database issue time at the linearization point, before the record is hashed (so a field that depends on the
/// database clock is recorded with the same time as the authorization). `req.event_json` is ignored by this function. `sign` runs
/// after the record is chained, with the record hash and the database issue time.
pub async fn append_stamped<C, S, F>(
    pool: &DbPool,
    req: Request<'_>,
    pins: Pins<'_>,
    check: C,
    stamp: S,
    sign: Option<F>,
) -> Result<Appended, AppendError>
where
    C: FnOnce(&[EvidenceEvent]) -> Result<(), String>,
    S: FnOnce(DateTime<Utc>) -> Result<String, String>,
    F: FnOnce(&str, DateTime<Utc>) -> Result<Signed, String>,
{
    let mut tx = pool.begin().await.map_err(store)?;
    let mode = durability_mode_from_env().map_err(AppendError::DurabilityUnverified)?;
    verify_durability(&mut tx, mode).await?;
    if mode == DurabilityMode::Sync {
        // The standby is awaited by the acknowledgement barrier after the commit, which has a timeout. A commit that waits for the
        // standby inside PostgreSQL has no timeout: with a frozen standby it never returns, and the request never gets an answer (measured:
        // statement_timeout does not interrupt it). The disclosure rule is unchanged: nothing is disclosed until a synchronous standby has
        // flushed the WAL position of this commit. A commit that is not yet on the standby is not disclosed, so a failover before the
        // standby has it leaves no disclosed authorization behind.
        sqlx::query("SET LOCAL synchronous_commit = local")
            .execute(&mut *tx)
            .await
            .map_err(store)?;
    }

    sqlx::query("INSERT INTO ledger_heads (tenant_id, seq, head_hash) VALUES ($1, 0, $2) ON CONFLICT (tenant_id) DO NOTHING")
        .bind(req.tenant)
        .bind(GENESIS)
        .execute(&mut *tx)
        .await
        .map_err(store)?;
    // 1. The tenant's tail, and the linearization point. The clock is read after the lock is held.
    let (head_seq, head_hash): (i64, String) =
        sqlx::query_as("SELECT seq, head_hash FROM ledger_heads WHERE tenant_id = $1 FOR UPDATE")
            .bind(req.tenant)
            .fetch_one(&mut *tx)
            .await
            .map_err(store)?;
    let (now,): (DateTime<Utc>,) = sqlx::query_as("SELECT clock_timestamp()")
        .fetch_one(&mut *tx)
        .await
        .map_err(store)?;
    crash_point("pg_after_lock");
    // The tenant's cutover state, read under the head lock: a retirement (which takes the same lock) is either already visible here,
    // or waits for this transaction.
    let retired: Option<(String,)> = sqlx::query_as(
        "SELECT state FROM tenant_cutover_log WHERE tenant_id = $1 ORDER BY seq DESC LIMIT 1",
    )
    .bind(req.tenant)
    .fetch_optional(&mut *tx)
    .await
    .map_err(store)?;
    if matches!(retired, Some((ref s,)) if s == "retired") {
        return Err(AppendError::TenantRetired);
    }

    // 2. The pins. Shared locks: a commit that moves an anchor waits for this transaction.
    for pin in pins.policies {
        let row: Option<(i64, String)> = sqlx::query_as("SELECT revision, digest_sha256 FROM policy_revision_anchor WHERE policy_id = $1 FOR SHARE")
            .bind(pin.policy_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| AppendError::AnchorUnavailable(format!("policy anchor read failed: {e}")))?;
        let Some((anchored, digest)) = row else {
            return Err(AppendError::AnchorUnavailable(format!(
                "no policy revision anchor row for {}",
                pin.policy_id
            )));
        };
        let anchored = u64::try_from(anchored).map_err(|_| {
            AppendError::AnchorUnavailable(format!(
                "anchored revision for {} is negative",
                pin.policy_id
            ))
        })?;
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
        let row: Option<(i64, String)> = sqlx::query_as(
            "SELECT seq, head_hash FROM key_registry_anchor WHERE registry_id = $1 FOR SHARE",
        )
        .bind(reg.registry_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| AppendError::AnchorUnavailable(format!("registry anchor read failed: {e}")))?;
        let Some((seq, anchored_head)) = row else {
            return Err(AppendError::AnchorUnavailable(
                "no key registry anchor row".to_string(),
            ));
        };
        if u64::try_from(seq).ok() != Some(reg.version) || anchored_head != reg.head_hash {
            return Err(AppendError::RegistryStale(format!(
                "the registry copy at sequence {} does not match the anchor at sequence {}",
                reg.version, seq
            )));
        }
    }

    // 3. Duplicate event ids within this tenant only. Another tenant's event id never matches (migration 0009).
    //    The stored record is returned for the caller to check.
    let existing: Option<(String, i64, String, String, String)> = sqlx::query_as(
        "SELECT tenant_id, seq, record_hash, request_digest, principal_id FROM ledger_events WHERE tenant_id = $1 AND event_id = $2",
    )
    .bind(req.tenant)
    .bind(req.event_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(store)?;
    if let Some((tenant, seq, record_hash, request_digest, principal_id)) = existing {
        let auth: Option<(String, Option<DateTime<Utc>>)> =
            sqlx::query_as("SELECT authorization_json, expires_at FROM issued_authorizations WHERE tenant_id = $1 AND event_id = $2")
                .bind(&tenant)
                .bind(req.event_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(store)?;
        let approval: Option<(String,)> =
            sqlx::query_as("SELECT approval_event_id FROM approval_consumptions WHERE tenant_id = $1 AND consumed_by_seq = $2")
                .bind(&tenant)
                .bind(seq)
                .fetch_optional(&mut *tx)
                .await
                .map_err(store)?;
        let stored = Stored {
            tenant,
            seq,
            record_hash,
            request_digest,
            principal_id,
            authorization_json: auth.as_ref().map(|a| a.0.clone()),
            expires_at: auth.and_then(|a| a.1),
            approval_event_id: approval.map(|a| a.0),
        };
        if stored.authorization_json.is_some() {
            // Disclosing a stored authorization requires the same barrier as a fresh one. Release the head lock first.
            drop(tx);
            confirm_standby_flush(pool, mode).await?;
        }
        return Err(AppendError::Duplicate(Box::new(stored)));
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
    let mut run_events: Vec<EvidenceEvent> = rows
        .iter()
        .map(|(json,)| {
            serde_json::from_str::<EvidenceEvent>(json)
                .map_err(|e| AppendError::Store(format!("ledger record is not an event: {e}")))
        })
        .collect::<Result<_, _>>()?;
    run_events.sort_by(crate::bundle::stable_event_order);
    let run_events_before = run_events.len();
    check(&run_events).map_err(AppendError::PolicyRejected)?;

    let next_seq = head_seq + 1;
    let event_json = stamp(now).map_err(AppendError::Store)?;
    // The stamped record must name the event the request names: the duplicate check and the approval gate use req.event_id and
    // req.event_type, so a mismatch would chain one identity and index another. Refused here, inside the transaction, so nothing is recorded.
    let stamped: serde_json::Value = serde_json::from_str(&event_json)
        .map_err(|e| AppendError::Store(format!("stamped event is not JSON: {e}")))?;
    if stamped.get("event_id").and_then(|v| v.as_str()) != Some(req.event_id)
        || stamped.get("event_type").and_then(|v| v.as_str()) != Some(req.event_type)
    {
        return Err(AppendError::Store(
            "stamped event does not carry the request's event_id and event_type".to_string(),
        ));
    }
    // 3b. The hybrid authorization, verified under the lock. Revocations are read here, after the head lock, in this transaction.
    // A refusal returns before any write; dropping the transaction rolls it back.
    if let Some(g) = pins.authorization {
        let rows: Vec<(String,)> = sqlx::query_as(
            "SELECT revocation_json FROM authorization_revocations WHERE tenant_id = $1 ORDER BY revocation_id",
        )
        .bind(req.tenant)
        .fetch_all(&mut *tx)
        .await
        .map_err(store)?;
        // Approval revocations recorded for this tenant, read under the same lock as the promotion.
        let approval_revocations: Vec<(String,)> = sqlx::query_as(
            "SELECT event_json FROM ledger_events WHERE tenant_id = $1 AND event_type = 'human_approval_revoked' ORDER BY seq",
        )
        .bind(req.tenant)
        .fetch_all(&mut *tx)
        .await
        .map_err(store)?;
        let presented_approval = g.approval.payload["approval_id"].as_str().unwrap_or_default();
        for (json,) in approval_revocations {
            let v: serde_json::Value = serde_json::from_str(&json)
                .map_err(|e| AppendError::AuthorizationRefused(format!("revocation record unreadable: {e}")))?;
            if v["payload"]["approval_id"].as_str() == Some(presented_approval) {
                return Err(AppendError::AuthorizationRefused("approval_revoked".to_string()));
            }
        }
        let mut revoked = std::collections::HashSet::new();
        for (json,) in rows {
            let v: serde_json::Value = serde_json::from_str(&json)
                .map_err(|e| AppendError::AuthorizationRefused(format!("revocation store unreadable: {e}")))?;
            let stored = AuthSigned { envelope: v["envelope"].clone(), payload: v["payload"].clone() };
            revoked.extend(
                revoked_ids(&stored, g.trust, g.times.now, g.times.key_time, req.tenant)
                    .map_err(AppendError::AuthorizationRefused)?,
            );
        }
        verify_authorization(
            g.authorization,
            g.approval,
            g.trust,
            g.times,
            &g.action,
            &KnownState { revoked, consumed: std::collections::HashSet::new() },
        )
        .map_err(AppendError::AuthorizationRefused)?;
    }

    // 3c. An approval revocation is refused once the approval has authorized an operation. Checked under the lock.
    if req.event_type == "human_approval_revoked" {
        let approval_id = serde_json::from_str::<serde_json::Value>(req.event_json)
            .ok()
            .and_then(|v| v["payload"]["approval_id"].as_str().map(str::to_string))
            .unwrap_or_default();
        let consumed: Option<(String,)> =
            sqlx::query_as("SELECT approval_event_id FROM approval_consumptions WHERE tenant_id = $1 AND approval_event_id = $2")
                .bind(req.tenant)
                .bind(&approval_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(store)?;
        if consumed.is_some() {
            return Err(AppendError::PolicyRejected("approval_consumed_not_revocable".to_string()));
        }
    }

    // 4. The single-use gate.
    if let Some(approval) = req.consumes_approval {
        let found: Option<(String,)> =
            sqlx::query_as("SELECT event_id FROM ledger_events WHERE tenant_id = $1 AND event_id = $2 AND event_type = 'human_approved'")
                .bind(req.tenant)
                .bind(approval)
                .fetch_optional(&mut *tx)
                .await
                .map_err(store)?;
        if found.is_none() {
            return Err(AppendError::ApprovalNotFound);
        }
        let consumed = sqlx::query("INSERT INTO approval_consumptions (tenant_id, approval_event_id, consumed_by_seq) VALUES ($1, $2, $3)")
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

    // 5. The chain.
    let hash = record_hash(&head_hash, &event_json);
    let inserted = sqlx::query(
        "INSERT INTO ledger_events (tenant_id, seq, event_id, prev_hash, record_hash, event_json, event_type, run_id, request_digest, principal_id) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
    )
    .bind(req.tenant)
    .bind(next_seq)
    .bind(req.event_id)
    .bind(&head_hash)
    .bind(&hash)
    .bind(&event_json)
    .bind(req.event_type)
    .bind(req.run_id)
    .bind(req.request_digest)
    .bind(req.principal_id)
    .execute(&mut *tx)
    .await;
    match inserted {
        Ok(_) => {}
        // Another tenant recorded this event id after our check. Nothing is written; a retry is then answered as a duplicate.
        Err(e) if is_unique_violation(&e) => {
            return Err(AppendError::Store(
                "event id recorded concurrently; retry".to_string(),
            ))
        }
        Err(e) => return Err(store(e)),
    }
    sqlx::query(
        "UPDATE ledger_heads SET seq = $2, head_hash = $3, updated_at = now() WHERE tenant_id = $1",
    )
    .bind(req.tenant)
    .bind(next_seq)
    .bind(&hash)
    .execute(&mut *tx)
    .await
    .map_err(store)?;

    // 6. The authorization, signed before commit, with the database issue time.
    let mut authorization_json = None;
    let mut expires_at = None;
    if let Some(sign) = sign {
        let signed =
            sign(&hash, now).map_err(|e| AppendError::Store(format!("signing refused: {e}")))?;
        sqlx::query(
            "INSERT INTO issued_authorizations (tenant_id, event_id, authorization_json, issued_at, expires_at, principal_id) \
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(req.tenant)
        .bind(req.event_id)
        .bind(&signed.authorization_json)
        .bind(now)
        .bind(signed.expires_at)
        .bind(req.principal_id)
        .execute(&mut *tx)
        .await
        .map_err(store)?;
        authorization_json = Some(signed.authorization_json);
        expires_at = Some(signed.expires_at);
    }

    crash_point("pg_before_commit");
    // 7. Commit last. Until this returns, nothing is visible to any host.
    tx.commit().await.map_err(store)?;
    crash_point("pg_after_commit");
    // The record is committed. Before its authorization is disclosed, a synchronous standby must hold it.
    confirm_standby_flush(pool, mode).await?;
    Ok(Appended {
        seq: next_seq,
        record_hash: hash,
        run_events_before,
        issued_at: expires_at.map(|_| now),
        authorization_json,
        expires_at,
    })
}

/// Verify one tenant's chain from the database, in sequence order. Returns the record count.
pub async fn verify_chain(pool: &DbPool, tenant: &str) -> Result<i64, String> {
    let rows: Vec<(i64, String, String, String)> = sqlx::query_as("SELECT seq, prev_hash, record_hash, event_json FROM ledger_events WHERE tenant_id = $1 ORDER BY seq")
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

/// The chain positions of a run's records, from the database (the database counterpart of `audit_export::chain_refs_from_file`).
pub async fn chain_refs_for_run(
    pool: &DbPool,
    tenant: &str,
    run_id: &str,
) -> Result<Vec<crate::audit_export::ChainRef>, String> {
    let rows: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT event_id, prev_hash, record_hash FROM ledger_events WHERE tenant_id = $1 AND run_id = $2 ORDER BY seq",
    )
    .bind(tenant)
    .bind(run_id)
    .fetch_all(pool)
    .await
    .map_err(|e| format!("ledger read failed: {e}"))?;
    Ok(rows
        .into_iter()
        .map(
            |(event_id, prev_hash, record_hash)| crate::audit_export::ChainRef {
                event_id,
                prev_hash,
                record_hash,
            },
        )
        .collect())
}

/// The latest cutover state of a tenant in this database: `Some("database")`, `Some("retired")`, or `None` when the tenant was never
/// migrated (a database-native tenant).
pub async fn cutover_state(pool: &DbPool, tenant: &str) -> Result<Option<String>, String> {
    let row: Option<(String,)> = sqlx::query_as(
        "SELECT state FROM tenant_cutover_log WHERE tenant_id = $1 ORDER BY seq DESC LIMIT 1",
    )
    .bind(tenant)
    .fetch_optional(pool)
    .await
    .map_err(|e| format!("cutover state read failed: {e}"))?;
    Ok(row.map(|r| r.0))
}

/// One record of a run as stored, for a read-only snapshot.
#[derive(Debug, Clone)]
pub struct SnapshotRecord {
    pub seq: i64,
    pub event_json: String,
    pub prev_hash: String,
    pub record_hash: String,
}

/// A run's records and the tenant's ledger head, read in ONE read-only, repeatable-read transaction. Both come from the same
/// committed state of the ledger: the head is never newer or older than the records it is reported with.
#[derive(Debug, Clone)]
pub struct RunSnapshot {
    pub head_seq: i64,
    pub head_hash: String,
    pub records: Vec<SnapshotRecord>,
}

pub async fn run_snapshot(pool: &DbPool, tenant: &str, run_id: &str) -> Result<RunSnapshot, String> {
    let mut tx = pool.begin().await.map_err(|e| format!("snapshot transaction failed: {e}"))?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .execute(&mut *tx)
        .await
        .map_err(|e| format!("snapshot transaction failed: {e}"))?;
    let head: Option<(i64, String)> = sqlx::query_as("SELECT seq, head_hash FROM ledger_heads WHERE tenant_id = $1")
        .bind(tenant)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| format!("snapshot read failed: {e}"))?;
    let rows: Vec<(i64, String, String, String)> = sqlx::query_as(
        "SELECT seq, event_json, prev_hash, record_hash FROM ledger_events WHERE tenant_id = $1 AND run_id = $2 ORDER BY seq",
    )
    .bind(tenant)
    .bind(run_id)
    .fetch_all(&mut *tx)
    .await
    .map_err(|e| format!("snapshot read failed: {e}"))?;
    // The head must name a stored record of this same snapshot. A head that does not match its record is refused, never reported.
    // A tenant that has never appended has no head and no records: an empty snapshot, not an error.
    let Some((head_seq, head_hash)) = head else {
        tx.commit().await.map_err(|e| format!("snapshot transaction failed: {e}"))?;
        return Ok(RunSnapshot { head_seq: 0, head_hash: String::new(), records: Vec::new() });
    };
    let head_row: Option<(String,)> =
        sqlx::query_as("SELECT record_hash FROM ledger_events WHERE tenant_id = $1 AND seq = $2")
            .bind(tenant)
            .bind(head_seq)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| format!("snapshot read failed: {e}"))?;
    tx.commit().await.map_err(|e| format!("snapshot transaction failed: {e}"))?;
    match head_row {
        Some((h,)) if h == head_hash => {}
        _ => return Err("snapshot inconsistent: the ledger head does not match its record".to_string()),
    }
    Ok(RunSnapshot {
        head_seq,
        head_hash,
        records: rows
            .into_iter()
            .map(|(seq, event_json, prev_hash, record_hash)| SnapshotRecord { seq, event_json, prev_hash, record_hash })
            .collect(),
    })
}
