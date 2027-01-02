//! The trust manifest's freshness anchor in the deployment's PostgreSQL database (docs/architecture/adr-trust-manifest.md, sections 4
//! and 11). The anchor is one row; each accepted transition writes the row and an append-only transition record in one transaction, under
//! a row lock. The version rule is `trust_manifest::transition`; this module only stores and locks.
//!
//! The database refuses a lowering of the anchor's version outside a reset (migration 0016), so the rule holds even if a caller is wrong.
//! What it does not do: protect against a rollback of the database together with the manifest file (see the ADR, section 7).

use crate::trust_manifest::{transition, Accepted, Anchor, Refusal, Transition};
use sqlx::{PgPool, Row};

/// Why an accepted manifest did not move the anchor.
#[derive(Debug)]
pub enum AcceptError {
    /// The version rule refused the manifest. Nothing was written.
    Refused(Refusal),
    /// The database could not complete the transition. Nothing was written: the transaction rolled back.
    Storage(String),
    /// The durability configuration could not be confirmed (a synchronous mode with no synchronous standby streaming, or an unknown
    /// mode). Nothing was written.
    Durability(String),
}

impl AcceptError {
    pub fn code(&self) -> &'static str {
        match self {
            AcceptError::Refused(r) => r.code(),
            AcceptError::Storage(_) => "TRUST_ANCHOR_UNAVAILABLE",
            AcceptError::Durability(_) => "DURABILITY_UNVERIFIED",
        }
    }

    /// The reason for the operator, where the refusal has one beyond its code.
    pub fn detail(&self) -> String {
        match self {
            AcceptError::Refused(r) => r.code().to_string(),
            AcceptError::Storage(m) | AcceptError::Durability(m) => m.clone(),
        }
    }
}

fn storage(e: sqlx::Error) -> AcceptError {
    AcceptError::Storage(e.to_string())
}

/// The anchor as stored, or `None` before the bootstrap.
pub async fn read_anchor(pool: &PgPool) -> Result<Option<Anchor>, String> {
    let row = sqlx::query("SELECT version, digest FROM trust_anchor WHERE singleton = 1")
        .fetch_optional(pool)
        .await
        .map_err(|e| e.to_string())?;
    Ok(row.map(|r| Anchor {
        version: r.get::<i64, _>("version") as u64,
        digest: r.get::<String, _>("digest"),
    }))
}

/// Apply one accepted manifest. `bootstrap` is the operator's configured first version and digest. `actor` and `reason` are recorded
/// with the transition. Returns the transition applied; an unchanged anchor writes nothing.
pub async fn accept(
    pool: &PgPool,
    bootstrap: &Anchor,
    accepted: &Accepted,
    actor: &str,
    reason: &str,
) -> Result<Transition, AcceptError> {
    // The anchor is a write like any other: in a synchronous mode it is refused, before anything is written, when no standby can
    // confirm it (otherwise the commit waits inside PostgreSQL for a standby that does not exist, and startup never returns).
    crate::pg_ledger::durability_gate(pool).await.map_err(AcceptError::Durability)?;
    let mut tx = pool.begin().await.map_err(storage)?;
    let row = sqlx::query("SELECT version, digest FROM trust_anchor WHERE singleton = 1 FOR UPDATE")
        .fetch_optional(&mut *tx)
        .await
        .map_err(storage)?;
    let anchor = row.map(|r| Anchor {
        version: r.get::<i64, _>("version") as u64,
        digest: r.get::<String, _>("digest"),
    });
    let applied = transition(anchor.as_ref(), bootstrap, accepted).map_err(AcceptError::Refused)?;
    match &applied {
        Transition::Unchanged => {}
        Transition::Bootstrapped => {
            sqlx::query("INSERT INTO trust_anchor (singleton, version, digest) VALUES (1, $1, $2)")
                .bind(accepted.version as i64)
                .bind(&accepted.digest)
                .execute(&mut *tx)
                .await
                .map_err(storage)?;
            record(&mut tx, "bootstrap", accepted, actor, reason).await?;
        }
        Transition::Advanced { .. } => {
            sqlx::query("UPDATE trust_anchor SET version = $1, digest = $2, accepted_at = now() WHERE singleton = 1")
                .bind(accepted.version as i64)
                .bind(&accepted.digest)
                .execute(&mut *tx)
                .await
                .map_err(storage)?;
            record(&mut tx, "advance", accepted, actor, reason).await?;
        }
    }
    tx.commit().await.map_err(storage)?;
    Ok(applied)
}

async fn record(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    kind: &str,
    accepted: &Accepted,
    actor: &str,
    reason: &str,
) -> Result<(), AcceptError> {
    sqlx::query(
        "INSERT INTO trust_transitions (kind, version, digest, previous_digest, actor, reason) VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(kind)
    .bind(accepted.version as i64)
    .bind(&accepted.digest)
    .bind(accepted.previous_digest.as_deref())
    .bind(actor)
    .bind(reason)
    .execute(&mut **tx)
    .await
    .map_err(storage)?;
    Ok(())
}
