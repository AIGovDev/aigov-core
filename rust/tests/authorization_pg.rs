//! Commit-time enforcement of hybrid-signed authorizations against a real PostgreSQL ledger (opt-in, `--ignored`).
//! Requires AIGOV_TEST_PG_ADMIN_URL (a disposable database is created per test).
mod common;

use aigov_audit::authorization_hybrid::{
    args_binding, build_approval, build_approval_revocation, build_authorization, build_revocation,
    sign_approval, sign_approval_revocation, sign_authorization, sign_revocation, Action,
    AuthorizationFields, Signed, Times,
};
use aigov_audit::pg_authorization::{
    append_authorized_checked, append_revocation_evidence, reconcile_approval_revocation_evidence, record_approval_revocation,
    Commit as PgCommit,
};
use aigov_audit::pg_ledger::CheckInput;
use aigov_audit::crypto_trust::{load_trust, public_keys_for_seeds, TrustStore};
use aigov_audit::db;
use aigov_audit::ledger_checkpoint::CheckpointSigner;
use aigov_audit::pg_authorization::{
    append_authorized, record_approval, record_revocation, Commit, Presented, Refusal,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use sqlx::postgres::PgPoolOptions;

const CORE: ([u8; 32], [u8; 32]) = ([0x71; 32], [0x72; 32]);
const APPROVER: ([u8; 32], [u8; 32]) = ([0x73; 32], [0x74; 32]);
const REVOKER: ([u8; 32], [u8; 32]) = ([0x75; 32], [0x76; 32]);
const T2_CORE: ([u8; 32], [u8; 32]) = ([0x77; 32], [0x78; 32]);
const APPROVAL_REVOKER: ([u8; 32], [u8; 32]) = ([0x79; 32], [0x7a; 32]);
/// The event's own timestamp field. It is not an authority time: the ledger and the authorization checks never read it.
const EVENT_TS: &str = "2029-12-31T12:00:00Z";

/// Canonical UTC text for `base + offset_secs`. Fixtures are built relative to the database clock, read at the start of each test,
/// so validity does not depend on when the suite runs.
fn ts(base: DateTime<Utc>, offset_secs: i64) -> String {
    (base + chrono::Duration::seconds(offset_secs)).format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

fn key(seeds: ([u8; 32], [u8; 32]), purpose: &str, tenants: &[&str]) -> Value {
    let (e, m) = public_keys_for_seeds(&seeds.0, &seeds.1).unwrap();
    json!({"profile": "hybrid-v1", "ed25519_public_key_base64": STANDARD.encode(e), "ml_dsa_65_public_key_base64": STANDARD.encode(m), "purposes": [purpose], "tenants": tenants, "active_from_utc": "2020-01-01T00:00:00Z", "active_until_utc": null, "revoked_at_utc": null})
}

fn trust() -> TrustStore {
    load_trust(&json!({"schema": "aigov.crypto_trust.v3", "issuers": [
        {"issuer_id": "core", "keys": [key(CORE, "execution_authorization", &["t1"]), key(T2_CORE, "execution_authorization", &["t2"])]},
        {"issuer_id": "approvals", "keys": [key(APPROVER, "human_approval", &["t1"])]},
        {"issuer_id": "revocations", "keys": [key(REVOKER, "authorization_revocation", &["t1"])]},
        {"issuer_id": "approval-revocations", "keys": [key(APPROVAL_REVOKER, "approval_revocation", &["t1"])]},
    ]}))
    .unwrap()
}

fn signer<'a>(
    issuer: &'a str,
    seeds: &'a ([u8; 32], [u8; 32]),
    t: &'a TrustStore,
    created: &'a str,
    base: DateTime<Utc>,
) -> CheckpointSigner<'a> {
    CheckpointSigner {
        issuer_id: issuer,
        signer: issuer,
        created_at_utc: created,
        ed25519_seed: &seeds.0,
        ml_dsa_65_seed: &seeds.1,
        trust: t,
        now: base,
    }
}

/// The verifier's times for a test: the database-relative base for the authority check, and the same base as the key time.
fn times_at(base: DateTime<Utc>) -> Times {
    Times { now: base, key_time: base }
}

struct Fixture {
    base: DateTime<Utc>,
    t: TrustStore,
    hash: String,
    approval: Signed,
    authorization: Signed,
}

fn fixture(base: DateTime<Utc>, id: &str, approval_id: &str) -> Fixture {
    let t = trust();
    let hash = args_binding(&json!({"path": "/tmp/report.txt"})).unwrap();
    let approval = sign_approval(
        &build_approval(
            approval_id,
            "t1",
            "alice",
            "write_file",
            &hash,
            &ts(base, -3600),
            &ts(base, 30 * 86400),
        ),
        &signer("approvals", &APPROVER, &t, &ts(base, -7200), base),
    )
    .unwrap();
    let authorization = sign_authorization(
        &build_authorization(&AuthorizationFields {
            authorization_id: id,
            tenant: "t1",
            run_id: "run-1",
            tool_name: "write_file",
            args_binding_hash: &hash,
            executor_audience: "executor-a",
            approval_id,
            issued_at_utc: &ts(base, -3600),
            expires_at_utc: &ts(base, 3600),
            fencing_epoch: None,
        }),
        &signer("core", &CORE, &t, &ts(base, -7200), base),
    )
    .unwrap();
    Fixture {
        base,
        t,
        hash,
        approval,
        authorization,
    }
}

fn action<'a>(tenant: &'a str, hash: &'a str) -> Action<'a> {
    Action {
        tenant,
        tool_name: "write_file",
        args_binding_hash: hash,
        executor_audience: "executor-a",
    }
}

fn event(id: &str) -> String {
    json!({"event_id": id, "event_type": "consequential_tool_call", "ts_utc": EVENT_TS, "actor": "agent", "system": "exec", "run_id": "t1", "payload": {}}).to_string()
}

async fn fresh() -> (String, sqlx::PgPool, DateTime<Utc>) {
    let url = common::fresh_database_url()
        .await
        .expect("AIGOV_TEST_PG_ADMIN_URL");
    let pool = PgPoolOptions::new()
        .max_connections(6)
        .acquire_timeout(std::time::Duration::from_secs(10))
        .connect(&url)
        .await
        .expect("connect");
    db::run_sqlx_migrations(&pool).await.expect("migrations");
    // The base for every fixture of this test: the database clock, read once.
    let (base,): (DateTime<Utc>,) = sqlx::query_as("SELECT clock_timestamp()")
        .fetch_one(&pool)
        .await
        .expect("database clock");
    (url, pool, base)
}

async fn ledger_count(pool: &sqlx::PgPool, tenant: &str) -> i64 {
    sqlx::query_as::<_, (i64,)>("SELECT COUNT(*) FROM ledger_events WHERE tenant_id = $1")
        .bind(tenant)
        .fetch_one(pool)
        .await
        .unwrap()
        .0
}

async fn commit<'a>(
    pool: &sqlx::PgPool,
    f: &'a Fixture,
    tenant: &'a str,
    event_id: &'a str,
    json: &'a str,
    auth: &'a Signed,
) -> Result<String, Refusal> {
    let act = action(tenant, &f.hash);
    let c = Commit {
        tenant,
        run_id: "run-1",
        event_id,
        event_type: "consequential_tool_call",
        event_json: json,
        action: act,
        trust: &f.t,
        times: times_at(f.base),
    };
    let p = Presented {
        authorization: auth,
        approval: &f.approval,
    };
    append_authorized(pool, &c, &p).await
}

#[tokio::test]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn an_approved_authorization_commits_once_and_a_replay_writes_nothing() {
    let (_, pool, base) = fresh().await;
    let f = fixture(base, "auth-1", "appr-1");
    record_approval(
        &pool,
        "t1",
        &f.approval,
        &f.t,
        times_at(base),
        &action("t1", &f.hash),
    )
    .await
    .unwrap();
    assert_eq!(
        ledger_count(&pool, "t1").await,
        1,
        "the approval is recorded as a ledger event"
    );
    let ev = event("exec-1");
    commit(&pool, &f, "t1", "exec-1", &ev, &f.authorization)
        .await
        .expect("first use commits");
    assert_eq!(ledger_count(&pool, "t1").await, 2);
    assert_eq!(
        commit(
            &pool,
            &f,
            "t1",
            "exec-2",
            &event("exec-2"),
            &f.authorization
        )
        .await
        .unwrap_err(),
        Refusal::Replayed
    );
    assert_eq!(
        ledger_count(&pool, "t1").await,
        2,
        "a replay writes nothing"
    );
}

#[tokio::test]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn a_second_authorization_for_the_same_approval_is_refused() {
    let (_, pool, base) = fresh().await;
    let f = fixture(base, "auth-1", "appr-2");
    record_approval(
        &pool,
        "t1",
        &f.approval,
        &f.t,
        times_at(base),
        &action("t1", &f.hash),
    )
    .await
    .unwrap();
    commit(
        &pool,
        &f,
        "t1",
        "exec-1",
        &event("exec-1"),
        &f.authorization,
    )
    .await
    .unwrap();
    let second = fixture(base, "auth-OTHER", "appr-2");
    let refusal = commit(
        &pool,
        &f,
        "t1",
        "exec-3",
        &event("exec-3"),
        &second.authorization,
    )
    .await
    .unwrap_err();
    assert_eq!(
        refusal,
        Refusal::Replayed,
        "one approval authorizes one call"
    );
    assert_eq!(ledger_count(&pool, "t1").await, 2);
}

#[tokio::test]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn an_authorization_whose_approval_was_not_recorded_writes_nothing() {
    let (_, pool, base) = fresh().await;
    let f = fixture(base, "auth-1", "appr-never");
    let refusal = commit(
        &pool,
        &f,
        "t1",
        "exec-1",
        &event("exec-1"),
        &f.authorization,
    )
    .await
    .unwrap_err();
    assert_eq!(refusal, Refusal::ApprovalNotRecorded);
    assert_eq!(ledger_count(&pool, "t1").await, 0);
}

#[tokio::test]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn a_recorded_revocation_refuses_the_authorization_before_commit() {
    let (_, pool, base) = fresh().await;
    let f = fixture(base, "auth-rev", "appr-rev");
    record_approval(
        &pool,
        "t1",
        &f.approval,
        &f.t,
        times_at(base),
        &action("t1", &f.hash),
    )
    .await
    .unwrap();
    let rev = sign_revocation(
        &build_revocation("rev-1", "t1", &["auth-rev"], ts(base, -600).as_str()),
        &signer("revocations", &REVOKER, &f.t, &ts(base, -7200), base),
    )
    .unwrap();
    record_revocation(&pool, "t1", &rev, &f.t, times_at(base))
        .await
        .unwrap();
    let refusal = commit(
        &pool,
        &f,
        "t1",
        "exec-1",
        &event("exec-1"),
        &f.authorization,
    )
    .await
    .unwrap_err();
    assert_eq!(
        refusal,
        Refusal::Invalid("authorization_revoked".to_string())
    );
    assert_eq!(
        ledger_count(&pool, "t1").await,
        1,
        "only the approval is recorded; the revoked call writes nothing"
    );
}

#[tokio::test]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn a_revocation_for_another_tenant_is_not_stored() {
    let (_, pool, base) = fresh().await;
    let f = fixture(base, "auth-x", "appr-x");
    // The revoker key is scoped to t1; a t2 revocation made with it is refused by the signer, and a raw one by record_revocation.
    assert!(sign_revocation(
        &build_revocation("rev-2", "t2", &["auth-x"], ts(base, -600).as_str()),
        &signer("revocations", &REVOKER, &f.t, &ts(base, -7200), base)
    )
    .is_err());
    let raw = aigov_audit::crypto_trust::sign_envelope(&aigov_audit::crypto_trust::SignRequest {
        purpose: "authorization_revocation",
        issuer_id: "revocations",
        signer: "revocations",
        created_at_utc: &ts(base, -7200),
        expires_at_utc: None,
        payload: &build_revocation("rev-2", "t2", &["auth-x"], ts(base, -600).as_str()),
        ed25519_seed: &REVOKER.0,
        ml_dsa_65_seed: &REVOKER.1,
        trust: &f.t,
        now: base,
        profile: "hybrid-v1",
        policy_bundle_digest: None,
    })
    .unwrap();
    let forged = Signed {
        envelope: raw,
        payload: build_revocation("rev-2", "t2", &["auth-x"], ts(base, -600).as_str()),
    };
    assert!(record_revocation(&pool, "t1", &forged, &f.t, times_at(base))
        .await
        .is_err());
    let n: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM authorization_revocations")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(n.0, 0);
}

#[tokio::test]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn cross_tenant_and_tampered_presentations_write_nothing() {
    let (_, pool, base) = fresh().await;
    let f = fixture(base, "auth-1", "appr-t");
    record_approval(
        &pool,
        "t1",
        &f.approval,
        &f.t,
        times_at(base),
        &action("t1", &f.hash),
    )
    .await
    .unwrap();
    // A t2 executor presenting a t1 authorization.
    let refusal = commit(
        &pool,
        &f,
        "t2",
        "exec-t2",
        &event("exec-t2"),
        &f.authorization,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(refusal, Refusal::Invalid(ref r) if r == "tenant_mismatch"),
        "{refusal:?}"
    );
    // A tampered authorization.
    let mut tampered = f.authorization.clone();
    tampered.payload["executor_audience"] = json!("executor-evil");
    let refusal = commit(
        &pool,
        &f,
        "t1",
        "exec-tamper",
        &event("exec-tamper"),
        &tampered,
    )
    .await
    .unwrap_err();
    assert!(matches!(refusal, Refusal::Invalid(_)), "{refusal:?}");
    assert_eq!(
        ledger_count(&pool, "t1").await,
        1,
        "neither refused call wrote an event"
    );
}

#[tokio::test]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn concurrent_submissions_of_one_authorization_commit_exactly_once() {
    let (url, pool, base) = fresh().await;
    let f = fixture(base, "auth-race", "appr-race");
    record_approval(
        &pool,
        "t1",
        &f.approval,
        &f.t,
        times_at(base),
        &action("t1", &f.hash),
    )
    .await
    .unwrap();
    let mut tasks = Vec::new();
    for h in 0..4 {
        let url = url.clone();
        let f = Fixture {
            base,
            t: trust(),
            hash: f.hash.clone(),
            approval: f.approval.clone(),
            authorization: f.authorization.clone(),
        };
        tasks.push(tokio::spawn(async move {
            let p = PgPoolOptions::new()
                .max_connections(2)
                .connect(&url)
                .await
                .unwrap();
            let ev = event(&format!("exec-race-{h}"));
            commit(
                &p,
                &f,
                "t1",
                &format!("exec-race-{h}"),
                &ev,
                &f.authorization,
            )
            .await
        }));
    }
    let mut ok = 0;
    let mut replayed = 0;
    for t in tasks {
        match t.await.unwrap() {
            Ok(_) => ok += 1,
            Err(Refusal::Replayed) => replayed += 1,
            Err(other) => panic!("unexpected refusal under race: {other:?}"),
        }
    }
    assert_eq!((ok, replayed), (1, 3), "exactly one submission commits");
    assert_eq!(
        ledger_count(&pool, "t1").await,
        2,
        "the approval and one authorized event"
    );
}

/// An approval revocation for `approval_ids`, effective `effective_offset` seconds from the database clock, signed by the
/// approval-revocation key.
fn approval_revocation_artifact(base: DateTime<Utc>, t: &TrustStore, id: &str, approval_ids: &[&str], effective_offset: i64) -> Signed {
    let payload = aigov_audit::authorization_hybrid::build_approval_revocation_with_reason(id, "t1", approval_ids, &ts(base, effective_offset), "withdrawn");
    sign_approval_revocation(
        &payload,
        &signer("approval-revocations", &APPROVAL_REVOKER, t, &ts(base, -7200), base),
    )
    .unwrap()
}

#[tokio::test]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn an_approval_revoked_before_authorization_authorizes_nothing() {
    let (_, pool, base) = fresh().await;
    let f = fixture(base, "auth-ar", "appr-ar");
    record_approval(&pool, "t1", &f.approval, &f.t, times_at(base), &action("t1", &f.hash))
        .await
        .unwrap();
    let rev = approval_revocation_artifact(base, &f.t, "rev-ar-1", &["appr-ar"], -600);
    assert!(record_approval_revocation(&pool, "t1", &rev, &f.t, times_at(base)).await.unwrap());
    let refusal = commit(&pool, &f, "t1", "exec-ar", &event("exec-ar"), &f.authorization)
        .await
        .unwrap_err();
    assert_eq!(refusal, Refusal::Invalid("approval_revoked".to_string()));
    // The approval, and the revocation's own evidence. No authorized event.
    assert_eq!(ledger_count(&pool, "t1").await, 2, "the approval and the revocation evidence; nothing authorized");
}

#[tokio::test]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn an_approval_cannot_be_revoked_after_it_authorized_an_operation() {
    let (_, pool, base) = fresh().await;
    let f = fixture(base, "auth-ac", "appr-ac");
    record_approval(&pool, "t1", &f.approval, &f.t, times_at(base), &action("t1", &f.hash))
        .await
        .unwrap();
    commit(&pool, &f, "t1", "exec-ac", &event("exec-ac"), &f.authorization)
        .await
        .expect("the approval authorizes once");
    let rev = approval_revocation_artifact(base, &f.t, "rev-ac-1", &["appr-ac"], -600);
    let err = record_approval_revocation(&pool, "t1", &rev, &f.t, times_at(base))
        .await
        .unwrap_err();
    assert!(err.contains("approval_consumed"), "{err}");
    assert_eq!(ledger_count(&pool, "t1").await, 2, "the approval and one authorized event; no revocation recorded");
}

/// Ordering under the head lock, made deterministic. The authorized append holds the tenant's head lock inside its policy check, and
/// signals. A revocation of the same approval is started and must wait for that lock. The appender is released. The append commits
/// first, so the revocation is ordered after the consumption and is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn a_revocation_waiting_for_the_head_lock_is_ordered_after_the_consumption() {
    let (_, pool, base) = fresh().await;
    let f = fixture(base, "auth-order", "appr-order");
    record_approval(&pool, "t1", &f.approval, &f.t, times_at(base), &action("t1", &f.hash))
        .await
        .unwrap();
    let (locked_tx, locked_rx) = std::sync::mpsc::channel::<()>();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();

    let appender_pool = pool.clone();
    let auth = f.authorization.clone();
    let approval = f.approval.clone();
    let hash = f.hash.clone();
    let appender = tokio::spawn(async move {
        let t = trust();
        let act = action("t1", &hash);
        let event_json = event("exec-order").to_string();
        let c = PgCommit {
            tenant: "t1",
            run_id: "run-1",
            event_id: "exec-order",
            event_type: "consequential_tool_call",
            event_json: &event_json,
            action: act,
            trust: &t,
            times: times_at(base),
        };
        let p = Presented { authorization: &auth, approval: &approval };
        let policy = move |_input: &CheckInput<'_>| -> Result<(), String> {
            locked_tx.send(()).unwrap();
            release_rx.recv().unwrap();
            Ok(())
        };
        append_authorized_checked(&appender_pool, &c, &p, policy).await
    });

    // Wait until the appender holds the lock, inside its check.
    tokio::task::spawn_blocking(move || locked_rx.recv().unwrap()).await.unwrap();

    let rev = approval_revocation_artifact(base, &trust(), "rev-order", &["appr-order"], -600);
    let revoker_pool = pool.clone();
    let revoker = tokio::spawn(async move {
        record_approval_revocation(&revoker_pool, "t1", &rev, &trust(), times_at(base)).await
    });
    tokio::time::sleep(std::time::Duration::from_millis(400)).await;
    assert!(!revoker.is_finished(), "the revocation must wait for the head lock");

    release_tx.send(()).unwrap();
    let appended = appender.await.unwrap();
    assert!(appended.is_ok(), "the consumption commits first: {appended:?}");
    let revoked = revoker.await.unwrap();
    let err = revoked.unwrap_err();
    assert!(err.contains("approval_consumed"), "{err}");
    assert_eq!(ledger_count(&pool, "t1").await, 2);
}

/// Outbox recovery: a revocation whose authoritative row committed but whose evidence was lost (as after a crash) is recorded by the
/// reconciler exactly once, and a second reconciliation writes nothing.
#[tokio::test]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn a_revocation_whose_evidence_was_lost_is_recorded_once_by_the_reconciler() {
    let (_, pool, base) = fresh().await;
    let f = fixture(base, "auth-rec", "appr-rec");
    record_approval(&pool, "t1", &f.approval, &f.t, times_at(base), &action("t1", &f.hash))
        .await
        .unwrap();
    let rev = approval_revocation_artifact(base, &f.t, "rev-rec", &["appr-rec"], -600);
    // The authority row, written without its evidence: the state after a crash between the two writes.
    sqlx::query("INSERT INTO approval_revocations (tenant_id, revocation_id, revocation_json) VALUES ($1, $2, $3)")
        .bind("t1")
        .bind("rev-rec")
        .bind(json!({"envelope": rev.envelope, "payload": rev.payload}).to_string())
        .execute(&pool)
        .await
        .unwrap();
    let evidence = |pool: sqlx::PgPool| async move {
        sqlx::query_as::<_, (i64,)>("SELECT COUNT(*) FROM ledger_events WHERE tenant_id = 't1' AND event_type = 'human_approval_revoked'")
            .fetch_one(&pool)
            .await
            .unwrap()
            .0
    };
    assert_eq!(evidence(pool.clone()).await, 0, "the evidence is missing before reconciliation");
    assert_eq!(reconcile_approval_revocation_evidence(&pool).await.unwrap(), 1, "one event written");
    assert_eq!(evidence(pool.clone()).await, 1);
    assert_eq!(reconcile_approval_revocation_evidence(&pool).await.unwrap(), 0, "a second run writes nothing");
    assert_eq!(evidence(pool.clone()).await, 1, "still exactly one evidence event");
}

/// The number of `human_approval_revoked` evidence events recorded for a tenant.
async fn evidence_events(pool: &sqlx::PgPool, tenant: &str) -> i64 {
    sqlx::query_as::<_, (i64,)>("SELECT COUNT(*) FROM ledger_events WHERE tenant_id = $1 AND event_type = 'human_approval_revoked'")
        .bind(tenant)
        .fetch_one(pool)
        .await
        .unwrap()
        .0
}

/// A stored revocation with no evidence: the authority row committed, its evidence lost (as after a crash between the two writes).
async fn lose_evidence(pool: &sqlx::PgPool, tenant: &str, id: &str, rev: &Signed) {
    sqlx::query("INSERT INTO approval_revocations (tenant_id, revocation_id, revocation_json) VALUES ($1, $2, $3)")
        .bind(tenant)
        .bind(id)
        .bind(json!({"envelope": rev.envelope, "payload": rev.payload}).to_string())
        .execute(pool)
        .await
        .unwrap();
}

/// Concurrent reconciliations (retries racing each other) insert each revocation's evidence exactly once in total.
#[tokio::test]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn concurrent_reconcilers_insert_each_revocation_evidence_exactly_once() {
    let (_, pool, base) = fresh().await;
    let f = fixture(base, "auth-cc", "appr-cc");
    let r1 = approval_revocation_artifact(base, &f.t, "rev-cc1", &["appr-cc1"], -600);
    let r2 = approval_revocation_artifact(base, &f.t, "rev-cc2", &["appr-cc2"], -600);
    lose_evidence(&pool, "t1", "rev-cc1", &r1).await;
    lose_evidence(&pool, "t1", "rev-cc2", &r2).await;
    let (a, b, c, d) = tokio::join!(
        reconcile_approval_revocation_evidence(&pool),
        reconcile_approval_revocation_evidence(&pool),
        reconcile_approval_revocation_evidence(&pool),
        reconcile_approval_revocation_evidence(&pool),
    );
    let inserted: usize = [a, b, c, d].into_iter().map(|r| r.expect("reconciliation succeeds")).sum();
    assert_eq!(inserted, 2, "each revocation's evidence is inserted by exactly one of the racing reconciliations");
    assert_eq!(evidence_events(&pool, "t1").await, 2, "exactly two evidence events");
}

/// Duplicate delivery: the same evidence delivered twice is recorded once; the second delivery is reported as already recorded.
/// A later reconciliation writes nothing for it.
#[tokio::test]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn duplicate_delivery_of_revocation_evidence_is_recorded_once() {
    let (_, pool, base) = fresh().await;
    let f = fixture(base, "auth-dup", "appr-dup");
    let rev = approval_revocation_artifact(base, &f.t, "rev-dup", &["appr-dup"], -600);
    lose_evidence(&pool, "t1", "rev-dup", &rev).await;
    assert!(append_revocation_evidence(&pool, "t1", &rev).await.expect("first delivery"), "the first delivery inserts");
    assert!(!append_revocation_evidence(&pool, "t1", &rev).await.expect("second delivery"), "the duplicate is already recorded");
    assert_eq!(evidence_events(&pool, "t1").await, 1, "one evidence event after duplicate delivery");
    assert_eq!(reconcile_approval_revocation_evidence(&pool).await.unwrap(), 0, "nothing pending remains");
}

/// Tenant isolation: each tenant's pending evidence is written to that tenant's ledger, and no other tenant's ledger receives it.
#[tokio::test]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn reconciliation_writes_each_tenants_evidence_only_to_that_tenant() {
    let (_, pool, base) = fresh().await;
    let f = fixture(base, "auth-iso", "appr-iso");
    let ra = approval_revocation_artifact(base, &f.t, "rev-ta", &["appr-ta"], -600);
    let rb = approval_revocation_artifact(base, &f.t, "rev-tb", &["appr-tb"], -600);
    lose_evidence(&pool, "t1", "rev-ta", &ra).await;
    lose_evidence(&pool, "t2", "rev-tb", &rb).await;
    assert_eq!(reconcile_approval_revocation_evidence(&pool).await.unwrap(), 2);
    assert_eq!(evidence_events(&pool, "t1").await, 1, "t1 has its own evidence");
    assert_eq!(evidence_events(&pool, "t2").await, 1, "t2 has its own evidence");
    let leaked: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM ledger_events WHERE tenant_id = 't1' AND event_id = 'rev-tb'")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(leaked.0, 0, "t2's revocation evidence never enters t1's ledger");
}

#[tokio::test]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn a_repeat_revocation_of_the_same_approval_writes_nothing_more() {
    // Contract 3.4: a repeat is idempotent (revoked: true, no second write). Two different signed revocations of one approval
    // must leave one revocation row and one revocation evidence event.
    let (_, pool, base) = fresh().await;
    let f = fixture(base, "auth-rr", "appr-rr");
    record_approval(&pool, "t1", &f.approval, &f.t, times_at(base), &action("t1", &f.hash)).await.unwrap();
    let first = approval_revocation_artifact(base, &f.t, "rev-rr-1", &["appr-rr"], -600);
    assert!(record_approval_revocation(&pool, "t1", &first, &f.t, times_at(base)).await.unwrap());
    let second = approval_revocation_artifact(base, &f.t, "rev-rr-2", &["appr-rr"], -300);
    assert!(
        !record_approval_revocation(&pool, "t1", &second, &f.t, times_at(base)).await.unwrap(),
        "a repeat is not a second revocation"
    );
    let rows: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM approval_revocations WHERE tenant_id = 't1'")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(rows.0, 1, "one revocation row for the approval");
    assert_eq!(ledger_count(&pool, "t1").await, 2, "the approval and one revocation evidence event");
}

#[tokio::test]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn a_repeat_revocation_with_a_different_reason_is_a_conflict_and_writes_nothing() {
    // Contract 4.6: the same revocation retried is a replay; a different one under the same approval is refused.
    let (_, pool, base) = fresh().await;
    let f = fixture(base, "auth-rc", "appr-rc");
    record_approval(&pool, "t1", &f.approval, &f.t, times_at(base), &action("t1", &f.hash)).await.unwrap();
    let first = approval_revocation_artifact(base, &f.t, "rev-rc-1", &["appr-rc"], -600);
    assert!(record_approval_revocation(&pool, "t1", &first, &f.t, times_at(base)).await.unwrap());
    let payload = aigov_audit::authorization_hybrid::build_approval_revocation_with_reason(
        "rev-rc-2", "t1", &["appr-rc"], &ts(base, -300), "compromised",
    );
    let other = sign_approval_revocation(&payload, &signer("approval-revocations", &APPROVAL_REVOKER, &f.t, &ts(base, -7200), base)).unwrap();
    let refusal = record_approval_revocation(&pool, "t1", &other, &f.t, times_at(base)).await.unwrap_err();
    assert!(refusal.starts_with("revocation_conflict"), "{refusal}");
    let rows: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM approval_revocations WHERE tenant_id = 't1'")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(rows.0, 1, "the conflicting revocation was not written");
}
