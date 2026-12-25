//! Deterministic concurrency tests for the authorization linearization point on PostgreSQL: revocation before and concurrent
//! with authorization, concurrent consumption of one approval, rollback, process termination, and retry after an ambiguous commit.
//! Requires AIGOV_TEST_PG_ADMIN_URL (a disposable database per test). Run with --ignored.
//! Requires AIGOV_TEST_PG_ADMIN_URL (a disposable database is created per test).
mod common;

use aigov_audit::authorization_hybrid::{
    args_binding, build_approval, build_authorization, build_revocation, sign_approval,
    sign_authorization, sign_revocation, Action, AuthorizationFields, Signed, Times,
};
use aigov_audit::crypto_trust::{load_trust, public_keys_for_seeds, TrustStore};
use aigov_audit::db;
use aigov_audit::ledger_checkpoint::CheckpointSigner;
use aigov_audit::pg_authorization::{
    append_authorized, record_approval, record_revocation, record_revocation_tx, Commit, Presented, Refusal,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use sqlx::postgres::PgPoolOptions;

const CORE: ([u8; 32], [u8; 32]) = ([0x71; 32], [0x72; 32]);
const APPROVER: ([u8; 32], [u8; 32]) = ([0x73; 32], [0x74; 32]);
const REVOKER: ([u8; 32], [u8; 32]) = ([0x75; 32], [0x76; 32]);
const T2_CORE: ([u8; 32], [u8; 32]) = ([0x77; 32], [0x78; 32]);
const NOW: &str = "2030-01-01T00:00:00Z";

fn at(s: &str) -> DateTime<Utc> {
    s.parse().unwrap()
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
    ]}))
    .unwrap()
}

fn signer<'a>(
    issuer: &'a str,
    seeds: &'a ([u8; 32], [u8; 32]),
    t: &'a TrustStore,
) -> CheckpointSigner<'a> {
    CheckpointSigner {
        issuer_id: issuer,
        signer: issuer,
        created_at_utc: "2029-12-31T12:00:00Z",
        ed25519_seed: &seeds.0,
        ml_dsa_65_seed: &seeds.1,
        trust: t,
        now: at("2029-12-31T12:00:00Z"),
    }
}

fn times() -> Times {
    Times {
        now: at(NOW),
        key_time: at(NOW),
    }
}

struct Fixture {
    t: TrustStore,
    hash: String,
    approval: Signed,
    authorization: Signed,
}

fn fixture(id: &str, approval_id: &str) -> Fixture {
    let t = trust();
    let hash = args_binding(&json!({"path": "/tmp/report.txt"})).unwrap();
    let approval = sign_approval(
        &build_approval(
            approval_id,
            "t1",
            "alice",
            "write_file",
            &hash,
            "2029-12-31T12:00:00Z",
            "2030-06-01T00:00:00Z",
        ),
        &signer("approvals", &APPROVER, &t),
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
            issued_at_utc: "2029-12-31T12:00:00Z",
            expires_at_utc: "2030-01-02T00:00:00Z",
        }),
        &signer("core", &CORE, &t),
    )
    .unwrap();
    Fixture {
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
    json!({"event_id": id, "event_type": "consequential_tool_call", "ts_utc": NOW, "actor": "agent", "system": "exec", "run_id": "t1", "payload": {}}).to_string()
}

async fn fresh() -> (String, sqlx::PgPool) {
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
    (url, pool)
}

async fn ledger_count(pool: &sqlx::PgPool, tenant: &str) -> i64 {
    // Counts the authorized operations. The approval itself is a ledger event too, and is not counted here.
    sqlx::query_as::<_, (i64,)>("SELECT COUNT(*) FROM ledger_events WHERE tenant_id = $1 AND event_type = 'consequential_tool_call'")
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
        run_id: tenant,
        event_id,
        event_type: "consequential_tool_call",
        event_json: json,
        request_digest: "digest-of-the-presented-request",
        principal_id: "authorized-executor",
        action: act,
        trust: &f.t,
        times: times(),
    };
    let p = Presented {
        authorization: auth,
        approval: &f.approval,
    };
    append_authorized(pool, &c, &p).await
}


fn commit_for<'a>(tenant: &'a str, event_id: &'a str, json: &'a str, digest: &'a str, f: &'a Fixture) -> Commit<'a> {
    Commit {
        tenant,
        run_id: tenant,
        event_id,
        event_type: "consequential_tool_call",
        event_json: json,
        request_digest: digest,
        principal_id: "authorized-executor",
        action: action(tenant, &f.hash),
        trust: &f.t,
        times: times(),
    }
}

/// Waits until at least one session is blocked on a lock (the authorization is queued behind the head lock).
async fn wait_for_a_lock_waiter(pool: &sqlx::PgPool) {
    for _ in 0..200 {
        let n: i64 = sqlx::query_scalar("SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock' AND datname = current_database()")
            .fetch_one(pool)
            .await
            .unwrap();
        if n >= 1 {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    panic!("the authorization never queued behind the head lock");
}

#[tokio::test]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn revocation_committed_before_authorization_refuses_it_and_writes_nothing() {
    let (_url, pool) = fresh().await;
    let f = fixture("auth-rev-before", "ha-rev-before");
    let json = event("ev-rev-before");
    let t1 = "t1";
    record_approval(&pool, t1, &f.approval, &f.t, times(), &action(t1, &f.hash)).await.unwrap();
    let revocation = sign_revocation(
        &build_revocation("rev-before", t1, &["auth-rev-before"], "2029-12-31T13:00:00Z"),
        &signer("revocations", &REVOKER, &f.t),
    )
    .unwrap();
    record_revocation(&pool, t1, &revocation, &f.t, times()).await.unwrap();
    let before = ledger_count(&pool, t1).await;
    let r = append_authorized(&pool, &commit_for(t1, "ev-rev-before", &json, "d-1", &f), &Presented { authorization: &f.authorization, approval: &f.approval }).await;
    assert_eq!(r, Err(Refusal::Invalid("authorization_revoked".to_string())));
    assert_eq!(ledger_count(&pool, t1).await, before, "a revoked authorization writes nothing");
}

#[tokio::test]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn revocation_concurrent_with_authorization_is_serialized_at_the_head_lock() {
    // The revocation holds the tenant's head lock and has not committed. The authorization queues behind it. When the
    // revocation commits, the authorization must see it: the check and the write happen under the lock it waited for.
    let (_url, pool) = fresh().await;
    let f = fixture("auth-race", "ha-race");
    let t1 = "t1";
    record_approval(&pool, t1, &f.approval, &f.t, times(), &action(t1, &f.hash)).await.unwrap();
    let revocation = sign_revocation(
        &build_revocation("rev-race", t1, &["auth-race"], "2029-12-31T13:00:00Z"),
        &signer("revocations", &REVOKER, &f.t),
    )
    .unwrap();
    let mut holder = pool.begin().await.unwrap();
    record_revocation_tx(&mut holder, t1, &revocation, &f.t, times()).await.unwrap();

    let pool2 = pool.clone();
    let auth = f.authorization.clone();
    let approval = f.approval.clone();
    let hash = f.hash.clone();
    let json2 = event("ev-race");
    let task = tokio::spawn(async move {
        let f2 = Fixture { t: trust(), hash, approval: approval.clone(), authorization: auth.clone() };
        let c = commit_for(t1, "ev-race", &json2, "d-race", &f2);
        let p = Presented { authorization: &auth, approval: &approval };
        append_authorized(&pool2, &c, &p).await
    });
    wait_for_a_lock_waiter(&pool).await;
    holder.commit().await.unwrap();
    let r = task.await.unwrap();
    assert_eq!(r, Err(Refusal::Invalid("authorization_revoked".to_string())), "the revocation that committed first is seen");
    assert_eq!(ledger_count(&pool, t1).await, 0, "nothing is written by the refused authorization");
}

#[tokio::test]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn authorization_committed_before_a_revocation_stays_valid_and_the_revocation_does_not_rewrite_history() {
    let (_url, pool) = fresh().await;
    let f = fixture("auth-then-rev", "ha-then-rev");
    let t1 = "t1";
    record_approval(&pool, t1, &f.approval, &f.t, times(), &action(t1, &f.hash)).await.unwrap();
    let r = append_authorized(&pool, &commit_for(t1, "ev-then-rev", &event("ev-then-rev"), "d-then", &f), &Presented { authorization: &f.authorization, approval: &f.approval }).await;
    assert!(r.is_ok(), "{r:?}");
    let revocation = sign_revocation(
        &build_revocation("rev-then", t1, &["auth-then-rev"], "2029-12-31T13:00:00Z"),
        &signer("revocations", &REVOKER, &f.t),
    )
    .unwrap();
    record_revocation(&pool, t1, &revocation, &f.t, times()).await.unwrap();
    assert_eq!(ledger_count(&pool, t1).await, 1, "the committed record is unchanged by a later revocation");
}

#[tokio::test]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn concurrent_consumption_of_one_approval_commits_exactly_once() {
    let (_url, pool) = fresh().await;
    let f = fixture("auth-conc", "ha-conc");
    let t1 = "t1";
    record_approval(&pool, t1, &f.approval, &f.t, times(), &action(t1, &f.hash)).await.unwrap();
    let mut tasks = Vec::new();
    for i in 0..8 {
        let pool = pool.clone();
        let auth = f.authorization.clone();
        let approval = f.approval.clone();
        let hash = f.hash.clone();
        tasks.push(tokio::spawn(async move {
            let f2 = Fixture { t: trust(), hash: hash.clone(), approval: approval.clone(), authorization: auth.clone() };
            let id = format!("ev-conc-{i}");
            let json = event(&id);
            let digest = format!("d-conc-{i}");
            let c = commit_for(t1, &id, &json, &digest, &f2);
            append_authorized(&pool, &c, &Presented { authorization: &auth, approval: &approval }).await
        }));
    }
    let mut ok = 0;
    let mut refused = 0;
    for t in tasks {
        match t.await.unwrap() {
            Ok(_) => ok += 1,
            Err(Refusal::Replayed) => refused += 1,
            other => panic!("unexpected {other:?}"),
        }
    }
    assert_eq!(ok, 1, "exactly one consumption");
    assert_eq!(refused, 7);
    assert_eq!(ledger_count(&pool, t1).await, 1);
}

#[tokio::test]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn a_refused_presentation_rolls_back_and_leaves_the_approval_unconsumed() {
    let (_url, pool) = fresh().await;
    let f = fixture("auth-rb", "ha-rb");
    let t1 = "t1";
    record_approval(&pool, t1, &f.approval, &f.t, times(), &action(t1, &f.hash)).await.unwrap();
    // A presentation for another tenant fails verification under the lock: nothing is written, the approval is not consumed.
    let other = "t2";
    let refused = append_authorized(&pool, &commit_for(other, "ev-rb-bad", &event("ev-rb-bad"), "d-rb-bad", &f), &Presented { authorization: &f.authorization, approval: &f.approval }).await;
    assert!(matches!(refused, Err(Refusal::Invalid(_)) | Err(Refusal::ApprovalNotRecorded)), "{refused:?}");
    assert_eq!(ledger_count(&pool, t1).await, 0);
    let ok = append_authorized(&pool, &commit_for(t1, "ev-rb-good", &event("ev-rb-good"), "d-rb-good", &f), &Presented { authorization: &f.authorization, approval: &f.approval }).await;
    assert!(ok.is_ok(), "the approval was not consumed by the refused attempt: {ok:?}");
}

#[tokio::test]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn a_terminated_process_leaves_no_revocation_or_consumption_behind() {
    // The session that holds the head lock and has written a revocation is terminated before it commits. PostgreSQL rolls the
    // uncommitted work back: the revocation is not in force, and an authorization after the termination is not refused by it.
    let (_url, pool) = fresh().await;
    let f = fixture("auth-kill", "ha-kill");
    let t1 = "t1";
    record_approval(&pool, t1, &f.approval, &f.t, times(), &action(t1, &f.hash)).await.unwrap();
    let revocation = sign_revocation(
        &build_revocation("rev-kill", t1, &["auth-kill"], "2029-12-31T13:00:00Z"),
        &signer("revocations", &REVOKER, &f.t),
    )
    .unwrap();
    let mut holder = pool.begin().await.unwrap();
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()").fetch_one(&mut *holder).await.unwrap();
    record_revocation_tx(&mut holder, t1, &revocation, &f.t, times()).await.unwrap();
    sqlx::query_scalar::<_, bool>("SELECT pg_terminate_backend($1)")
        .bind(pid)
        .fetch_one(&pool)
        .await
        .unwrap();
    let _ = holder.rollback().await;
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM authorization_revocations WHERE tenant_id = $1")
        .bind(t1)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(n, 0, "the uncommitted revocation did not survive the termination");
    let r = append_authorized(&pool, &commit_for(t1, "ev-kill", &event("ev-kill"), "d-kill", &f), &Presented { authorization: &f.authorization, approval: &f.approval }).await;
    assert!(r.is_ok(), "{r:?}");
}

#[tokio::test]
#[ignore = "needs AIGOV_TEST_PG_ADMIN_URL"]
async fn a_retry_after_an_ambiguous_commit_returns_the_original_record_and_consumes_nothing_again() {
    // The commit happened, but the caller did not see the answer. The retry is the same request: it is recognized as a
    // duplicate of the committed record, and the approval is not consumed a second time.
    let (_url, pool) = fresh().await;
    let f = fixture("auth-retry", "ha-retry");
    let t1 = "t1";
    record_approval(&pool, t1, &f.approval, &f.t, times(), &action(t1, &f.hash)).await.unwrap();
    let json = event("ev-retry");
    let first = append_authorized(&pool, &commit_for(t1, "ev-retry", &json, "d-retry", &f), &Presented { authorization: &f.authorization, approval: &f.approval }).await.unwrap();
    let retry = append_authorized(&pool, &commit_for(t1, "ev-retry", &json, "d-retry", &f), &Presented { authorization: &f.authorization, approval: &f.approval }).await;
    match retry {
        Err(Refusal::Duplicate(stored)) => assert_eq!(stored.record_hash, first),
        other => panic!("expected the committed record, got {other:?}"),
    }
    assert_eq!(ledger_count(&pool, t1).await, 1, "the retry writes nothing");
}
