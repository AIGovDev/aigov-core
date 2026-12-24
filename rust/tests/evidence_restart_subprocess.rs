//! A real Core process: HTTP retries across a kill and restart, an ambiguous failure after persistence, and tamper
//! detection of the stored request digest on the filesystem ledger.

use aigov_audit::audit_store::{self, CheckedAppendError};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

fn http(port: u16, method: &str, path: &str, key: &str, body: Option<&str>) -> Option<(u16, String)> {
    let mut s = TcpStream::connect(("127.0.0.1", port)).ok()?;
    s.set_read_timeout(Some(Duration::from_secs(10))).ok();
    let body = body.unwrap_or("");
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {key}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    s.write_all(req.as_bytes()).ok()?;
    let mut out = String::new();
    s.read_to_string(&mut out).ok()?;
    let status: u16 = out.split_whitespace().nth(1)?.parse().ok()?;
    let body = out.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
    Some((status, body))
}

fn start(ledger: &std::path::Path, port: u16) -> Child {
    let child = Command::new(env!("CARGO_BIN_EXE_aigov_audit"))
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("AIGOV_ENVIRONMENT", "dev")
        .env("AIGOV_BIND", format!("127.0.0.1:{port}"))
        .env("AIGOV_LEDGER_DIR", ledger)
        .env("AIGOV_API_KEYS", "key-sub")
        .env("AIGOV_API_KEYS_JSON", r#"{"key-sub":"tenant-sub"}"#)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("start Core");
    let deadline = Instant::now() + Duration::from_secs(60);
    while Instant::now() < deadline {
        if let Some((200, _)) = http(port, "GET", "/ready", "", None) {
            return child;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    panic!("Core did not become ready");
}

fn event(id: &str) -> String {
    format!(
        r#"{{"event_id":"{id}","event_type":"ai_discovery_reported","ts_utc":"2026-12-24T10:00:00Z","actor":"a","system":"s","run_id":"run-sub","payload":{{"ai_system_id":"sys-1","model":"m"}}}}"#
    )
}

fn lines(ledger: &std::path::Path) -> usize {
    std::fs::read_dir(ledger)
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().map(|x| x == "jsonl").unwrap_or(false))
        .map(|p| std::fs::read_to_string(p).unwrap_or_default().lines().count())
        .sum()
}

#[test]
fn retries_across_a_kill_and_restart_do_not_write_twice() {
    let ledger = tempfile::TempDir::new().unwrap();
    let port = free_port();
    let mut core = start(ledger.path(), port);

    let (st, first) = http(port, "POST", "/evidence", "key-sub", Some(&event("ev-sub-1"))).unwrap();
    assert_eq!(st, 200, "{first}");
    let record = serde_json::from_str::<serde_json::Value>(&first).unwrap()["record_hash"].as_str().unwrap().to_string();
    let after_first = lines(ledger.path());

    // Kill without warning, restart over the same ledger, and retry the identical request.
    core.kill().unwrap();
    core.wait().unwrap();
    let mut core = start(ledger.path(), port);
    let (st, retry) = http(port, "POST", "/evidence", "key-sub", Some(&event("ev-sub-1"))).unwrap();
    assert_eq!(st, 200, "{retry}");
    let v: serde_json::Value = serde_json::from_str(&retry).unwrap();
    assert_eq!(v["duplicate"], true);
    assert_eq!(v["record_hash"], record.as_str());
    assert!(v.get("execution_authorization").is_none());
    assert_eq!(lines(ledger.path()), after_first, "the restarted process writes nothing for a retry");

    // Ambiguous failure: the request is sent and the process is killed before the reply is read. The retry must end with
    // exactly one record, whether or not the first request was persisted.
    let sent = std::thread::spawn({
        let body = event("ev-sub-2");
        move || {
            if let Ok(mut s) = TcpStream::connect(("127.0.0.1", port)) {
                let req = format!(
                    "POST /evidence HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer key-sub\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(req.as_bytes());
            }
        }
    });
    std::thread::sleep(Duration::from_millis(20));
    core.kill().unwrap();
    core.wait().unwrap();
    sent.join().unwrap();
    let mut core = start(ledger.path(), port);
    let (st, _) = http(port, "POST", "/evidence", "key-sub", Some(&event("ev-sub-2"))).unwrap();
    assert_eq!(st, 200);
    let (st, _) = http(port, "POST", "/evidence", "key-sub", Some(&event("ev-sub-2"))).unwrap();
    assert_eq!(st, 200);
    assert_eq!(lines(ledger.path()), after_first + 1, "one record for ev-sub-2, however the first attempt ended");

    core.kill().unwrap();
    core.wait().unwrap();
}

#[test]
fn a_tampered_request_digest_on_the_filesystem_ledger_breaks_the_chain_and_is_not_trusted_for_retries() {
    let dir = tempfile::TempDir::new().unwrap();
    let path = dir.path().join("audit_log__tamper.jsonl");
    let ev: aigov_audit::schema::EvidenceEvent = serde_json::from_str(&event("ev-tamper")).unwrap();
    audit_store::append_record_idempotent(&path.to_string_lossy(), ev.clone(), "digest-genuine", &|_| Ok(())).unwrap();
    assert!(audit_store::verify_chain(&path.to_string_lossy()).is_ok());

    // Change the stored digest to match a different request.
    let text = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, text.replace("digest-genuine", "digest-forged")).unwrap();
    assert!(audit_store::verify_chain(&path.to_string_lossy()).is_err(), "the digest is covered by the chain");

    // A retry under the forged digest is not classified from the altered record: the append refuses with an integrity
    // failure, writes nothing, and reports neither a duplicate nor a new record.
    let before = std::fs::read_to_string(&path).unwrap().lines().count();
    match audit_store::append_record_idempotent(&path.to_string_lossy(), ev, "digest-forged", &|_| Ok(())) {
        Err(CheckedAppendError::Store(msg)) => assert!(msg.contains("integrity"), "{msg}"),
        other => panic!("a forged digest must be an integrity failure, got {other:?}"),
    }
    assert_eq!(std::fs::read_to_string(&path).unwrap().lines().count(), before);
}
