//! A retired execution-authorization signing configuration refuses startup of the real server binary.
//!
//! The server is started with the retired variable set and must exit with status 1 and the refusal message, before any other
//! configuration is read. Without the variable, the same binary does not refuse for this reason.

use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

fn start(extra: &[(&str, &str)]) -> (Option<i32>, String) {
    let dir = tempfile::TempDir::new().unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_aigov_audit"));
    cmd.env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("AIGOV_ENVIRONMENT", "dev")
        .env("AIGOV_BIND", format!("127.0.0.1:{}", free_port()))
        .env("AIGOV_LEDGER_DIR", dir.path())
        .envs(extra.iter().copied())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let child = cmd.spawn().expect("start aigov_audit");
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut child = child;
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            let out = child.wait_with_output().map(|o| String::from_utf8_lossy(&o.stderr).into_owned()).unwrap_or_default();
            return (status.code(), out);
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            return (None, "still running".to_string());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn a_retired_seed_refuses_startup() {
    let (code, stderr) = start(&[("AIGOV_EXECUTION_AUTH_SIGNING_SEED_HEX", "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20")]);
    assert_eq!(code, Some(1), "{stderr}");
    assert!(stderr.contains("retired execution-authorization signing"), "{stderr}");
    assert!(stderr.contains("AIGOV_EXECUTION_AUTH_SIGNING_SEED_HEX"), "{stderr}");
}

#[test]
fn a_retired_key_registry_refuses_startup() {
    let (code, stderr) = start(&[("AIGOV_KEY_REGISTRY_PATH", "/nonexistent/registry")]);
    assert_eq!(code, Some(1), "{stderr}");
    assert!(stderr.contains("AIGOV_KEY_REGISTRY_PATH"), "{stderr}");
}

#[test]
fn without_retired_variables_the_refusal_does_not_fire() {
    let (_code, stderr) = start(&[]);
    assert!(!stderr.contains("retired execution-authorization signing"), "{stderr}");
}

#[test]
fn a_release_build_refuses_to_start_with_the_signing_failure_switch() {
    // The fault-injection switch exists only in a fault-injection build. This binary is the default build, which must refuse it.
    let (code, stderr) = start(&[("AIGOV_TEST_FAIL_SIGN", "once")]);
    assert_eq!(code, Some(1), "{stderr}");
    assert!(stderr.contains("AIGOV_TEST_FAIL_SIGN"), "{stderr}");
}
