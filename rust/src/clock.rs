//! The host clock as the service reads it. Authorization issue times and expiries in database mode do not come from here: they come
//! from the database clock at the linearization point (`pg_ledger::append`). The host clock is used only where the file mode already
//! used it, and for logging.
//!
//! The fault-injection build (never shipped; `make fault-absence-check` checks the release binary) can skew this clock with
//! `AIGOV_TEST_CLOCK_SKEW_SECONDS`, so tests can show that a skewed host gets the same authorization times as an accurate one.

use chrono::{DateTime, Duration, Utc};

pub fn host_now() -> DateTime<Utc> {
    Utc::now() + skew()
}

#[cfg(feature = "fault-injection")]
fn skew() -> Duration {
    let secs = std::env::var("AIGOV_TEST_CLOCK_SKEW_SECONDS")
        .ok()
        .and_then(|v| v.trim().parse::<i64>().ok())
        .unwrap_or(0);
    Duration::seconds(secs)
}

#[cfg(not(feature = "fault-injection"))]
fn skew() -> Duration {
    Duration::zero()
}
