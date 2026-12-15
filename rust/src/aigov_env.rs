//! Canonical AIGov Core environment configuration.

use std::env::{self, VarError};

fn nonempty(value: String) -> Option<String> {
    if value.trim().is_empty() {
        None
    } else {
        Some(value)
    }
}

/// Read a non-empty environment variable.
pub fn optional(key: &str) -> Option<String> {
    env::var(key).ok().and_then(nonempty)
}

/// Read a required environment variable, returning `NotPresent` when it is unset or blank.
pub fn required(key: &str) -> Result<String, VarError> {
    optional(key).ok_or(VarError::NotPresent)
}

/// Return the first non-empty value from an ordered list of configuration keys.
pub fn first_present(keys: &[&str]) -> Option<String> {
    keys.iter().find_map(|key| optional(key))
}

/// Postgres URL: the service-specific variable takes precedence over `DATABASE_URL`.
pub fn database_url_optional() -> Option<String> {
    optional("AIGOV_DATABASE_URL").or_else(|| optional("DATABASE_URL"))
}

/// Required Postgres URL.
pub fn database_url() -> Result<String, String> {
    database_url_optional()
        .ok_or_else(|| "Missing Postgres URL: set AIGOV_DATABASE_URL or DATABASE_URL.".to_string())
}

/// True when the configured value is `1`, `true`, `on`, or `yes` (case-insensitive).
pub fn flag_truthy(key: &str) -> bool {
    optional(key)
        .map(|value| {
            matches!(
                value.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "on" | "yes"
            )
        })
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Mutex, MutexGuard};

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    fn env_lock() -> MutexGuard<'static, ()> {
        ENV_LOCK.lock().unwrap_or_else(|error| error.into_inner())
    }

    #[test]
    fn optional_reads_the_canonical_variable() {
        let _guard = env_lock();
        std::env::set_var("AIGOV_SKIP_FSYNC", "1");
        assert_eq!(optional("AIGOV_SKIP_FSYNC").as_deref(), Some("1"));
        std::env::remove_var("AIGOV_SKIP_FSYNC");
        assert_eq!(optional("AIGOV_SKIP_FSYNC"), None);
    }

    #[test]
    fn flag_truthy_accepts_on_and_yes() {
        let _guard = env_lock();
        std::env::set_var("AIGOV_AUTO_MIGRATE", "on");
        assert!(flag_truthy("AIGOV_AUTO_MIGRATE"));
        std::env::remove_var("AIGOV_AUTO_MIGRATE");
    }
}
