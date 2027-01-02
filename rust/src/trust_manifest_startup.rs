//! Startup enforcement of the authenticated trust manifest (ADR: docs/architecture/adr-trust-manifest.md, sections 5, 8 and 11).
//!
//! The authorization trust is installed only by a signed manifest. The manifest is verified under the operator's pinned trust root
//! and accepted against the freshness anchor in the deployment's PostgreSQL database, in one transaction, before any authorization
//! key is loaded. Configuration:
//! - `AIGOV_TRUST_ROOT_FILE`: the operator's public trust root (`aigov.crypto_trust.v3`). It must list an issuer for purpose
//!   `trust_manifest`. The seed stays with the operator.
//! - `AIGOV_TRUST_MANIFEST_FILE`: `{"envelope": ..., "payload": ...}`, the signed manifest to install.
//! - `AIGOV_TRUST_BOOTSTRAP_VERSION` and `AIGOV_TRUST_BOOTSTRAP_DIGEST`: the first version and digest this deployment expects. They come
//!   from deployment configuration, never from the file.
//!
//! Mandatory: the manifest path is required whenever any of these variables is set, and whenever the authorization seed file
//! (`AIGOV_AUTHORIZATION_SEED_FILE`) is set. Then every part is required; a missing part refuses startup. The retired
//! `AIGOV_AUTHORIZATION_TRUST_FILE` is refused outright: it would install trust with no manifest and no anchor.
//!
//! Fail closed: any refusal stops startup, and nothing falls back to a direct trust file, a pinned key from the environment, or a
//! manifest read without the anchor. What this does not protect against: a coordinated rollback of the database and the manifest file
//! (ADR section 7), and a compromised trust root.

use crate::authorization_keys::{refuse_group_or_other_writable, SEED_FILE_ENV};
use crate::crypto_trust::{load_trust, TrustStore};
use crate::identity_assertion::GatewayTrust;
use crate::trust_anchor;
use crate::trust_manifest::{self, Anchor, Transition};
use chrono::{DateTime, Utc};
use serde_json::Value;
use sqlx::PgPool;
use std::fs;

pub const ROOT_FILE_ENV: &str = "AIGOV_TRUST_ROOT_FILE";
pub const MANIFEST_FILE_ENV: &str = "AIGOV_TRUST_MANIFEST_FILE";
pub const BOOTSTRAP_VERSION_ENV: &str = "AIGOV_TRUST_BOOTSTRAP_VERSION";
pub const BOOTSTRAP_DIGEST_ENV: &str = "AIGOV_TRUST_BOOTSTRAP_DIGEST";
/// Retired: a direct authorization trust file. Core refuses to start while it is set.
pub const RETIRED_TRUST_FILE_ENV: &str = "AIGOV_AUTHORIZATION_TRUST_FILE";
/// Retired: a direct identity-gateway trust file. Core refuses to start while it is set; the manifest carries that trust now.
pub const RETIRED_IDENTITY_FILE_ENV: &str = "AIGOV_IDENTITY_GATEWAY_TRUST_FILE";

const ACTOR: &str = "core-startup";
const REASON: &str = "startup";

/// The checked manifest configuration. Built without reading any file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    pub root_path: String,
    pub manifest_path: String,
    pub bootstrap: Anchor,
}

/// What startup installed from the manifest.
#[derive(Debug)]
pub struct Installed {
    pub trust: TrustStore,
    pub identity: GatewayTrust,
    pub transition: Transition,
    pub version: u64,
    pub digest: String,
}

fn is_digest(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// Parse the manifest configuration from `lookup`. `Ok(None)` when no manifest is configured and none is required. A partial
/// configuration, a malformed bootstrap, or the retired trust file is an error.
pub fn settings_from(lookup: impl Fn(&str) -> Option<String>) -> Result<Option<Settings>, String> {
    let get = |name: &str| lookup(name).map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
    for retired in [RETIRED_TRUST_FILE_ENV, RETIRED_IDENTITY_FILE_ENV] {
        if get(retired).is_some() {
            return Err(format!(
                "refusing to start: {retired} is retired. The trust is installed by a signed manifest: \
                 set {MANIFEST_FILE_ENV}, {ROOT_FILE_ENV}, {BOOTSTRAP_VERSION_ENV} and {BOOTSTRAP_DIGEST_ENV}."
            ));
        }
    }
    let required = [ROOT_FILE_ENV, MANIFEST_FILE_ENV, BOOTSTRAP_VERSION_ENV, BOOTSTRAP_DIGEST_ENV];
    let any_set = std::iter::once(SEED_FILE_ENV).chain(required).any(|name| get(name).is_some());
    if !any_set {
        return Ok(None);
    }
    let missing: Vec<&str> = required.into_iter().filter(|name| get(name).is_none()).collect();
    if !missing.is_empty() {
        return Err(format!(
            "refusing to start: the trust manifest is mandatory once authorization is configured, and {} is not set",
            missing.join(", ")
        ));
    }
    let version = get(BOOTSTRAP_VERSION_ENV)
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|v| *v >= 1)
        .ok_or_else(|| format!("{BOOTSTRAP_VERSION_ENV} must be an integer of at least 1"))?;
    let digest = get(BOOTSTRAP_DIGEST_ENV).unwrap_or_default();
    if !is_digest(&digest) {
        return Err(format!("{BOOTSTRAP_DIGEST_ENV} must be 64 lowercase hexadecimal characters"));
    }
    Ok(Some(Settings {
        root_path: get(ROOT_FILE_ENV).unwrap_or_default(),
        manifest_path: get(MANIFEST_FILE_ENV).unwrap_or_default(),
        bootstrap: Anchor { version, digest },
    }))
}

fn read_json(path: &str, what: &str) -> Result<Value, String> {
    refuse_group_or_other_writable(path)?;
    let text = fs::read_to_string(path).map_err(|e| format!("{what} {path}: {e}"))?;
    serde_json::from_str(&text).map_err(|e| format!("{what} {path}: {e}"))
}

/// Verify the configured manifest under the root, then accept it against the anchor in `pool`. Returns what was installed. Every
/// refusal is an error, and a refused manifest writes nothing.
pub async fn install(pool: &PgPool, settings: &Settings, now: DateTime<Utc>) -> Result<Installed, String> {
    let root_doc = read_json(&settings.root_path, "trust root")?;
    let root = load_trust(&root_doc).map_err(|e| format!("trust root {}: {}", settings.root_path, e.reason.as_str()))?;
    let manifest = read_json(&settings.manifest_path, "trust manifest")?;
    let envelope = manifest.get("envelope").ok_or("trust manifest: missing envelope")?;
    let payload = manifest.get("payload").ok_or("trust manifest: missing payload")?;
    let accepted = trust_manifest::verify(envelope, payload, &root, now)
        .map_err(|r| format!("trust manifest refused: {}", r.code()))?;
    let transition = trust_anchor::accept(pool, &settings.bootstrap, &accepted, ACTOR, REASON)
        .await
        .map_err(|e| format!("trust anchor refused: {}: {}", e.code(), e.detail()))?;
    Ok(Installed { trust: accepted.trust, identity: accepted.identity, transition, version: accepted.version, digest: accepted.digest })
}

/// Startup entry point: parse the configuration, then install. `Ok(None)` when no manifest is configured or required.
pub async fn install_from_env(pool: &PgPool, now: DateTime<Utc>) -> Result<Option<Installed>, String> {
    let settings = settings_from(|name| std::env::var(name).ok())?;
    match settings {
        None => Ok(None),
        Some(s) => install(pool, &s, now).await.map(Some),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn lookup(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: HashMap<String, String> = pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        move |k| map.get(k).cloned()
    }

    fn digest() -> String {
        "a".repeat(64)
    }

    fn full(extra: &[(&'static str, &str)]) -> Vec<(&'static str, String)> {
        let mut v = vec![
            (ROOT_FILE_ENV, "/etc/aigov/root.json".to_string()),
            (MANIFEST_FILE_ENV, "/etc/aigov/manifest.json".to_string()),
            (BOOTSTRAP_VERSION_ENV, "1".to_string()),
            (BOOTSTRAP_DIGEST_ENV, digest()),
        ];
        for (k, val) in extra {
            v.push((k, val.to_string()));
        }
        v
    }

    fn as_refs<'a>(v: &'a [(&'static str, String)]) -> Vec<(&'static str, &'a str)> {
        v.iter().map(|(k, val)| (*k, val.as_str())).collect()
    }

    #[test]
    fn nothing_configured_means_no_manifest_is_required() {
        assert_eq!(settings_from(lookup(&[])).unwrap(), None);
    }

    #[test]
    fn a_complete_configuration_is_accepted() {
        let owned = full(&[]);
        let s = settings_from(lookup(&as_refs(&owned))).unwrap().unwrap();
        assert_eq!(s.bootstrap, Anchor { version: 1, digest: digest() });
        assert_eq!(s.manifest_path, "/etc/aigov/manifest.json");
    }

    #[test]
    fn the_seed_file_alone_makes_the_manifest_mandatory_and_refuses_the_missing_parts() {
        let err = settings_from(lookup(&[(SEED_FILE_ENV, "/etc/aigov/core.seeds")])).unwrap_err();
        assert!(err.contains(ROOT_FILE_ENV) && err.contains(MANIFEST_FILE_ENV), "{err}");
    }

    #[test]
    fn any_single_missing_part_refuses() {
        for drop in [ROOT_FILE_ENV, MANIFEST_FILE_ENV, BOOTSTRAP_VERSION_ENV, BOOTSTRAP_DIGEST_ENV] {
            let owned: Vec<_> = full(&[]).into_iter().filter(|(k, _)| *k != drop).collect();
            let err = settings_from(lookup(&as_refs(&owned))).unwrap_err();
            assert!(err.contains(drop), "{drop}: {err}");
        }
    }

    #[test]
    fn the_retired_direct_trust_file_refuses_even_with_a_manifest() {
        let owned = full(&[(RETIRED_TRUST_FILE_ENV, "/etc/aigov/authorization-trust.json")]);
        let err = settings_from(lookup(&as_refs(&owned))).unwrap_err();
        assert!(err.contains("retired") && err.contains(RETIRED_TRUST_FILE_ENV), "{err}");
    }

    #[test]
    fn the_retired_identity_file_refuses_even_with_a_manifest() {
        let owned = full(&[(RETIRED_IDENTITY_FILE_ENV, "/etc/aigov/identity-gateway-trust.json")]);
        let err = settings_from(lookup(&as_refs(&owned))).unwrap_err();
        assert!(err.contains("retired") && err.contains(RETIRED_IDENTITY_FILE_ENV), "{err}");
    }

    #[test]
    fn the_retired_trust_file_refuses_on_its_own_too() {
        let err = settings_from(lookup(&[(RETIRED_TRUST_FILE_ENV, "/x.json")])).unwrap_err();
        assert!(err.contains("retired"), "{err}");
    }

    #[test]
    fn a_bootstrap_version_below_one_or_not_a_number_refuses() {
        for bad in ["0", "-1", "one", "1.5", ""] {
            let owned: Vec<_> = full(&[])
                .into_iter()
                .map(|(k, v)| if k == BOOTSTRAP_VERSION_ENV { (k, bad.to_string()) } else { (k, v) })
                .collect();
            assert!(settings_from(lookup(&as_refs(&owned))).is_err(), "accepted version {bad:?}");
        }
    }

    #[test]
    fn a_bootstrap_digest_must_be_lowercase_hex_of_64_characters() {
        for bad in ["A".repeat(64), "a".repeat(63), "g".repeat(64)] {
            let owned: Vec<_> = full(&[])
                .into_iter()
                .map(|(k, v)| if k == BOOTSTRAP_DIGEST_ENV { (k, bad.clone()) } else { (k, v) })
                .collect();
            assert!(settings_from(lookup(&as_refs(&owned))).is_err(), "accepted digest {bad:?}");
        }
    }

    #[test]
    fn blank_values_count_as_unset() {
        assert_eq!(settings_from(lookup(&[(SEED_FILE_ENV, "   ")])).unwrap(), None);
        assert_eq!(settings_from(lookup(&[(ROOT_FILE_ENV, " ")])).unwrap(), None);
    }
}
