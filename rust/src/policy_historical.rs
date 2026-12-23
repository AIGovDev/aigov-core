//! Historical policy verification: was this exact bundle valid when it was accepted, and is it authorized now?
//!
//! The two questions are answered separately and must not be conflated:
//! - **Historical acceptance** uses the time the database recorded when the revision was first accepted. The
//!   signer's claimed creation time is never used to judge a key.
//! - **Current authorization** uses the verifier's clock. A key revoked since acceptance does not change the historical
//!   answer, but it does refuse current use.
//!
//! Fail closed: a revision with no recorded acceptance, or one recorded under a different digest, is `unavailable` or
//! `refused`. Never `valid`.

use crate::contracts::AIGovPolicyV1;
use crate::crypto_trust::TrustStore;
use crate::policy_signing::{
    policy_payload_digest_sha256, verify_hybrid_policy, verify_hybrid_policy_as_of,
};
use chrono::{DateTime, Utc};
use serde::Serialize;

pub const REPORT_SCHEMA: &str = "aigov.historical_policy_verification.v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HistoricalVerdict {
    Valid,
    Refused,
    Unavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CurrentAuthorization {
    Authorized,
    Refused,
}

#[derive(Debug, Clone, Serialize)]
pub struct HistoricalReport {
    pub schema: &'static str,
    pub policy_id: String,
    pub revision: u64,
    pub bundle_digest_sha256: String,
    pub trust_registry_sha256: String,
    pub history_status: &'static str,
    pub accepted_at_utc: Option<String>,
    pub historical_verdict: HistoricalVerdict,
    pub historical_reason: String,
    pub current_authorization: CurrentAuthorization,
    pub current_reason: String,
}

impl HistoricalReport {
    /// 0 valid, 1 refused, 2 unavailable. Scripts must treat anything but 0 as not verified.
    pub fn exit_code(&self) -> u8 {
        match self.historical_verdict {
            HistoricalVerdict::Valid => 0,
            HistoricalVerdict::Refused => 1,
            HistoricalVerdict::Unavailable => 2,
        }
    }
}

/// Evaluate one bundle against the history rows recorded for its revision.
#[allow(clippy::too_many_arguments)]
pub fn evaluate(
    policy_id: &str,
    revision: u64,
    raw: &serde_json::Value,
    policy: &AIGovPolicyV1,
    trust: &TrustStore,
    trust_registry_sha256: &str,
    history: &[(String, DateTime<Utc>)],
    now: DateTime<Utc>,
) -> HistoricalReport {
    let bundle_digest = policy_payload_digest_sha256(policy);
    // Current authorization: the verifier's clock decides keys; the document must verify today.
    let (current_authorization, current_reason) =
        match verify_hybrid_policy(trust, raw, policy, now) {
            Ok(()) => (
                CurrentAuthorization::Authorized,
                "verifies at the verifier's clock".to_string(),
            ),
            Err(e) => (CurrentAuthorization::Refused, e),
        };
    let base = |history_status: &'static str,
                accepted_at_utc: Option<String>,
                verdict: HistoricalVerdict,
                reason: String| HistoricalReport {
        schema: REPORT_SCHEMA,
        policy_id: policy_id.to_string(),
        revision,
        bundle_digest_sha256: bundle_digest.clone(),
        trust_registry_sha256: trust_registry_sha256.to_string(),
        history_status,
        accepted_at_utc,
        historical_verdict: verdict,
        historical_reason: reason,
        current_authorization,
        current_reason: current_reason.clone(),
    };
    match history {
        [] => base(
            "missing",
            None,
            HistoricalVerdict::Unavailable,
            "no accepted revision is recorded for this policy and revision; historical validity cannot be shown".to_string(),
        ),
        [(recorded_digest, accepted_at)] if recorded_digest != &bundle_digest => base(
            "digest_mismatch",
            Some(accepted_at.to_rfc3339()),
            HistoricalVerdict::Refused,
            "the revision was accepted under a different digest than this document".to_string(),
        ),
        [(_, accepted_at)] => match verify_hybrid_policy_as_of(trust, raw, policy, *accepted_at) {
            Ok(()) => base(
                "recorded",
                Some(accepted_at.to_rfc3339()),
                HistoricalVerdict::Valid,
                "valid at the database-recorded acceptance time".to_string(),
            ),
            Err(e) => base(
                "recorded",
                Some(accepted_at.to_rfc3339()),
                HistoricalVerdict::Refused,
                e,
            ),
        },
        _ => base(
            "inconsistent",
            None,
            HistoricalVerdict::Unavailable,
            "more than one acceptance is recorded for this revision; the history is inconsistent".to_string(),
        ),
    }
}
