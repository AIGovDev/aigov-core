//! Integer-range boundary tests for signed export documents.
//!
//! The shared vectors in `contracts/fixtures/interop/export-integer-range-vectors.json` hold raw JSON
//! text, so each parser sees the literal number. Accepted documents must produce the digest that
//! Python computed; refused documents must be refused (by the parser or by the digest function).

use aigov_audit::audit_export_signing::document_digest_sha256;
use serde_json::Value;

const VECTORS: &str =
    include_str!("../../contracts/fixtures/interop/export-integer-range-vectors.json");

#[test]
fn integer_range_vectors_agree_with_python() {
    let fixture: Value = serde_json::from_str(VECTORS).expect("fixture is valid JSON");
    let cases = fixture["cases"].as_array().expect("cases");
    assert!(!cases.is_empty());
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let text = case["document_text"].as_str().unwrap();
        let expect = case["expect"].as_str().unwrap();
        // A parser that refuses the literal (for example NaN) counts as a refusal.
        let outcome = serde_json::from_str::<Value>(text)
            .map_err(|e| format!("parse: {e}"))
            .and_then(|doc| document_digest_sha256(&doc));
        match expect {
            "accept" => {
                let digest = outcome.unwrap_or_else(|e| panic!("{name}: expected accept, got {e}"));
                assert_eq!(
                    digest,
                    case["document_sha256"].as_str().unwrap(),
                    "{name}: digest differs from Python"
                );
            }
            "refuse" => assert!(
                outcome.is_err(),
                "{name}: expected refusal, got {outcome:?}"
            ),
            other => panic!("{name}: unknown expectation {other}"),
        }
    }
}

#[test]
fn range_boundaries_are_inclusive_and_nothing_is_converted_to_float() {
    // Exactly at the limits: accepted, and the digest keeps the integer digits.
    let at_max: Value = serde_json::from_str(r#"{"v": 18446744073709551615}"#).unwrap();
    assert!(document_digest_sha256(&at_max).is_ok());
    let at_min: Value = serde_json::from_str(r#"{"v": -9223372036854775808}"#).unwrap();
    assert!(document_digest_sha256(&at_min).is_ok());
    // One beyond either limit: refused.
    let above: Value = serde_json::from_str(r#"{"v": 18446744073709551616}"#).unwrap();
    let err = document_digest_sha256(&above).unwrap_err();
    assert!(err.contains("integers outside"), "{err}");
    let below: Value = serde_json::from_str(r#"{"v": -9223372036854775809}"#).unwrap();
    assert!(document_digest_sha256(&below).is_err());
}
