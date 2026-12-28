//! Optional W3C `traceparent` (version `00`) parsing for linking evidence
//! events to external traces.
//!
//! No OpenTelemetry SDK dependency is required; operators may attach parsed
//! identifiers to evidence payloads as correlation metadata. Parsed values
//! are **not** trusted evidence, authorization inputs, or proof of execution.
//!
//! This module implements a narrow version-`00` parser only and does **not**
//! claim full W3C Trace Context compliance: it does not reject all-zero
//! `trace_id` or `span_id` values, does not forward-parse future versions,
//! does not read `tracestate`, and does not interpret `trace_flags`.

use serde::{Deserialize, Serialize};

/// Parsed W3C `traceparent` version-`00` identifiers for optional correlation
/// between evidence events and external tracing systems.
///
/// These fields are **correlation metadata only**, not trusted evidence or
/// proof that an operation executed.
///
/// All fields are `pub` and this struct derives [`Deserialize`], so values
/// constructed directly or deserialized from external input are **not**
/// validated by [`parse_traceparent`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalTraceContext {
    /// 32-character lowercase ASCII hex trace identifier when produced by
    /// [`parse_traceparent`].
    ///
    /// Note that [`parse_traceparent`] does not reject the all-zero trace ID
    /// (`"00000000000000000000000000000000"`).
    pub trace_id: String,
    /// 16-character lowercase ASCII hex parent span identifier when produced
    /// by [`parse_traceparent`].
    ///
    /// Note that [`parse_traceparent`] does not reject the all-zero span ID
    /// (`"0000000000000000"`).
    pub span_id: String,
    /// 2-character lowercase ASCII hex trace flags field when produced by
    /// [`parse_traceparent`].
    ///
    /// This parser preserves the raw hex byte without interpreting individual
    /// flag bits (such as the sampled flag).
    pub trace_flags: String,
}

/// Parse a W3C `traceparent` version-`00` header (`00-<32hex>-<16hex>-<2hex>`).
///
/// Behavior of the current parser:
/// - Trims leading and trailing whitespace before splitting on `'-'`.
/// - Requires exactly four hyphen-delimited fields with version `"00"`.
/// - Requires `trace_id`, `span_id`, and `trace_flags` lengths of `32`, `16`,
///   and `2` ASCII hex characters (either case), normalizing output to
///   lowercase.
///
/// Returns `None` if any of these checks fail. Does **not** implement full
/// W3C Trace Context validation: all-zero identifiers are accepted, future
/// versions are rejected rather than forward-parsed, `tracestate` is ignored,
/// and flag bits are not interpreted.
pub fn parse_traceparent(value: &str) -> Option<ExternalTraceContext> {
    let s = value.trim();
    let parts: Vec<&str> = s.split('-').collect();
    if parts.len() != 4 || parts[0] != "00" {
        return None;
    }
    let trace_id = parts[1];
    let span_id = parts[2];
    let flags = parts[3];
    if trace_id.len() != 32
        || span_id.len() != 16
        || flags.len() != 2
        || !trace_id.chars().all(|c| c.is_ascii_hexdigit())
        || !span_id.chars().all(|c| c.is_ascii_hexdigit())
        || !flags.chars().all(|c| c.is_ascii_hexdigit())
    {
        return None;
    }
    Some(ExternalTraceContext {
        trace_id: trace_id.to_ascii_lowercase(),
        span_id: span_id.to_ascii_lowercase(),
        trace_flags: flags.to_ascii_lowercase(),
    })
}

/// Build a JSON object suitable for optional
/// `EvidenceEvent.payload["external_trace"]` correlation metadata.
///
/// Copies the fields of `ctx` verbatim without re-validating them and sets
/// `"propagation"` to `"w3c_traceparent"`.
pub fn external_trace_payload(ctx: &ExternalTraceContext) -> serde_json::Value {
    serde_json::json!({
        "trace_id": ctx.trace_id,
        "span_id": ctx.span_id,
        "trace_flags": ctx.trace_flags,
        "propagation": "w3c_traceparent",
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_traceparent() {
        let tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        let ctx = parse_traceparent(tp).expect("parse");
        assert_eq!(ctx.trace_id.len(), 32);
        assert_eq!(ctx.span_id.len(), 16);
        assert_eq!(ctx.trace_flags, "01");
    }

    #[test]
    fn rejects_invalid_traceparent() {
        assert!(parse_traceparent("invalid").is_none());
    }
}
