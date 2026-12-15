//! The events of one run, read before a policy decision and handed to it as a snapshot.
//!
//! The policy gates ask questions about the run's history (is the approval already consumed, is it revoked). If the history cannot be
//! read, the answer is unknown, so the read itself must fail the request. An empty history would let the gate pass by default, so there
//! is no view that silently returns no events on a read error.

use crate::policy_engine::LedgerView;
use crate::schema::EvidenceEvent;

/// The run's events, read successfully. Construct it only from a read that returned `Ok`.
pub struct SnapshotLedgerView {
    run_id: String,
    events: Vec<EvidenceEvent>,
}

impl SnapshotLedgerView {
    /// The events of `run_id`, as read from the ledger. Events of other runs are dropped.
    pub fn from_run_events(run_id: &str, events: Vec<EvidenceEvent>) -> Self {
        let events = events.into_iter().filter(|e| e.run_id == run_id).collect();
        Self {
            run_id: run_id.to_string(),
            events,
        }
    }
}

impl LedgerView for SnapshotLedgerView {
    fn iter_events_for_run<'b>(
        &'b self,
        run_id: &'b str,
    ) -> Box<dyn Iterator<Item = EvidenceEvent> + 'b> {
        if run_id != self.run_id {
            return Box::new(std::iter::empty());
        }
        Box::new(self.events.iter().cloned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(run: &str, id: &str) -> EvidenceEvent {
        serde_json::from_value(serde_json::json!({
            "event_id": id,
            "event_type": "ai_discovery_reported",
            "ts_utc": "2026-11-29T10:00:00Z",
            "actor": "a",
            "system": "s",
            "run_id": run,
            "payload": {}
        }))
        .unwrap()
    }

    #[test]
    fn snapshot_returns_only_its_run() {
        let view =
            SnapshotLedgerView::from_run_events("r1", vec![event("r1", "a"), event("r2", "b")]);
        let got: Vec<String> = view.iter_events_for_run("r1").map(|e| e.event_id).collect();
        assert_eq!(got, vec!["a".to_string()]);
    }

    #[test]
    fn an_empty_snapshot_is_only_an_empty_history_not_a_failed_read() {
        // A failed read never reaches this type: the caller stops on the error. An empty snapshot means the run has no events.
        let view = SnapshotLedgerView::from_run_events("r1", Vec::new());
        assert_eq!(view.iter_events_for_run("r1").count(), 0);
    }
}

/// Negative control for the former fail-open view. An unreadable ledger must refuse, not look like an empty history.
#[cfg(test)]
mod fail_closed_tests {
    use crate::bundle::collect_events_for_run;

    #[test]
    fn an_unreadable_ledger_is_an_error_not_an_empty_history() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit_log__t.jsonl");
        // A corrupted record that is not the last line: the ledger cannot be trusted, so the read must fail.
        std::fs::write(&path, "{not json\n{\"event_json\":\"{}\"}\n").unwrap();
        let got = collect_events_for_run(path.to_str().unwrap(), "any-run");
        assert!(
            got.is_err(),
            "an unreadable ledger must be an error, got {got:?}"
        );
    }
}
