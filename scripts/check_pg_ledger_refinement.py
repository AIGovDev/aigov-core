#!/usr/bin/env python3
"""Guard the source-to-model transaction ordering used by formal/PgAuthorizationTransaction.tla.

This is a correspondence tripwire, not a proof that SQLx/PostgreSQL implements the model.
"""
from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "rust" / "src" / "pg_ledger.rs"
START = "pub async fn append_stamped<"
END = "pub async fn verify_chain("

MILESTONES = (
    ("transaction begin", "let mut tx = pool.begin().await.map_err(store)?;"),
    ("tenant head lock", "SELECT seq, head_hash FROM ledger_heads WHERE tenant_id = $1 FOR UPDATE"),
    ("policy anchor pin", "SELECT revision, digest_sha256 FROM policy_revision_anchor WHERE policy_id = $1 FOR SHARE"),
    ("registry anchor pin", "SELECT seq, head_hash FROM key_registry_anchor WHERE registry_id = $1 FOR SHARE"),
    ("duplicate lookup", "SELECT tenant_id, seq, record_hash, request_digest, principal_id FROM ledger_events WHERE tenant_id = $1 AND event_id = $2"),
    ("policy input read", "SELECT event_json FROM ledger_events WHERE tenant_id = $1 AND run_id = $2 ORDER BY seq"),
    ("approval lookup", "SELECT event_id FROM ledger_events WHERE tenant_id = $1 AND event_id = $2 AND event_type = 'human_approved'"),
    ("approval reservation", "INSERT INTO approval_consumptions (tenant_id, approval_event_id, consumed_by_seq)"),
    ("event append", "INSERT INTO ledger_events (tenant_id, seq, event_id, prev_hash, record_hash, event_json, event_type, run_id, request_digest, principal_id)"),
    ("head update", "UPDATE ledger_heads SET seq = $2, head_hash = $3, updated_at = now() WHERE tenant_id = $1"),
    ("authorization insert", "INSERT INTO issued_authorizations (tenant_id, event_id, authorization_json, issued_at, expires_at, principal_id)"),
    ("commit", "tx.commit().await.map_err(store)?;"),
)


def main() -> None:
    text = SOURCE.read_text(encoding="utf-8")
    start = text.find(START)
    end = text.find(END, start + len(START))
    if start < 0 or end < 0:
        raise SystemExit("could not locate append_stamped function boundaries")
    body = text[start:end]
    positions = []
    for label, marker in MILESTONES:
        position = body.find(marker)
        if position < 0:
            raise SystemExit(f"missing Rust transaction milestone: {label}")
        positions.append(position)
    if positions != sorted(positions):
        ordered = sorted(zip(positions, (label for label, _ in MILESTONES)))
        raise SystemExit(f"Rust transaction milestone order differs from the model: {ordered}")
    print(f"source/model ordering guard passed ({len(MILESTONES)} milestones)")


if __name__ == "__main__":
    main()
