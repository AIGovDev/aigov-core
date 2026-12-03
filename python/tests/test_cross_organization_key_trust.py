"""Cross-organization trust exchange using independently pinned public roots."""

from __future__ import annotations

import base64
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from _registry_world import World, settle_anchor, write_secret_file
from _sqlite_anchor import SqliteAnchor
from aigov_py.canonical_json import canonical_bytes
from aigov_py.trusted import keys as K
from aigov_py.trusted.authorization import Refused, verify_authorization_with_registry
from nacl.signing import SigningKey


def _authorization(seed_b64: str, kid: str, issued: datetime) -> dict:
    payload = {
        "schema": "aigov.execution_authorization.v1",
        "authorization_id": f"auth-{kid}",
        "run_id": "cross-org-run",
        "tool_name": "review_evidence",
        "args_binding_hash": "c" * 64,
        "policy_revision": "policy-1",
        "executor_audience": "consumer-org",
        "approval_event_id": "approval-cross-org",
        "consequential_record_hash": "d" * 64,
        "issued_at_utc": issued.isoformat(),
        "expires_at_utc": (issued + timedelta(minutes=5)).isoformat(),
        "signing_key_id": kid,
    }
    signature = (
        SigningKey(base64.b64decode(seed_b64))
        .sign(K.DOMAINS["execution_authorization"] + canonical_bytes(payload))
        .signature
    )
    return {
        "payload": payload,
        "signature": base64.b64encode(signature).decode("ascii"),
    }


def test_two_organizations_pin_exchange_rotate_and_revoke_trust(tmp_path: Path):
    supplier_dir = tmp_path / "supplier"
    consumer_dir = tmp_path / "consumer"
    supplier = World(supplier_dir, registry_id="supplier-org")
    supplier.install_operator("supplier-key-admin")
    old_seed = supplier.register_active("supplier-exec-1", "supplier-key-admin")
    issued = datetime.now(UTC)
    old_auth = _authorization(old_seed, "supplier-exec-1", issued)

    # Consumer trust is an explicit out-of-band pin of the supplier root, never learned from the log.
    consumer_dir.mkdir(parents=True)
    consumer_trust_doc = json.loads(json.dumps(supplier.trust_doc))
    consumer_trust_path = consumer_dir / "trust.json"
    write_secret_file(consumer_trust_path, json.dumps(consumer_trust_doc))
    consumer_trust = K.TrustConfig.load(consumer_trust_path)
    consumer_anchor = SqliteAnchor(consumer_dir / "anchor.sqlite", "supplier-org")
    consumer_anchor.init()
    consumer_registry_path = consumer_dir / "registry.json"
    consumer = K.KeyRegistry(
        consumer_registry_path, trust=consumer_trust, anchor=consumer_anchor
    )

    with pytest.raises(Refused):
        verify_authorization_with_registry(old_auth, consumer)

    # Exchange the signed event history and independently verify it against the pinned supplier root.
    supplier_events = supplier.events()
    supplier.write_events(supplier_events)
    consumer_event_path = consumer_registry_path.with_name(
        consumer_registry_path.name + ".events.jsonl"
    )
    consumer_event_path.write_text(
        "".join(json.dumps(e, sort_keys=True) + "\n" for e in supplier_events),
        encoding="utf-8",
    )
    settle_anchor(supplier)
    state = supplier.anchor.current()
    with consumer_anchor.exclusive() as tx:
        current = tx.current()
        from aigov_py.trusted.registry_anchor import AnchorState

        tx.set(AnchorState(state.seq, state.head_hash), expected=current)
    consumer.refresh()
    assert verify_authorization_with_registry(old_auth, consumer) == "supplier-exec-1"

    # The same exchanged log is rejected when the consumer has pinned the wrong root.
    _, attacker_root_pub = K.new_signing_seed()
    wrong_doc = json.loads(json.dumps(consumer_trust_doc))
    wrong_doc["roots"][0]["public_key_b64"] = attacker_root_pub
    wrong_trust = K.TrustConfig.from_dict(wrong_doc)
    wrong_anchor = SqliteAnchor(consumer_dir / "wrong-anchor.sqlite", "supplier-org")
    wrong_anchor.init()
    wrong_registry_path = consumer_dir / "wrong-registry.json"
    wrong_log = wrong_registry_path.with_name(
        wrong_registry_path.name + ".events.jsonl"
    )
    wrong_log.write_text(
        consumer_event_path.read_text(encoding="utf-8"), encoding="utf-8"
    )
    with wrong_anchor.exclusive() as tx:
        current = tx.current()
        from aigov_py.trusted.registry_anchor import AnchorState

        tx.set(AnchorState(state.seq, state.head_hash), expected=current)
    with pytest.raises(K.RegistryIntegrityError, match="request_signature_invalid"):
        K.KeyRegistry(wrong_registry_path, trust=wrong_trust, anchor=wrong_anchor)

    # Ordinary rotation retains historical verification while new authorizations use the successor.
    supplier.rotate("supplier-exec-1", "supplier-exec-2", "supplier-key-admin")
    new_seed = supplier.keys["supplier-exec-2"][0]
    new_auth = _authorization(
        new_seed, "supplier-exec-2", issued + timedelta(seconds=1)
    )
    supplier_events = supplier.events()
    consumer_event_path.write_text(
        "".join(json.dumps(e, sort_keys=True) + "\n" for e in supplier_events),
        encoding="utf-8",
    )
    settle_anchor(supplier)
    state = supplier.anchor.current()
    with consumer_anchor.exclusive() as tx:
        current = tx.current()
        tx.set(AnchorState(state.seq, state.head_hash), expected=current)
    consumer.refresh()
    assert verify_authorization_with_registry(old_auth, consumer) == "supplier-exec-1"
    assert verify_authorization_with_registry(new_auth, consumer) == "supplier-exec-2"

    # A later revocation is propagated as a signed log update and fails closed at the consumer.
    supplier.revoke(
        "supplier-exec-2",
        "supplier-key-admin",
        compromised_from=(issued - timedelta(minutes=1)).isoformat(),
    )
    supplier_events = supplier.events()
    consumer_event_path.write_text(
        "".join(json.dumps(e, sort_keys=True) + "\n" for e in supplier_events),
        encoding="utf-8",
    )
    settle_anchor(supplier)
    state = supplier.anchor.current()
    with consumer_anchor.exclusive() as tx:
        current = tx.current()
        tx.set(AnchorState(state.seq, state.head_hash), expected=current)
    consumer.refresh()
    with pytest.raises(Refused) as exc:
        verify_authorization_with_registry(new_auth, consumer)
    assert exc.value.reason == "authorization_key_untrusted"

    # Tampering with an exchanged event must be detected against the consumer's anchored head.
    consumer_events = [
        json.loads(line)
        for line in consumer_event_path.read_text(encoding="utf-8").splitlines()
    ]
    consumer_events[-1]["request"]["payload"]["op"] = "rewritten"
    consumer_event_path.write_text(
        "".join(json.dumps(e, sort_keys=True) + "\n" for e in consumer_events),
        encoding="utf-8",
    )
    with pytest.raises(K.RegistryIntegrityError):
        consumer.refresh()
