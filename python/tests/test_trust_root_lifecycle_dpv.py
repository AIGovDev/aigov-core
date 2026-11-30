"""Trust-root lifecycle for cross-organization key trust: rollback resistance, substitution, tampering, and concurrent verification.

Builds on the exchange pattern of test_cross_organization_key_trust.py (historical evidence: PR #514, merged into staging). Each consumer pins
the supplier root out of band, and anchors the exchanged log in its own SQLite anchor. Each test asserts the refusal code the registry raises.
"""

from __future__ import annotations

import json
import threading
from datetime import UTC, datetime
from pathlib import Path

import pytest
from _registry_world import World, settle_anchor, write_secret_file
from _sqlite_anchor import SqliteAnchor
from aigov_py.trusted import keys as K
from aigov_py.trusted.authorization import verify_authorization_with_registry
from aigov_py.trusted.registry_anchor import AnchorState
from test_cross_organization_key_trust import _authorization


def _exchange(supplier: World, consumer_dir: Path, events: list[dict] | None = None):
    """Pin the supplier root, exchange the event log, and anchor the consumer at the supplier's head."""
    consumer_dir.mkdir(parents=True, exist_ok=True)
    trust_doc = json.loads(json.dumps(supplier.trust_doc))
    trust_path = consumer_dir / "trust.json"
    write_secret_file(trust_path, json.dumps(trust_doc))
    anchor = SqliteAnchor(consumer_dir / "anchor.sqlite", "supplier-org")
    anchor.init()
    registry_path = consumer_dir / "registry.json"
    log_path = registry_path.with_name(registry_path.name + ".events.jsonl")
    supplier_events = events if events is not None else supplier.events()
    log_path.write_text("".join(json.dumps(e, sort_keys=True) + "\n" for e in supplier_events), encoding="utf-8")
    settle_anchor(supplier)
    state = supplier.anchor.current()
    with anchor.exclusive() as tx:
        current = tx.current()
        tx.set(AnchorState(len(supplier_events), state.head_hash), expected=current)
    consumer = K.KeyRegistry(registry_path, trust=K.TrustConfig.load(trust_path), anchor=anchor)
    consumer.refresh()
    return consumer, anchor, log_path


@pytest.fixture()
def supplier(tmp_path):
    s = World(tmp_path / "supplier", registry_id="supplier-org")
    s.install_operator("supplier-key-admin")
    seed = s.register_active("supplier-exec-1", "supplier-key-admin")
    return s, seed


def test_a_rolled_back_log_is_refused_by_the_consumer_anchor(tmp_path, supplier):
    s, seed = supplier
    issued = datetime.now(UTC)
    auth = _authorization(seed, "supplier-exec-1", issued)
    consumer, anchor, log_path = _exchange(s, tmp_path / "consumer")
    assert verify_authorization_with_registry(auth, consumer) == "supplier-exec-1"
    # The supplier's log is rolled back to a shorter prefix. The consumer's anchor records a longer log, so it must refuse.
    full = s.events()
    short = full[:-1]
    log_path.write_text("".join(json.dumps(e, sort_keys=True) + "\n" for e in short), encoding="utf-8")
    with pytest.raises(K.KeyRegistryError) as exc:
        consumer.refresh()
    assert exc.value.code == "anchor_log_behind"


def test_a_log_substituted_under_another_root_is_refused_by_the_pinned_root(tmp_path, supplier):
    s, _ = supplier
    consumer, anchor, log_path = _exchange(s, tmp_path / "consumer")
    other = World(tmp_path / "other", registry_id="supplier-org")
    other.install_operator("other-key-admin")
    other.register_active("supplier-exec-1", "other-key-admin")
    other_events = other.events()
    # Same length as the anchored log, different history: the head does not match the anchor.
    log_path.write_text("".join(json.dumps(e, sort_keys=True) + "\n" for e in other_events[: len(s.events())]), encoding="utf-8")
    with pytest.raises(K.KeyRegistryError) as exc:
        consumer.refresh()
    # The log is signed by a root the consumer does not pin. The pinned root rejects the signatures before the anchor is consulted.
    assert exc.value.code == "request_signature_invalid", exc.value.code


def test_a_tampered_exchanged_event_is_refused(tmp_path, supplier):
    s, _ = supplier
    consumer, anchor, log_path = _exchange(s, tmp_path / "consumer")
    lines = log_path.read_text(encoding="utf-8").splitlines()
    event = json.loads(lines[-1])
    event["request"]["payload"]["kid"] = "supplier-exec-evil" if "kid" in event["request"]["payload"] else event["request"]["payload"].get("op", "x")
    lines[-1] = json.dumps(event, sort_keys=True)
    log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    with pytest.raises(K.KeyRegistryError) as exc:
        consumer.refresh()
    assert exc.value.code in ("event_altered", "event_chain_broken", "anchor_head_mismatch"), exc.value.code


def test_concurrent_consumers_of_one_anchor_reach_the_same_verdict(tmp_path, supplier):
    s, seed = supplier
    auth = _authorization(seed, "supplier-exec-1", datetime.now(UTC))
    _exchange(s, tmp_path / "consumer")
    results: list = []
    lock = threading.Lock()

    def verify_once():
        trust = K.TrustConfig.load(tmp_path / "consumer" / "trust.json")
        anchor = SqliteAnchor(tmp_path / "consumer" / "anchor.sqlite", "supplier-org")
        registry = K.KeyRegistry(tmp_path / "consumer" / "registry.json", trust=trust, anchor=anchor)
        registry.refresh()
        verdict = verify_authorization_with_registry(auth, registry)
        with lock:
            results.append(verdict)

    threads = [threading.Thread(target=verify_once) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert results == ["supplier-exec-1"] * 8, results
