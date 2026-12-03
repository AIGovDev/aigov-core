"""Trust-root rotation, retirement, revocation, substitution, crash recovery, and concurrent verification (G03).

A registry's roots are pinned by each consumer in a trust file the registry cannot change. Rotating a root therefore means publishing a new
trust file: the new root is ``current``, and the old root is ``retired`` with ``retired_after_seq``, the last sequence number it may sign.
These tests drive that lifecycle through real signed logs and a SQLite anchor, and assert the refusal code for each violation.

Forged events below are chained and hashed exactly as the registry hashes its own events, so the only thing wrong with each one is the
violation under test.

Not covered here: how a consumer obtains a new trust file (out of band by design), and a retired root whose key is stolen while a consumer
still pins it as current. Both are limitations in the checklist.
"""

from __future__ import annotations

import json
import threading
from datetime import UTC, datetime
from pathlib import Path

import pytest
from concurrent.futures import ProcessPoolExecutor

from _registry_world import World, settle_anchor, write_secret_file, _verify_worker
from _sqlite_anchor import SqliteAnchor
from aigov_py.trusted import keys as K
from aigov_py.trusted.authorization import verify_authorization_with_registry
from aigov_py.trusted.registry_anchor import AnchorState
from test_cross_organization_key_trust import _authorization


def _write_events(path: Path, events: list[dict]) -> None:
    path.write_text("".join(json.dumps(e, sort_keys=True) + "\n" for e in events), encoding="utf-8")


def _trust_doc(registry_id: str, roots: list[dict]) -> dict:
    return {"schema": K.TRUST_SCHEMA, "registry_id": registry_id, "roots": roots}


def _root(kid: str, pub: str, status: str = "current", retired_after_seq: int | None = None) -> dict:
    doc = {"kid": kid, "public_key_b64": pub, "status": status}
    if retired_after_seq is not None:
        doc["retired_after_seq"] = retired_after_seq
    return doc


def _signed_request(seed: str, actor: str, expected_version: int, op: str, **fields) -> dict:
    return K.KeyRegistry.sign_request(K.KeyRegistry.new_request(op=op, actor=actor, expected_version=expected_version, **fields), seed)


def _chain(events: list[dict], request: dict) -> list[dict]:
    """Append ``request`` as the next event, chained and hashed as the registry does. The request is not checked here."""
    prev = events[-1]["hash"] if events else None
    body = {"schema": K.EVENT_SCHEMA, "seq": len(events) + 1, "prev_hash": prev, "request": request}
    return events + [{**body, "hash": K._event_hash(body)}]


def _new_pub() -> str:
    return K.new_signing_seed()[1]


class Rotation:
    """A supplier registry whose root moved from root-a to root-b. ``cutover`` is the last sequence root-a may sign."""

    def __init__(self, tmp_path: Path, registry_id: str = "rot-org") -> None:
        self.registry_id = registry_id
        self.world = World(tmp_path / "supplier", registry_id=registry_id)
        self.world.install_operator("keyadmin-1")
        # root-a has signed only the genesis operator install so far: its last root-signed sequence is the cutover.
        self.cutover = len(self.world.events())
        self.exec1_seed = self.world.register_active("exec-1", "keyadmin-1")
        self.root_a_seed, self.root_a_pub = self.world.root_seed, self.world.root_pub
        self.root_b_seed, self.root_b_pub = K.new_signing_seed()
        self.trust_v1 = _trust_doc(registry_id, [_root("root-a", self.root_a_pub)])
        self.trust_v2 = _trust_doc(registry_id, [
            _root("root-a", self.root_a_pub, "retired", retired_after_seq=self.cutover),
            _root("root-b", self.root_b_pub),
        ])

    def rotate_root(self) -> None:
        """Publish the rotation in the supplier's own trust file, reload the registry under it, then root-b signs an operation."""
        write_secret_file(self.world.trust_path, json.dumps(self.trust_v2, indent=2))
        self.world.trust = K.TrustConfig.load(self.world.trust_path)
        self.world.reg = K.KeyRegistry(self.world.registry_path, trust=self.world.trust, anchor=self.world.anchor)
        self.world.reg.refresh()
        self.root_op_as("root-b", self.root_b_seed, "operator_install", identity="keyadmin-2", public_key_b64=_new_pub(),
                        roles=["keyadmin"])

    def root_op_as(self, actor: str, seed: str, op: str, **fields) -> None:
        self.world.reg.refresh()
        self.world.reg.apply(_signed_request(seed, actor, self.world.reg.version, op, **fields))

    def consumer(self, tmp_path: Path, trust_doc: dict, name: str) -> Path:
        """A consumer directory that pins ``trust_doc`` and anchors the supplier's current log in its own SQLite anchor."""
        d = tmp_path / name
        d.mkdir(parents=True, exist_ok=True)
        trust_path = d / "trust.json"
        write_secret_file(trust_path, json.dumps(trust_doc))
        anchor = SqliteAnchor(d / "anchor.sqlite", self.registry_id)
        anchor.init()
        events = self.world.events()
        _write_events(d / "registry.json.events.jsonl", events)
        settle_anchor(self.world)
        state = self.world.anchor.current()
        with anchor.exclusive() as tx:
            tx.set(AnchorState(len(events), state.head_hash), expected=tx.current())
        return d

    def open_consumer(self, d: Path) -> K.KeyRegistry:
        """Open the consumer's registry. The constructor verifies the log, so a refusal is raised here, as it would be in Core."""
        trust = K.TrustConfig.load(d / "trust.json")
        return K.KeyRegistry(d / "registry.json", trust=trust, anchor=SqliteAnchor(d / "anchor.sqlite", self.registry_id))


@pytest.fixture()
def rotated(tmp_path):
    r = Rotation(tmp_path)
    r.rotate_root()
    return r


def test_history_signed_by_the_retired_root_is_still_accepted_under_the_new_trust_file(tmp_path):
    r = Rotation(tmp_path)
    auth = _authorization(r.exec1_seed, "exec-1", datetime.now(UTC))
    r.rotate_root()
    consumer = r.open_consumer(r.consumer(tmp_path, r.trust_v2, "consumer-accept"))
    assert verify_authorization_with_registry(auth, consumer) == "exec-1"
    assert consumer.state.version == len(r.world.events())


def test_a_consumer_that_still_pins_only_the_old_root_refuses_the_rotated_log(tmp_path):
    """Root-b cannot sign under a trust file that does not name it. The rotation is therefore a deliberate consumer update."""
    r = Rotation(tmp_path)
    r.rotate_root()
    d = r.consumer(tmp_path, r.trust_v1, "consumer-old-trust")
    with pytest.raises(K.KeyRegistryError) as exc:
        r.open_consumer(d)
    assert exc.value.code == "root_not_authorized", exc.value.code


def test_a_retired_root_signature_after_the_cutoff_is_refused(rotated, tmp_path):
    r = rotated
    events = _chain(r.world.events(), _signed_request(r.root_a_seed, "root-a", len(r.world.events()), "operator_install",
                                                      identity="keyadmin-evil", public_key_b64=_new_pub(), roles=["keyadmin"]))
    d = r.consumer(tmp_path, r.trust_v2, "consumer-retired")
    _write_events(d / "registry.json.events.jsonl", events)
    with pytest.raises(K.KeyRegistryError) as exc:
        r.open_consumer(d)
    assert exc.value.code == "root_not_authorized", exc.value.code


def test_lowering_the_retirement_cutoff_refuses_history_signed_before_it(rotated, tmp_path):
    r = rotated
    lowered = _trust_doc(r.registry_id, [
        _root("root-a", r.root_a_pub, "retired", retired_after_seq=r.cutover - 1),
        _root("root-b", r.root_b_pub),
    ])
    d = r.consumer(tmp_path, lowered, "consumer-lowered")
    with pytest.raises(K.KeyRegistryError) as exc:
        r.open_consumer(d)
    assert exc.value.code == "root_not_authorized", exc.value.code


def test_a_root_removed_from_the_trust_file_refuses_the_whole_log(rotated, tmp_path):
    r = rotated
    removed = _trust_doc(r.registry_id, [_root("root-b", r.root_b_pub)])
    d = r.consumer(tmp_path, removed, "consumer-revoked")
    with pytest.raises(K.KeyRegistryError) as exc:
        r.open_consumer(d)
    assert exc.value.code == "root_not_authorized", exc.value.code


def test_a_log_extended_under_an_unpinned_key_is_refused(rotated, tmp_path):
    r = rotated
    impostor_seed = K.new_signing_seed()[0]
    events = _chain(r.world.events(), _signed_request(impostor_seed, "root-b", len(r.world.events()), "operator_install",
                                                      identity="keyadmin-evil", public_key_b64=_new_pub(), roles=["keyadmin"]))
    d = r.consumer(tmp_path, r.trust_v2, "consumer-subst")
    _write_events(d / "registry.json.events.jsonl", events)
    with pytest.raises(K.KeyRegistryError) as exc:
        r.open_consumer(d)
    assert exc.value.code == "request_signature_invalid", exc.value.code


def test_a_truncated_last_line_after_a_crash_is_refused_until_the_log_is_whole(rotated, tmp_path):
    r = rotated
    d = r.consumer(tmp_path, r.trust_v2, "consumer-crash")
    consumer = r.open_consumer(d)  # verified while the log was whole
    full = (d / "registry.json.events.jsonl").read_text(encoding="utf-8")
    (d / "registry.json.events.jsonl").write_text(full[: len(full) - 25], encoding="utf-8")  # crash mid-append
    with pytest.raises(K.KeyRegistryError) as exc:
        consumer.refresh()
    assert exc.value.code in ("event_unparseable", "anchor_log_behind"), exc.value.code
    (d / "registry.json.events.jsonl").write_text(full, encoding="utf-8")  # the interrupted write is completed
    consumer.refresh()
    assert consumer.state.version == len(r.world.events())


def test_an_event_logged_but_not_anchored_after_a_crash_is_refused_then_reconciled(rotated, tmp_path):
    """The write path appends the event, then commits the anchor. A crash between the two leaves the log ahead of the anchor."""
    r = rotated
    d = r.consumer(tmp_path, r.trust_v2, "consumer-ahead")
    consumer = r.open_consumer(d)
    crashed = {"done": False}

    class Crash(Exception):
        pass

    def crash_before_anchor():
        crashed["done"] = True
        raise Crash()

    r.world.reg.refresh()
    req = _signed_request(r.root_b_seed, "root-b", r.world.reg.version, "operator_install", identity="keyadmin-3",
                          public_key_b64=_new_pub(), roles=["keyadmin"])
    with pytest.raises(Crash):
        r.world.reg._submit(req, hook=crash_before_anchor)
    assert crashed["done"]
    _write_events(d / "registry.json.events.jsonl", r.world.events())
    # The consumer now sees one event more than its anchor: refused, not accepted.
    with pytest.raises(K.KeyRegistryError) as exc:
        consumer.refresh()
    assert exc.value.code == "anchor_log_ahead", exc.value.code
    # The writer reconciles its own anchor to the log. The consumer's anchor is a separate copy, so the consumer stays refused until
    # the supplier's new head is re-exchanged. That is the intended behavior: a consumer never accepts an unanchored tail.
    state = r.world.reg.reconcile()
    assert state.seq == len(r.world.events())


def test_concurrent_verification_during_rotation_never_raises_an_unexpected_error(tmp_path):
    """Eight readers verify an authorization while the supplier writes under the rotated root. Every verdict is either accepted, or a
    transient anchor refusal while a write is in flight. No reader may raise anything else, and every accepted verdict is the same."""
    r = Rotation(tmp_path)
    r.rotate_root()
    auth = _authorization(r.exec1_seed, "exec-1", datetime.now(UTC))
    stop = threading.Event()
    verdicts: list[str] = []
    unexpected: list[str] = []
    lock = threading.Lock()

    def reader():
        while not stop.is_set():
            try:
                reg = r.world.reader()
                reg.refresh()
                v = verify_authorization_with_registry(auth, reg)
                with lock:
                    verdicts.append(v)
            except K.KeyRegistryError as exc:
                with lock:
                    if exc.code not in ("anchor_log_behind", "anchor_log_ahead", "anchor_head_mismatch"):
                        unexpected.append(exc.code)
            except Exception as exc:  # noqa: BLE001 - any other exception is a failure
                with lock:
                    unexpected.append(f"{type(exc).__name__}: {exc}")

    threads = [threading.Thread(target=reader) for _ in range(8)]
    for t in threads:
        t.start()
    for i in range(6):
        r.root_op_as("root-b", r.root_b_seed, "operator_install", identity=f"keyadmin-c{i}", public_key_b64=_new_pub(), roles=["keyadmin"])
    stop.set()
    for t in threads:
        t.join()
    assert unexpected == [], unexpected[:3]
    assert verdicts, "no reader completed a verification"
    assert set(verdicts) == {"exec-1"}, set(verdicts)


def test_separate_processes_verify_during_rotation_and_agree(tmp_path):
    """Four separate processes open the same registry and anchor and verify an authorization while the supplier writes under the
    rotated root. Each process's verdict is the accepted verdict or a transient anchor refusal. No process may accept a verdict that
    differs from another's accepted verdict, and none may raise an unexpected error."""
    r = Rotation(tmp_path)
    r.rotate_root()
    auth = _authorization(r.exec1_seed, "exec-1", datetime.now(UTC))
    transient = {"anchor_log_behind", "anchor_log_ahead", "anchor_head_mismatch"}
    with ProcessPoolExecutor(max_workers=4) as pool:
        futures = []
        for _ in range(4):
            futures.append(pool.submit(_verify_worker, (str(r.world.root), r.registry_id, auth)))
        for i in range(4):
            r.root_op_as("root-b", r.root_b_seed, "operator_install", identity=f"keyadmin-p{i}", public_key_b64=_new_pub(), roles=["keyadmin"])
        results = [f.result(timeout=120) for f in futures]
    accepted = {v for v in results if v == "exec-1"}
    unexpected = [v for v in results if v != "exec-1" and v not in transient]
    assert unexpected == [], results
    assert accepted, results
    assert set(results) <= {"exec-1"} | transient, results
