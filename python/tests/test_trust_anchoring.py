"""R-7: the trust file is anchored by a root-signed trust_anchor event and the anchor row binds its version and digest.

Covers: acceptance of the anchored trust file, an out-of-band change (same version, different content), rollback to a lower
version, a version that was never anchored, a non-increasing anchor event, substitution and lowering at the anchor row,
legacy registries (accepted by default, refused when an anchored trust file is required), an interrupted commit and its
recovery, and concurrent anchoring.

An administrator submits through the registry that uses the currently anchored trust file, as the operator procedure says.
"""

from __future__ import annotations

import copy
import json
import re
import threading
from pathlib import Path
from typing import Any

import pytest
from _registry_world import World, write_secret_file
from _sqlite_anchor import SqliteAnchor

from aigov_py.trusted import keys as K
from aigov_py.trusted.registry_anchor import AnchorError, AnchorState, check_trust_transition


def _doc(world: World, version: int | None, *, cutoff: int | None = None) -> dict[str, Any]:
    """A trust document: the world's roots, optionally with a version and an extra retired root with a cutoff."""
    doc = copy.deepcopy(world.trust_doc)
    if version is not None:
        doc["trust_version"] = version
    if cutoff is not None:
        doc["roots"] = doc["roots"] + [{"kid": "root-b", "public_key_b64": world.root_pub, "status": "retired",
                                       "retired_after_seq": cutoff}]
    return doc


def _write(path: Path, doc: dict[str, Any]) -> Path:
    write_secret_file(path, json.dumps(doc, indent=2))
    return path


def _admin(world: World, trust_path: Path) -> K.KeyRegistry:
    """The administrator's registry: it uses the trust file that is currently anchored."""
    return K.KeyRegistry(world.registry_path, trust=K.TrustConfig.load(trust_path), anchor=world.anchor)


def _anchor(world: World, admin_trust: Path, doc: dict[str, Any], out: Path) -> Path:
    """Write ``doc`` as the new trust file and anchor it with a root-signed trust_anchor event."""
    new_path = _write(out, doc)
    admin = _admin(world, admin_trust)
    admin.refresh()
    request = K.KeyRegistry.sign_request(
        K.KeyRegistry.new_request(op="trust_anchor", actor="root-a", expected_version=admin.version,
                                  trust_version=doc["trust_version"], trust_digest=K.TrustConfig.from_dict(doc).digest),
        world.root_seed,
    )
    admin.apply(request)
    return new_path


def _reader(world: World, trust_path: Path, *, require: bool = False) -> K.KeyRegistry:
    return K.KeyRegistry(world.registry_path, trust=K.TrustConfig.load(trust_path), anchor=world.anchor,
                         require_trust_anchor=require)


@pytest.fixture()
def world(tmp_path: Path) -> World:
    w = World(tmp_path / "w")
    w.install_operator("ops-admin")
    return w


@pytest.fixture()
def v1(world: World, tmp_path: Path) -> Path:
    """The trust file of version 1, anchored. Returns its path, which is the file the administrator now uses."""
    return _anchor(world, world.trust_path, _doc(world, 1), tmp_path / "trust-v1.json")


def test_anchored_trust_file_is_accepted_and_bound_into_the_anchor(world, v1):
    row = world.anchor.current()
    assert row.trust_version == 1 and row.trust_digest == K.TrustConfig.from_dict(_doc(world, 1)).digest
    assert _reader(world, v1).version == row.seq


def test_a_changed_trust_file_with_the_same_version_is_refused(world, v1, tmp_path):
    """The out-of-band change R-7 describes: a cutoff edited without a new anchored version."""
    edited = _write(tmp_path / "edited.json", _doc(world, 1, cutoff=5))
    with pytest.raises(K.KeyRegistryError) as err:
        _reader(world, edited).refresh()
    assert err.value.code == "trust_file_not_anchored"


def test_a_rolled_back_trust_file_is_refused(world, v1, tmp_path):
    v2 = _anchor(world, v1, _doc(world, 2, cutoff=5), tmp_path / "trust-v2.json")
    assert _reader(world, v2).version == world.anchor.current().seq
    old = _write(tmp_path / "old-v1.json", _doc(world, 1))
    with pytest.raises(K.KeyRegistryError) as err:
        _reader(world, old).refresh()
    assert err.value.code == "trust_rollback"


def test_a_newer_trust_file_that_was_never_anchored_is_refused(world, v1, tmp_path):
    newer = _write(tmp_path / "newer.json", _doc(world, 2, cutoff=5))
    with pytest.raises(K.KeyRegistryError) as err:
        _reader(world, newer).refresh()
    assert err.value.code == "trust_file_not_anchored"


def test_a_trust_anchor_event_must_increase_the_version(world, v1, tmp_path):
    with pytest.raises(K.KeyRegistryError) as err:
        _anchor(world, v1, _doc(world, 1, cutoff=5), tmp_path / "again.json")
    assert err.value.code == "trust_version_not_increasing"


def test_the_anchor_row_refuses_a_substituted_digest_at_the_same_version(world, v1):
    current = world.anchor.current()
    forged = AnchorState(current.seq, current.head_hash, 1, "f" * 64)
    with pytest.raises(AnchorError) as err, world.anchor.exclusive() as tx:
        tx.set(forged, expected=tx.current())
    assert err.value.code == "trust_substitution"


def test_the_anchor_row_refuses_a_lower_trust_version(world, v1, tmp_path):
    _anchor(world, v1, _doc(world, 2, cutoff=5), tmp_path / "trust-v2.json")
    current = world.anchor.current()
    lowered = AnchorState(current.seq, current.head_hash, 1, K.TrustConfig.from_dict(_doc(world, 1)).digest)
    with pytest.raises(AnchorError) as err, world.anchor.exclusive() as tx:
        tx.set(lowered, expected=tx.current())
    assert err.value.code == "trust_rollback"


def test_a_head_only_write_cannot_silently_drop_the_anchored_trust(world, v1):
    """Writers that advance the head must carry the trust fields. Dropping them would move the trust file back to legacy."""
    current = world.anchor.current()
    with pytest.raises(AnchorError) as err, world.anchor.exclusive() as tx:
        tx.set(AnchorState(current.seq, current.head_hash), expected=tx.current())
    assert err.value.code in ("trust_rollback", "trust_substitution")


def test_a_new_trust_version_must_carry_its_digest():
    with pytest.raises(AnchorError) as err:
        check_trust_transition(AnchorState(3, "h", 0, None), AnchorState(4, "h2", 1, None))
    assert err.value.code == "trust_digest_missing"


def test_legacy_registry_is_accepted_by_default_and_refused_when_an_anchored_trust_file_is_required(world, tmp_path):
    legacy = _write(tmp_path / "legacy.json", _doc(world, None))
    assert _reader(world, legacy).version == world.reg.version
    with pytest.raises(K.KeyRegistryError) as err:
        _reader(world, legacy, require=True).refresh()
    assert err.value.code == "trust_unanchored"


def test_a_versioned_trust_file_that_was_never_anchored_is_refused_on_a_legacy_registry(world, tmp_path):
    versioned = _write(tmp_path / "versioned.json", _doc(world, 1))
    with pytest.raises(K.KeyRegistryError) as err:
        _reader(world, versioned).refresh()
    assert err.value.code == "trust_unanchored"


def test_an_interrupted_trust_anchor_is_recovered_by_reconcile(world, tmp_path):
    doc = _doc(world, 1)
    digest = K.TrustConfig.from_dict(doc).digest
    world.reg.refresh()
    request = K.KeyRegistry.sign_request(
        K.KeyRegistry.new_request(op="trust_anchor", actor="root-a", expected_version=world.reg.version,
                                  trust_version=1, trust_digest=digest),
        world.root_seed,
    )

    def crash() -> None:
        raise RuntimeError("simulated crash between the append and the anchor commit")

    with pytest.raises(RuntimeError):
        world.reg._submit(request, hook=crash)
    trust_path = _write(tmp_path / "trust-v1.json", doc)
    with pytest.raises(K.KeyRegistryError) as err:
        _reader(world, trust_path).refresh()
    assert err.value.code == "anchor_log_ahead"
    new = K.KeyRegistry(world.registry_path, trust=K.TrustConfig.load(trust_path), anchor=world.anchor,
                        verify=False).reconcile()
    assert new.trust_version == 1 and new.trust_digest == digest
    assert _reader(world, trust_path).version == world.anchor.current().seq


def test_concurrent_writers_anchor_exactly_one_trust_version(tmp_path):
    world = World(tmp_path / "w", anchor=SqliteAnchor(tmp_path / "anchor.sqlite", "test-registry"))
    world.install_operator("ops-admin")
    base_version = world.reg.version
    # Two different trust documents claim the same next version: exactly one may be anchored.
    requests = []
    for cutoff in (4, 9):
        doc = _doc(world, 1, cutoff=cutoff)
        requests.append(K.KeyRegistry.sign_request(
            K.KeyRegistry.new_request(op="trust_anchor", actor="root-a", expected_version=base_version,
                                      trust_version=1, trust_digest=K.TrustConfig.from_dict(doc).digest),
            world.root_seed,
        ))
    outcomes: list[str] = []
    lock = threading.Lock()

    def submit(request: dict) -> None:
        reader = K.KeyRegistry(world.registry_path, trust=world.trust, anchor=world.anchor)
        try:
            reader._submit(request)
            result = "ok"
        except K.KeyRegistryError as exc:
            result = exc.code
        with lock:
            outcomes.append(result)

    threads = [threading.Thread(target=submit, args=(r,)) for r in requests]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert outcomes.count("ok") == 1, outcomes
    losers = {code for code in outcomes if code != "ok"}
    assert losers <= {"version_conflict", "anchor_conflict", "anchor_log_ahead", "anchor_trust_mismatch", "trust_rollback"}, outcomes
    assert world.anchor.current().trust_version == 1


def test_python_and_rust_reproduce_the_same_trust_digest():
    """The shared fixture is read by Python here and by key_registry.rs (rust_reproduces_the_python_trust_digest_and_version)."""
    fixture = json.loads((Path(__file__).resolve().parents[2] / "rust" / "tests" / "fixtures" / "trust_digest_fixture.json")
                         .read_text(encoding="utf-8"))
    trust = K.TrustConfig.from_dict(fixture["document"])
    assert trust.digest == fixture["sha256"]
    assert trust.version == 2


def test_python_verifies_the_cross_language_anchored_log_fixture():
    """The log and anchor that Rust verifies in key_registry.rs (rust_verifies_a_python_log_with_an_anchored_trust_file)."""
    base = Path(__file__).resolve().parents[2] / "rust" / "tests" / "fixtures" / "key_registry_trust_anchor"
    events = [json.loads(line) for line in (base / "registry.json.events.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]
    trust = K.TrustConfig.from_dict(json.loads((base / "trust.json").read_text(encoding="utf-8")))
    anchor_doc = json.loads((base / "anchor.json").read_text(encoding="utf-8"))
    anchor = AnchorState(anchor_doc["seq"], anchor_doc["head_hash"], anchor_doc["trust_version"], anchor_doc["trust_digest"])
    state = K.verify_log(events, trust)
    K.check_anchor(events, anchor, state=state, trust=trust)
    expected = json.loads((base / "expected.json").read_text(encoding="utf-8"))
    assert (state.version, state.trust_version, state.trust_digest) == (
        expected["version"], expected["trust_version"], expected["trust_digest"])
