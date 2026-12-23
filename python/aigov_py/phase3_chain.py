"""Python reference for the Phase 3 chain-level checks (checkpoints, anchors, state heads, snapshots, manifests).

Mirrors `rust/src/ledger_checkpoint.rs`, `ledger_anchor.rs`, `state_head.rs`, `registry_snapshot.rs` and `evidence_manifest.rs`.
The Rust side reads the ledger file; this reference takes the ledger's record hashes as input, so both sides can check the
same shared vectors (`contracts/phase3/vectors.json`).

Every check fails closed: the first failing check raises `Phase3Refused` whose message names the reason. Shared vectors
assert acceptance, or that a refusal message contains an expected substring.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import datetime
from typing import Any

from aigov_py.crypto_trust import (
    CryptoTrustError,
    Reason,
    TrustStore,
    key_for_envelope,
    load_trust,
    payload_digest,
    verify_envelope,
)

CHECKPOINT_SCHEMA = "aigov.ledger_checkpoint.v2"
CHECKPOINT_PURPOSE = "ledger_checkpoint"
ANCHOR_SCHEMA = "aigov.ledger_anchor.v1"
ANCHOR_PURPOSE = "ledger_anchor"
STATE_HEAD_SCHEMA = "aigov.state_head.v1"
SNAPSHOT_SCHEMA = "aigov.registry_snapshot.v1"
SNAPSHOT_PURPOSE = "registry_snapshot"
MANIFEST_SCHEMA = "aigov.evidence_manifest.v2"
MANIFEST_PURPOSE = "evidence_manifest"
NO_PREVIOUS = "0" * 64
GENESIS = "GENESIS"
PROFILES = ("hybrid-v1",)


class Phase3Refused(Exception):
    """A chain-level check refused. The message names the reason."""


def _refuse(message: str) -> Phase3Refused:
    return Phase3Refused(message)


def _digest_of(payload: Any) -> str:
    try:
        return payload_digest(payload)
    except (CryptoTrustError, ValueError) as exc:
        raise _refuse(str(exc)) from exc


def _verify(
    envelope: Any,
    payload: Any,
    purpose: str,
    trust: TrustStore,
    now: datetime,
    key_time: datetime,
    label: str,
) -> None:
    if not isinstance(envelope, Mapping) or envelope.get("purpose") != purpose:
        raise _refuse(f"{label}: not signed for the {purpose} purpose")
    verdict = verify_envelope(
        envelope,
        payload=payload,
        trust=trust,
        now=now,
        allowed_profiles=PROFILES,
        key_time=key_time,
    )
    if verdict.reason is not Reason.OK:
        raise _refuse(f"{label}: {verdict.reason.value}")


# ------------------------------------------------------------------ checkpoints


def verify_checkpoint_links(
    checkpoints: Sequence[Mapping[str, Any]],
    trust: TrustStore,
    now: datetime,
    key_time: datetime,
) -> tuple[int, str]:
    """Structure and signatures of a checkpoint chain, with no ledger. Returns (last record count, ledger id)."""
    if not checkpoints:
        raise _refuse("no checkpoint to verify")
    ledger_id = checkpoints[0]["payload"].get("ledger_id", "")
    previous: Mapping[str, Any] | None = None
    last_count = 0
    for index, cp in enumerate(checkpoints):
        p = cp["payload"]
        if p.get("schema") != CHECKPOINT_SCHEMA:
            raise _refuse(f"checkpoint {index}: unknown schema")
        if p.get("ledger_id") != ledger_id:
            raise _refuse(f"checkpoint {index}: names a different ledger")
        if p.get("sequence") != index:
            raise _refuse(
                f"checkpoint {index}: sequence is not {index} (replay or reordering)"
            )
        expected = NO_PREVIOUS if previous is None else _digest_of(previous)
        if p.get("previous_checkpoint_sha256") != expected:
            raise _refuse(
                f"checkpoint {index}: does not link to the previous checkpoint"
            )
        count = p.get("record_count")
        if not isinstance(count, int) or count < 0:
            raise _refuse(f"checkpoint {index}: no record count")
        if count < last_count:
            raise _refuse(f"checkpoint {index}: record count went backwards")
        _verify(
            cp["envelope"],
            p,
            CHECKPOINT_PURPOSE,
            trust,
            now,
            key_time,
            f"checkpoint {index}",
        )
        if key_for_envelope(trust, cp["envelope"]) is None:
            raise _refuse(f"checkpoint {index}: signing key is not in the registry")
        last_count = count
        previous = p
    return last_count, ledger_id


def verify_checkpoint_chain(
    checkpoints: Sequence[Mapping[str, Any]],
    record_hashes: Sequence[str],
    trust: TrustStore,
    now: datetime,
    key_time: datetime,
) -> tuple[int, str]:
    """Links and signatures, then the ledger binding. Mirrors `verify_checkpoint_chain_against` in Rust."""
    last_count, ledger_id = verify_checkpoint_links(checkpoints, trust, now, key_time)
    verify_checkpoints_against_ledger(checkpoints, record_hashes)
    return last_count, ledger_id


def verify_checkpoints_against_ledger(
    checkpoints: Sequence[Mapping[str, Any]], record_hashes: Sequence[str]
) -> None:
    """The ledger must still hold the state each checkpoint committed to. `record_hashes` is the ledger's hash chain."""
    for index, cp in enumerate(checkpoints):
        p = cp["payload"]
        count = p["record_count"]
        if count > len(record_hashes):
            raise _refuse(
                f"checkpoint {index}: the ledger holds {len(record_hashes)} records, fewer than the {count} committed "
                "(truncation or rollback)"
            )
        head = GENESIS if count == 0 else record_hashes[count - 1]
        if p.get("chain_head") != head:
            raise _refuse(
                f"checkpoint {index}: the chain no longer carries the committed head (rewrite)"
            )


# ------------------------------------------------------------------ snapshots


def registry_digest(registry: Any) -> str:
    return payload_digest(registry)


def _keys_of(registry: Mapping[str, Any]) -> list[tuple[str, Mapping[str, Any]]]:
    out = []
    for issuer in registry.get("issuers", []):
        for key in issuer.get("keys", []):
            out.append((issuer.get("issuer_id", ""), key))
    return out


def _identity(issuer_id: str, key: Mapping[str, Any]) -> str:
    return f"{issuer_id}|{key.get('ed25519_public_key_base64', '')}|{key.get('ml_dsa_65_public_key_base64', '')}"


def check_history_preserved(prev: Mapping[str, Any], nxt: Mapping[str, Any]) -> None:
    """A key may not be removed; its window, purposes and tenants may not change; a recorded revocation is fixed."""
    next_keys = {_identity(i, k): k for i, k in _keys_of(nxt)}
    for issuer_id, key in _keys_of(prev):
        after = next_keys.get(_identity(issuer_id, key))
        if after is None:
            raise _refuse(
                f"a key of issuer {issuer_id} was removed from the registry history"
            )
        for field in (
            "profile",
            "purposes",
            "tenants",
            "active_from_utc",
            "active_until_utc",
        ):
            if key.get(field) != after.get(field):
                raise _refuse(
                    f"the {field} of a registered key changed (history rewrite)"
                )
        revoked = key.get("revoked_at_utc")
        if revoked is not None and after.get("revoked_at_utc") != revoked:
            raise _refuse(
                "a recorded revocation was changed or removed (history rewrite)"
            )


def verify_snapshot_chain(
    snapshots: Sequence[Mapping[str, Any]],
    admin_trust: TrustStore,
    now: datetime,
    key_time: datetime,
) -> int:
    """Returns the head sequence. Fails closed."""
    if not snapshots:
        raise _refuse("no snapshot to verify")
    previous: Mapping[str, Any] | None = None
    for index, s in enumerate(snapshots):
        p = s["payload"]
        if p.get("schema") != SNAPSHOT_SCHEMA:
            raise _refuse(f"snapshot {index}: unknown schema")
        if p.get("snapshot_sequence") != index:
            raise _refuse(
                f"snapshot {index}: sequence is not {index} (replay or reordering)"
            )
        expected = NO_PREVIOUS if previous is None else _digest_of(previous["payload"])
        if p.get("previous_snapshot_sha256") != expected:
            raise _refuse(f"snapshot {index}: does not link to the previous snapshot")
        _verify(
            s["envelope"],
            p,
            SNAPSHOT_PURPOSE,
            admin_trust,
            now,
            key_time,
            f"snapshot {index}",
        )
        if p.get("registry_sha256") != registry_digest(s["registry"]):
            raise _refuse(
                f"snapshot {index}: the registry does not match its committed digest"
            )
        keys = _keys_of(s["registry"])
        if p.get("issuer_count") != len(s["registry"].get("issuers", [])) or p.get(
            "key_count"
        ) != len(keys):
            raise _refuse(
                f"snapshot {index}: the registry counts do not match the commitment"
            )
        try:
            load_trust(s["registry"])
        except CryptoTrustError as exc:
            raise _refuse(
                f"snapshot {index}: registry refused: {exc.reason.value}"
            ) from exc
        if previous is not None:
            try:
                check_history_preserved(previous["registry"], s["registry"])
            except Phase3Refused as exc:
                raise _refuse(f"snapshot {index}: {exc}") from exc
        previous = s
    return len(snapshots) - 1


def _snapshot_head(snapshots: Sequence[Mapping[str, Any]]) -> str:
    return NO_PREVIOUS if not snapshots else _digest_of(snapshots[-1]["payload"])


# ------------------------------------------------------------------ anchors


def verify_anchor_chain(
    anchors: Sequence[Mapping[str, Any]],
    checkpoints: Sequence[Mapping[str, Any]],
    record_hashes: Sequence[str],
    checkpoint_trust: TrustStore,
    trust: TrustStore,
    now: datetime,
    key_time: datetime,
) -> None:
    if not anchors:
        raise _refuse("no anchor to verify")
    # The anchored checkpoints must verify (signatures and links) under the checkpoint trust root, not only by payload digest.
    if checkpoints:
        verify_checkpoint_links(checkpoints, checkpoint_trust, now, key_time)
    ledger_id = anchors[0]["payload"].get("ledger_id")
    previous: Mapping[str, Any] | None = None
    last_count = 0
    for index, a in enumerate(anchors):
        p = a["payload"]
        if p.get("schema") != ANCHOR_SCHEMA:
            raise _refuse(f"anchor {index}: unknown schema")
        if p.get("ledger_id") != ledger_id:
            raise _refuse(f"anchor {index}: names a different ledger")
        if p.get("anchor_sequence") != index:
            raise _refuse(
                f"anchor {index}: sequence is not {index} (replay or reordering)"
            )
        expected = NO_PREVIOUS if previous is None else _digest_of(previous)
        if p.get("previous_anchor_sha256") != expected:
            raise _refuse(f"anchor {index}: does not link to the previous anchor")
        _verify(
            a["envelope"], p, ANCHOR_PURPOSE, trust, now, key_time, f"anchor {index}"
        )
        count = p["record_count"]
        if count < last_count:
            raise _refuse(f"anchor {index}: record count went backwards")
        anchored = p["anchored_checkpoint_sha256"]
        cp = next(
            (c for c in checkpoints if _digest_of(c["payload"]) == anchored), None
        )
        if cp is None:
            raise _refuse(
                f"anchor {index}: the anchored checkpoint is missing from the presented chain (rollback of checkpoints)"
            )
        if (
            cp["payload"]["record_count"] != count
            or cp["payload"]["chain_head"] != p["chain_head"]
        ):
            raise _refuse(
                f"anchor {index}: the anchored checkpoint disagrees with its anchor"
            )
        if count > len(record_hashes):
            raise _refuse(
                f"anchor {index}: the ledger holds {len(record_hashes)} records, fewer than the {count} anchored "
                "(truncation or rollback)"
            )
        head = GENESIS if count == 0 else record_hashes[count - 1]
        if p["chain_head"] != head:
            raise _refuse(
                f"anchor {index}: the ledger no longer carries the anchored head (rewrite)"
            )
        last_count = count
        previous = p


# ------------------------------------------------------------------ state heads


def verify_state_heads(
    heads: Sequence[Mapping[str, Any]],
    record_hashes: Sequence[str],
    snapshots: Sequence[Mapping[str, Any]],
    witness_trust: TrustStore,
    snapshot_trust: TrustStore,
    now: datetime,
    key_time: datetime,
) -> None:
    if not heads:
        raise _refuse("no state head to verify")
    # The presented snapshot chain must verify under the administrator root before the witnessed snapshot is compared with it.
    if snapshots:
        verify_snapshot_chain(snapshots, snapshot_trust, now, key_time)
    previous: Mapping[str, Any] | None = None
    last_ledger = 0
    last_snapshots = 0
    for index, h in enumerate(heads):
        p = h["payload"]
        if p.get("schema") != STATE_HEAD_SCHEMA:
            raise _refuse(f"state head {index}: unknown schema")
        if p.get("state_sequence") != index:
            raise _refuse(
                f"state head {index}: sequence is not {index} (replay or reordering)"
            )
        expected = NO_PREVIOUS if previous is None else _digest_of(previous)
        if p.get("previous_state_head_sha256") != expected:
            raise _refuse(
                f"state head {index}: does not link to the previous state head"
            )
        _verify(
            h["envelope"],
            p,
            ANCHOR_PURPOSE,
            witness_trust,
            now,
            key_time,
            f"state head {index}",
        )
        ledger_count = p["ledger_record_count"]
        snapshot_count = p["snapshot_count"]
        if ledger_count < last_ledger or snapshot_count < last_snapshots:
            raise _refuse(f"state head {index}: a witnessed count went backwards")
        if ledger_count > len(record_hashes):
            raise _refuse(
                f"state head {index}: the ledger holds {len(record_hashes)} records, fewer than the {ledger_count} "
                "witnessed (rollback of the ledger)"
            )
        head = GENESIS if ledger_count == 0 else record_hashes[ledger_count - 1]
        if p["ledger_chain_head"] != head:
            raise _refuse(
                f"state head {index}: the ledger no longer carries the witnessed head (rewrite)"
            )
        if snapshot_count > len(snapshots):
            raise _refuse(
                f"state head {index}: the snapshot chain holds {len(snapshots)} snapshots, fewer than the "
                f"{snapshot_count} witnessed (rollback of the registry)"
            )
        if snapshot_count == 0:
            snap_ok = p["snapshot_head_sha256"] == NO_PREVIOUS
        else:
            snap_ok = (
                _digest_of(snapshots[snapshot_count - 1]["payload"])
                == p["snapshot_head_sha256"]
            )
        if not snap_ok:
            raise _refuse(
                f"state head {index}: the snapshot chain no longer carries the witnessed snapshot (rewrite or fork)"
            )
        last_ledger = ledger_count
        last_snapshots = snapshot_count
        previous = p


# ------------------------------------------------------------------ manifests


def verify_manifest(
    manifest: Mapping[str, Any],
    evidence: Mapping[str, bytes],
    checkpoints: Sequence[Mapping[str, Any]],
    snapshots: Sequence[Mapping[str, Any]],
    trust: TrustStore,
    snapshot_trust: TrustStore,
    now: datetime,
    key_time: datetime,
) -> None:
    import hashlib

    p = manifest["payload"]
    if p.get("schema") != MANIFEST_SCHEMA:
        raise _refuse("unknown manifest schema")
    _verify(manifest["envelope"], p, MANIFEST_PURPOSE, trust, now, key_time, "manifest")
    claimed = {i["name"]: i["sha256"] for i in p["evidence"]}
    presented = {
        name: hashlib.sha256(data).hexdigest() for name, data in evidence.items()
    }
    if len(claimed) != len(presented):
        raise _refuse(
            "the evidence set differs from the manifest (missing or extra item)"
        )
    for name, digest in claimed.items():
        if name not in presented:
            raise _refuse(f"evidence {name} is missing")
        if presented[name] != digest:
            raise _refuse(f"evidence {name} does not match its digest (altered)")
    # The presented checkpoint chain must verify under this trust root; a matching payload digest alone is not enough.
    if checkpoints:
        verify_checkpoint_links(checkpoints, trust, now, key_time)
    cp_ref = p["checkpoint"]["checkpoint_sha256"]
    if not any(_digest_of(c["payload"]) == cp_ref for c in checkpoints):
        raise _refuse("the referenced checkpoint is not in the presented chain")
    # The presented snapshot chain must verify under the administrator root: every snapshot, not only the committed head.
    if snapshots:
        verify_snapshot_chain(snapshots, snapshot_trust, now, key_time)
    count = p["trust_state"]["snapshot_count"]
    if count > len(snapshots):
        raise _refuse(
            f"the snapshot chain holds {len(snapshots)} snapshots, fewer than the {count} the manifest committed to "
            "(rollback of the registry)"
        )
    expected_head = (
        NO_PREVIOUS if count == 0 else _digest_of(snapshots[count - 1]["payload"])
    )
    if p["trust_state"]["snapshot_head_sha256"] != expected_head:
        raise _refuse(
            "the snapshot chain no longer carries the committed trust state (rewrite or fork)"
        )


__all__ = [
    "Phase3Refused",
    "check_history_preserved",
    "registry_digest",
    "verify_anchor_chain",
    "verify_checkpoint_chain",
    "verify_checkpoint_links",
    "verify_checkpoints_against_ledger",
    "verify_manifest",
    "verify_snapshot_chain",
    "verify_state_heads",
]
