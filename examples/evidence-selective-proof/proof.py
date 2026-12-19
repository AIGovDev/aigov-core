"""Experimental single-event proofs. Verification does not load an audit export."""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import secrets
import stat
import sys
from pathlib import Path
from typing import Any

from nacl.exceptions import BadSignatureError
from nacl.signing import SigningKey, VerifyKey

SCHEMA = "aigov.selective-event-attestation.v1"
PREFIX = b"aigov-selective-event-attestation-v1\x00"
MAX_EVENTS = 10_000
MAX_SOURCE = 16 * 1024 * 1024
MAX_PROOF = 1024 * 1024
MANIFEST_KEYS = {
    "schema", "source_sha256", "source_run_id", "count", "root_sha256", "issuer_key_sha256",
}
PROOF_KEYS = {"manifest", "signature_hex", "event", "index", "salt_hex", "siblings_sha256"}


def strict_pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
    value: dict[str, Any] = {}
    for key, element in items:
        if key in value:
            raise ValueError("ambiguous JSON")
        value[key] = element
    return value


def reject_constant(_: str) -> Any:
    raise ValueError("unsupported numeric constant")


def read_limited(path: Path, limit: int) -> bytes:
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("input exceeds profile size limit")
    return data


def decode(raw: bytes) -> Any:
    return json.loads(raw.decode("utf-8"), object_pairs_hook=strict_pairs,
                      parse_constant=reject_constant)


def canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, allow_nan=False,
                      separators=(",", ":")).encode("utf-8")


def sha(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def fixed_hex(value: Any, size: int) -> bytes:
    if not isinstance(value, str) or not re.fullmatch(rf"[0-9a-f]{{{size*2}}}", value):
        raise ValueError("invalid lowercase hex field")
    return bytes.fromhex(value)


def integer(value: Any, minimum: int, maximum: int) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError("integer outside profile")
    return value


def nonempty(value: Any) -> str:
    if not isinstance(value, str) or not value or value.strip() != value:
        raise ValueError("invalid identifier")
    return value


def leaf(index: int, count: int, salt: bytes, event: dict[str, Any]) -> bytes:
    return sha(PREFIX + b"leaf\x00" + index.to_bytes(8, "big") + count.to_bytes(8, "big")
               + salt + canonical(event))


def node(left: bytes, right: bytes) -> bytes:
    return sha(PREFIX + b"node\x00" + left + right)


def signed_message(manifest: dict[str, Any]) -> bytes:
    return PREFIX + b"manifest\x00" + canonical(manifest)


def read_private_seed(path: Path) -> bytes:
    # POSIX-only issuance. No argv secret, symlink, public permissions,
    # nonregular input, or unbounded key file.
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        mode = os.fstat(stream.fileno()).st_mode
        if not stat.S_ISREG(mode) or stat.S_IMODE(mode) & 0o077:
            raise ValueError("sidecar seed must be a private regular file (mode 0600)")
        return fixed_hex(stream.read(128).decode("ascii").strip(), 32)


def issue(source_path: Path, trust_path: Path, seed_path: Path, index: int) -> dict[str, Any]:
    # The existing verify path deliberately rejects envelope formats that do not
    # bind the whole document. Resolve relative to the reviewed example, not cwd.
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "evidence-interoperability"))
    from interop import Problem, core_and_trust, verify

    source = read_limited(source_path, MAX_SOURCE)
    doc = decode(source)
    try:
        verifier = core_and_trust(trust_path)
        verified = verify(doc, verifier)
    except Problem as exc:
        raise ValueError("source export could not be verified") from exc
    run_id = nonempty(verified["run_id"])
    events = doc["evidence_events"]
    count = integer(len(events), 1, MAX_EVENTS)
    position = integer(index, 0, count - 1)
    ids = set()
    for event in events:
        event_id = nonempty(event.get("event_id"))
        if event_id in ids or event.get("run_id") != run_id:
            raise ValueError("ambiguous event identity or run context")
        ids.add(event_id)

    # Do not let a source-signing key stand in for the independent attestor.
    key = SigningKey(read_private_seed(seed_path))
    public = bytes(key.verify_key)
    _, trust = verifier
    if any(base64.b64decode(raw) == public for entry in trust for raw in entry.pubkeys_base64):
        raise ValueError("sidecar key must differ from the source trust keys")
    salts = [secrets.token_bytes(32) for _ in events]
    level = [leaf(i, count, salts[i], event) for i, event in enumerate(events)]
    siblings = []
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        siblings.append(level[position ^ 1].hex())
        level = [node(level[i], level[i + 1]) for i in range(0, len(level), 2)]
        position //= 2
    manifest = {
        "schema": SCHEMA, "source_sha256": sha(source).hex(), "source_run_id": run_id,
        "count": count, "root_sha256": level[0].hex(), "issuer_key_sha256": sha(public).hex(),
    }
    proof = {
        "manifest": manifest, "signature_hex": key.sign(signed_message(manifest)).signature.hex(),
        "event": events[index], "index": index, "salt_hex": salts[index].hex(),
        "siblings_sha256": siblings,
    }
    if len(canonical(proof)) + 1 > MAX_PROOF:
        raise ValueError("proof exceeds profile size limit")
    return proof


def verify_proof(proof: Any, public_key: str, expected_source: str, expected_run: str) -> dict[str, Any]:
    if not isinstance(proof, dict) or set(proof) != PROOF_KEYS:
        raise ValueError("invalid proof shape")
    manifest = proof["manifest"]
    if not isinstance(manifest, dict) or set(manifest) != MANIFEST_KEYS or manifest["schema"] != SCHEMA:
        raise ValueError("invalid manifest")
    key = fixed_hex(public_key, 32)
    if fixed_hex(manifest["issuer_key_sha256"], 32) != sha(key):
        raise ValueError("wrong pinned sidecar signer")
    if (fixed_hex(manifest["source_sha256"], 32) != fixed_hex(expected_source, 32)
            or nonempty(manifest["source_run_id"]) != nonempty(expected_run)):
        raise ValueError("wrong source context")
    root = fixed_hex(manifest["root_sha256"], 32)
    count = integer(manifest["count"], 1, MAX_EVENTS)
    index = integer(proof["index"], 0, count - 1)
    VerifyKey(key).verify(signed_message(manifest), fixed_hex(proof["signature_hex"], 64))

    event, siblings = proof["event"], proof["siblings_sha256"]
    if not isinstance(event, dict) or event.get("run_id") != expected_run:
        raise ValueError("wrong event shape or run")
    nonempty(event.get("event_id"))
    if not isinstance(siblings, list) or len(siblings) != (count - 1).bit_length():
        raise ValueError("invalid sibling path length")
    value = leaf(index, count, fixed_hex(proof["salt_hex"], 32), event)
    position, width = index, count
    for item in siblings:
        sibling = fixed_hex(item, 32)
        if position == width - 1 and width % 2 and sibling != value:
            raise ValueError("noncanonical odd-node duplicate")
        value = node(sibling, value) if position % 2 else node(value, sibling)
        position //= 2
        width = (width + 1) // 2
    if value != root:
        raise ValueError("invalid selective inclusion")
    return {
        "attestation_verified": True,
        "original_export_signature_verified": False,
        "source_sha256": expected_source, "source_run_id": expected_run,
        "index": index, "event": event,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    issuer = modes.add_parser("issue")
    issuer.add_argument("source", type=Path)
    issuer.add_argument("--source-trust", type=Path, required=True)
    issuer.add_argument("--sidecar-seed-file", type=Path, required=True)
    issuer.add_argument("--index", type=int, required=True)
    judge = modes.add_parser("verify")
    judge.add_argument("proof", type=Path)
    judge.add_argument("--pinned-sidecar-public-key", required=True)
    judge.add_argument("--expected-source-sha256", required=True)
    judge.add_argument("--expected-run-id", required=True)
    args = parser.parse_args()
    try:
        if args.mode == "issue":
            result = issue(args.source, args.source_trust, args.sidecar_seed_file, args.index)
        else:
            result = verify_proof(decode(read_limited(args.proof, MAX_PROOF)),
                                  args.pinned_sidecar_public_key, args.expected_source_sha256,
                                  args.expected_run_id)
        sys.stdout.buffer.write(canonical(result) + b"\n")
    except (ValueError, OSError, TypeError, RecursionError, BadSignatureError):
        print(f"error: selective proof {args.mode} failed", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
