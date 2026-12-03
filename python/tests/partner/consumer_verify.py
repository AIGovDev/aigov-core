#!/usr/bin/env python3
"""Consumer-side verification of another organization's trust exchange. Needs no private keys.

The consuming organization runs this with only the public handoff from the supplier:

  --trust        the supplier's trust file (public keys of its roots), received out of band
  --expect-fingerprint  SHA-256 of the canonical trust file, obtained out of band from the supplier, NOT from the exchange channel
  --events       the exchanged signed event log (JSON lines)
  --anchor-seq / --anchor-head  the supplier's current anchor, obtained out of band
  --anchor-trust-version / --anchor-trust-digest  the anchored trust version and digest (defaults: 0 and none, a legacy anchor)
  --authorization  optional signed authorization to verify against the imported log
  --workdir      the consumer's own state directory (its anchor and registry copy live here)

Exit codes: 0 accepted; 2 trust input refused (fingerprint mismatch or unreadable trust file); 1 log or authorization
refused (tampering, truncation, rollback below the recorded anchor, or an unpinned key). The verdict is printed as JSON.

The script never reads or writes supplier state. A rollback is refused when the consumer already recorded a higher
anchor sequence than the one now presented.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve()
TESTS = HERE.parents[1]  # python/tests
PYTHON = HERE.parents[2]  # python/
sys.path.insert(0, str(PYTHON))
sys.path.insert(0, str(TESTS))

from _sqlite_anchor import SqliteAnchor

from aigov_py.canonical_json import canonical_bytes
from aigov_py.trusted import keys as K
from aigov_py.trusted.authorization import Refused, verify_authorization_with_registry
from aigov_py.trusted.registry_anchor import AnchorState


def trust_fingerprint(trust_doc: dict) -> str:
    """The fingerprint a supplier publishes out of band: SHA-256 over the canonical JSON of the trust document."""
    return hashlib.sha256(canonical_bytes(trust_doc)).hexdigest()


def verify(args: argparse.Namespace) -> tuple[int, dict]:
    trust_doc = json.loads(Path(args.trust).read_text(encoding="utf-8"))
    fingerprint = trust_fingerprint(trust_doc)
    if fingerprint != args.expect_fingerprint.strip().lower():
        return 2, {
            "verdict": "refused",
            "step": "trust_fingerprint",
            "observed": fingerprint,
        }

    workdir = Path(args.workdir)
    workdir.mkdir(parents=True, exist_ok=True)
    trust_copy = workdir / "trust.json"
    # The trust file must be readable only by its owner (enforced by the library); the consumer writes its own copy that way.
    trust_copy.write_bytes(Path(args.trust).read_bytes())
    trust_copy.chmod(0o600)
    trust = K.TrustConfig.load(trust_copy)

    anchor = SqliteAnchor(workdir / "anchor.sqlite", args.registry_id)
    if anchor.current() is None:
        anchor.init()
    previous = anchor.current()
    digest = args.anchor_trust_digest or None
    presented = AnchorState(args.anchor_seq, args.anchor_head, args.anchor_trust_version, digest)
    if previous is not None and presented.seq < previous.seq:
        return 1, {
            "verdict": "refused",
            "step": "anchor_rollback",
            "recorded_seq": previous.seq,
            "presented_seq": presented.seq,
        }
    with anchor.exclusive() as tx:
        current = tx.current()
        tx.set(presented, expected=current)

    registry_path = workdir / "registry.json"
    events_copy = registry_path.with_name(registry_path.name + ".events.jsonl")
    shutil.copyfile(args.events, events_copy)
    try:
        registry = K.KeyRegistry(registry_path, trust=trust, anchor=anchor)
    except (K.KeyRegistryError, K.RegistryIntegrityError) as exc:
        return 1, {
            "verdict": "refused",
            "step": "log_verification",
            "reason": type(exc).__name__,
            "detail": str(exc)[:300],
        }

    result: dict = {
        "verdict": "accepted",
        "step": "log_verification",
        "anchor_seq": presented.seq,
    }
    if args.authorization:
        signed = json.loads(Path(args.authorization).read_text(encoding="utf-8"))
        try:
            result["authorization_key"] = verify_authorization_with_registry(
                signed, registry
            )
            result["authorization"] = "accepted"
        except Refused as exc:
            return 1, {
                "verdict": "refused",
                "step": "authorization",
                "detail": str(exc)[:300],
            }
    return 0, result


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument("--trust", required=True)
    ap.add_argument("--expect-fingerprint", required=True)
    ap.add_argument("--events", required=True)
    ap.add_argument("--anchor-seq", type=int, required=True)
    ap.add_argument("--anchor-head", required=True)
    ap.add_argument("--anchor-trust-version", type=int, default=0)
    ap.add_argument("--anchor-trust-digest", default="")
    ap.add_argument("--authorization")
    ap.add_argument("--registry-id", default="supplier-org")
    ap.add_argument("--workdir", required=True)
    args = ap.parse_args(argv)
    code, result = verify(args)
    print(json.dumps(result, sort_keys=True))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
