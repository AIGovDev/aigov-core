"""Generate disposable signed example data. Never use these keys outside the demo."""
from pathlib import Path
import base64
import hashlib
import json
import sys
import tempfile

from nacl.signing import SigningKey
from aigov_py.audit_export_signing import sign_audit_export_ed25519
from aigov_py.portable_evidence_digest import portable_evidence_digest_v1


def enc(x):
    return base64.b64encode(x).decode("ascii")


def key(label):
    # Deterministic test key. The seed can be recovered by everyone.
    return SigningKey(hashlib.sha256(("aigov-integration-test:" + label).encode()).digest())


def main(destination):
    destination.mkdir(exist_ok=True, parents=True)
    issuer = "interop-test-only"
    keys = [key("before-rotation"), key("after-rotation")]
    trust = {"issuer_id": issuer, "pubkeys_base64": [enc(bytes(k.verify_key)) for k in keys]}
    def save(name, value):
        (destination / name).write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")
    save("trust-both.json", [trust])
    save("trust-new-only.json", [{**trust, "pubkeys_base64": trust["pubkeys_base64"][1:]}])
    verified = []
    with tempfile.TemporaryDirectory() as tmp:
        source = Path(tmp) / "unsigned.json"
        for index, signer in enumerate(keys, 1):
            run_id = f"synthetic-release-{index}"
            event = {"event_id": f"{run_id}-e1", "run_id": run_id, "ts_utc": f"2026-01-0{index}T00:00:01Z",
                     "event_type": "ai_discovery_reported", "actor": "fixture",
                     "system": "demo", "payload": {"state": ["pending", "resolved"][index-1]}}
            source.write_text(json.dumps({
                "schema_version": "aigov.audit_export.v1",
                "policy_version": f"policy-{index}", "environment": "synthetic",
                "run": {"run_id": run_id}, "evidence_events": [event],
                "evidence_hashes": {"bundle_sha256": str(index)*64,
                                    "events_content_sha256": portable_evidence_digest_v1(run_id, [event])},
                "decision": {"verdict": ["BLOCKED", "VERIFIED"][index-1]},
            }), encoding="utf-8")
            verified.append(sign_audit_export_ed25519(
                source, out_path=destination / f"export-{index}.json",
                issuer_id=issuer, signer="fixture", private_key_base64=enc(bytes(signer)),
                created_at_utc=f"2026-01-0{index}T00:00:00Z",
            ))
    (destination / "batch.jsonl").write_text("".join(json.dumps(x) + "\n" for x in verified), encoding="utf-8")
    save("inventory.json", [
        {"run_id": f"synthetic-release-{i}", "change_id": f"CHG-00{i}", "month": "2026-01"}
        for i in range(1, 4)
    ])


if __name__ == "__main__":
    main(Path(sys.argv[1]))
