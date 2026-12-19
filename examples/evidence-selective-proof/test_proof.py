"""End-to-end tests, using ephemeral synthetic source and attestation keys."""
import base64
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from aigov_py.audit_export_signing import sign_audit_export_ed25519
from aigov_py.portable_evidence_digest import portable_evidence_digest_v1
from nacl.signing import SigningKey

SCRIPT = Path(__file__).with_name("proof.py").resolve()
RUN = "selective-synthetic"


class SidecarTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.source_key = SigningKey.generate()
        self.sidecar_key = SigningKey.generate()
        self.source = self.root / "source.json"
        self.trust = self.root / "source-trust.json"
        self.seed = self.root / "seed"
        self.proof = self.root / "proof.json"
        self.trust.write_text(json.dumps([{
            "issuer_id": "fixture",
            "pubkeys_base64": [base64.b64encode(bytes(self.source_key.verify_key)).decode()],
        }]))
        self.seed.write_text(bytes(self.sidecar_key).hex())
        self.seed.chmod(0o600)
        self.write_source()

    def write_source(self, *, count=5, duplicate=False):
        doc_path = self.root / "unsigned.json"
        events = [{
            "event_id": f"event-{0 if duplicate and i == count - 1 else i}",
            "run_id": RUN, "ts_utc": f"2026-01-01T00:00:{i+1:02d}Z",
            "event_type": "ai_discovery_reported", "actor": "fixture",
            "system": "demo", "payload": {"value": f"private-to-fixture-{i}"},
        } for i in range(count)]
        doc_path.write_text(json.dumps({
            "schema_version": "aigov.audit_export.v1", "run": {"run_id": RUN},
            "environment": "synthetic", "policy_version": "test",
            "evidence_events": events,
            "evidence_hashes": {"bundle_sha256": "a" * 64,
                                "events_content_sha256": portable_evidence_digest_v1(RUN, events)},
            "decision": {"verdict": "BLOCKED"},
        }))
        sign_audit_export_ed25519(doc_path, out_path=self.source, issuer_id="fixture",
                                 signer="fixture",
                                 private_key_base64=base64.b64encode(bytes(self.source_key)).decode(),
                                 created_at_utc="2026-01-01T00:00:00Z")
        self.expected_digest = hashlib.sha256(self.source.read_bytes()).hexdigest()

    def invoke(self, *args):
        env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
        return subprocess.run([sys.executable, "-B", str(SCRIPT), *map(str, args)],
                              cwd=self.root, env=env, capture_output=True, timeout=30)

    def issue(self, index=4, *, valid=True):
        result = self.invoke("issue", self.source, "--source-trust", self.trust,
                             "--sidecar-seed-file", self.seed, "--index", index)
        self.assertEqual(result.returncode, 0 if valid else 1, result.stderr)
        if not valid:
            self.assertEqual(result.stdout, b"")
            return None
        self.proof.write_bytes(result.stdout)
        return json.loads(result.stdout)

    def verify(self, *, public=None, source_digest=None, run=RUN, valid=True):
        result = self.invoke("verify", self.proof, "--pinned-sidecar-public-key",
                             public or bytes(self.sidecar_key.verify_key).hex(),
                             "--expected-source-sha256", source_digest or self.expected_digest,
                             "--expected-run-id", run)
        self.assertEqual(result.returncode, 0 if valid else 1, result.stderr)
        if not valid:
            self.assertEqual(result.stdout, b"")
            return None
        return json.loads(result.stdout)

    def test_selective_verifier_works_after_source_and_source_trust_removed(self):
        proof = self.issue()
        proof_text = json.dumps(proof)
        for i in range(4):
            self.assertNotIn(f"private-to-fixture-{i}", proof_text)
        self.source.unlink()
        (self.root / "unsigned.json").unlink()
        self.trust.unlink()
        self.seed.unlink()
        result = self.verify()
        self.assertTrue(result["attestation_verified"])
        self.assertFalse(result["original_export_signature_verified"])
        self.assertEqual(result["event"]["event_id"], "event-4")

    def test_first_middle_and_last_event(self):
        for index in (0, 2, 4):
            with self.subTest(index=index):
                self.issue(index)
                self.assertEqual(self.verify()["index"], index)

    def test_single_event_needs_no_siblings(self):
        self.write_source(count=1)
        self.assertEqual(self.issue(index=0)["siblings_sha256"], [])
        self.verify()

    def test_event_tamper_fails(self):
        proof = self.issue()
        proof["event"]["payload"]["value"] = "modified"
        self.proof.write_text(json.dumps(proof))
        self.verify(valid=False)

    def test_sibling_index_count_and_signature_tamper_fail(self):
        for field in ("sibling", "index", "count", "signature"):
            with self.subTest(field=field):
                proof = self.issue()
                if field == "sibling":
                    proof["siblings_sha256"][0] = "b" * 64
                if field == "index":
                    proof["index"] = 2
                if field == "count":
                    proof["manifest"]["count"] = 6
                if field == "signature":
                    proof["signature_hex"] = "0" * 128
                self.proof.write_text(json.dumps(proof))
                self.verify(valid=False)

    def test_untrusted_sidecar_signer_or_incorrect_context_fails(self):
        self.issue()
        self.verify(public=bytes(self.source_key.verify_key).hex(), valid=False)
        self.verify(source_digest="1" * 64, valid=False)
        self.verify(run="different-run", valid=False)

    def test_issuer_refuses_source_tamper_even_to_undisclosed_event(self):
        obj = json.loads(self.source.read_text())
        obj["evidence_events"][0]["payload"]["value"] = "silently edited"
        self.source.write_text(json.dumps(obj))
        self.issue(valid=False)

    def test_issuer_refuses_duplicate_ids_and_out_of_bounds_index(self):
        self.issue(index=5, valid=False)
        self.write_source(duplicate=True)
        self.issue(valid=False)

    def test_duplicate_json_or_unexpected_field_rejected(self):
        proof = self.issue()
        text = self.proof.read_text()
        self.proof.write_text('{"index":4,' + text[1:])
        self.verify(valid=False)
        proof["unexpected"] = True
        self.proof.write_text(json.dumps(proof))
        self.verify(valid=False)

    def test_fresh_salts_and_separate_signer(self):
        self.assertNotEqual(self.issue()["salt_hex"], self.issue()["salt_hex"])
        self.seed.write_text(bytes(self.source_key).hex())
        self.issue(valid=False)


if __name__ == "__main__":
    unittest.main()
