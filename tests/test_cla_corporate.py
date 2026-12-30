"""Offline tests for reviewed corporate CLA evidence."""
import base64
import hashlib
import json
import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "scripts"))
import cla_corporate as corporate


class CorporateApprovalTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = pathlib.Path(self.temp.name) / "approvals.json"
        self.doc = b"published corporate agreement"
        self.record = {
            "repo": "owner/repo", "status": "approved",
            "organization": "Example", "github_login": "alice",
            "github_user_id": 42, "reviewed_by": "reviewer",
            "reviewed_at": "2026-12-30T12:00:00Z",
            "agreement_sha256": hashlib.sha256(self.doc).hexdigest(),
            "evidence_sha256": "a" * 64,
        }
        self.write([self.record])

    def tearDown(self):
        self.temp.cleanup()

    def write(self, records):
        self.path.write_text(json.dumps({"schema": 1, "approvals": records}))

    def get(self, path):
        self.assertEqual(path, "/repos/owner/repo/contents/legal/published/corporate-contributor-license-agreement.md?ref=main")
        return {"encoding": "base64", "content": base64.b64encode(self.doc).decode()}

    def check(self, login="alice", uid=42):
        return corporate.approved("owner/repo", login, uid, self.get, self.path)

    def test_exact_identity_and_agreement(self):
        self.assertTrue(self.check("Alice", 42))
        self.assertFalse(self.check("alice", 43))
        self.assertFalse(self.check("other", 42))
        self.doc = b"changed agreement"
        self.assertFalse(self.check())

    def test_empty_and_unreviewed(self):
        self.write([])
        self.assertFalse(self.check())
        self.write([{**self.record, "status": "pending"}])
        with self.assertRaises(ValueError):
            self.check()

    def test_duplicate_and_malformed_fail_closed(self):
        for records in ([self.record, self.record], [{**self.record, "evidence_sha256": ""}],
                        [{**self.record, "repo": "other/repo"}],
                        [{**self.record, "reviewed_at": "invalid"}]):
            with self.subTest(records=records):
                self.write(records)
                with self.assertRaises(ValueError):
                    self.check()

    def test_missing_store_fails_closed(self):
        self.path.unlink()
        with self.assertRaises(ValueError):
            self.check()


class EnforcementIntegrationTests(unittest.TestCase):
    def test_corporate_approval_is_checked_after_individual_evidence(self):
        import cla_enforcement as enforcement
        from unittest.mock import patch
        pr = {"commits": 1, "user": {"login": "alice", "id": 42}}
        with patch.object(enforcement.trusted_audit, "get", return_value=pr), \
             patch.object(enforcement.trusted_audit, "contributors", return_value={"alice": 42}), \
             patch.object(enforcement.trusted_audit, "signatures", return_value=set()), \
             patch.object(enforcement, "verify_evidence", return_value=False), \
             patch.object(corporate, "approved", return_value=True) as approval:
            self.assertEqual(enforcement.audit("owner/repo", 1)[1], [])
            approval.assert_called_once_with("owner/repo", "alice", 42, enforcement.trusted_audit.get)


if __name__ == "__main__":
    unittest.main()
