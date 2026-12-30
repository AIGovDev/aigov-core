"""Unit tests for the informational CLA audit verdicts."""
import importlib.util
import pathlib
import sys
import unittest
from unittest.mock import patch

SCRIPT = pathlib.Path(__file__).resolve().parents[1] / "scripts" / "cla_audit.py"
sys.path.insert(0, str(SCRIPT.parent))
spec = importlib.util.spec_from_file_location("cla_audit", SCRIPT)
cla = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cla)

class ShadowTests(unittest.TestCase):
    def test_signed_numeric_identity(self):
        with patch.object(cla, "get", return_value={"user": {"login": "contributor", "id": 42}, "commits": 1}), patch.object(cla, "contributors", return_value={"contributor": 42}), patch.object(cla, "signatures", return_value={("contributor", 42)}):
            self.assertTrue(cla.audit("owner/repo", 1)["approved"])

    def test_same_login_different_id_is_unsigned(self):
        with patch.object(cla, "get", return_value={"user": {"login": "contributor", "id": 99}, "commits": 1}), patch.object(cla, "contributors", return_value={"contributor": 99}), patch.object(cla, "signatures", return_value={("contributor", 42)}):
            self.assertEqual(cla.audit("owner/repo", 1)["unsigned"], ["contributor"])

    def test_multiple_authors_blocks_unsigned(self):
        with patch.object(cla, "get", return_value={"user": {"login": "signed", "id": 1}, "commits": 2}), patch.object(cla, "contributors", return_value={"signed": 1, "unsigned": 2}), patch.object(cla, "signatures", return_value={("signed", 1)}):
            self.assertFalse(cla.audit("owner/repo", 1)["approved"])

    def test_unsigned_pr_submitter_blocks(self):
        with patch.object(cla, "get", return_value={"user": {"login": "unsigned_submitter", "id": 99}, "commits": 1}), patch.object(cla, "contributors", return_value={"signed": 1}), patch.object(cla, "signatures", return_value={("signed", 1)}):
            self.assertEqual(cla.audit("owner/repo", 1)["unsigned"], ["unsigned_submitter"])

    def test_unmapped_submitter_fails_closed(self):
        with patch.object(cla, "get", return_value={"user": None, "commits": 1}), patch.object(cla, "contributors", return_value={"signed": 1}):
            with self.assertRaises(cla.AuditError):
                cla.audit("owner/repo", 1)

    def test_pagination_over_100(self):
        batch = [{"author": {"login": "a", "id": 1}}] * 100
        with patch.object(cla, "get", side_effect=[batch, [{"author": {"login": "b", "id": 2}}]]):
            self.assertEqual(cla.contributors("owner/repo", 3), {"a": 1, "b": 2})

    def test_commit_api_limit_fails_closed(self):
        with self.assertRaises(cla.AuditError):
            cla.contributors("owner/repo", 1, expected_count=251)

    def test_truncated_commit_list_fails_closed(self):
        with patch.object(cla, "pages", return_value=[{"author": {"login": "a", "id": 1}}]):
            with self.assertRaises(cla.AuditError):
                cla.contributors("owner/repo", 1, expected_count=2)

    def test_unmapped_author_fails_closed(self):
        with patch.object(cla, "pages", return_value=[{"author": None}]):
            with self.assertRaises(cla.AuditError):
                cla.contributors("owner/repo", 3)

    def test_signature_comment_mismatch_fails_closed(self):
        import base64
        import json
        record = {"name": "alice", "id": 42, "comment_id": 7, "created_at": "2026-01-01T00:00:00Z", "pullRequestNo": 2}
        payload = {"encoding": "base64", "content": base64.b64encode(json.dumps({"signedContributors": [record]}).encode()).decode()}
        wrong_comment = {"user": {"login": "alice", "id": 42}, "body": "not consent",
                         "created_at": record["created_at"], "updated_at": record["created_at"],
                         "html_url": "https://github.com/owner/repo/pull/2#issuecomment-7"}
        with patch.object(cla, "get", side_effect=[payload, wrong_comment]):
            with self.assertRaises(cla.AuditError):
                cla.signatures("owner/repo")

    def test_coauthor_trailer_requires_manual_review(self):
        commit = {"author": {"login": "alice", "id": 42},
                  "commit": {"message": "Change\n\nCo-authored-by: Bob <bob@example.com>"}}
        with patch.object(cla, "pages", return_value=[commit]):
            with self.assertRaises(cla.AuditError):
                cla.contributors("owner/repo", 1, expected_count=1)

    def test_exact_ai_attribution_does_not_create_human_cla_signer(self):
        commit = {"author": {"login": "MonikaDvorackova", "id": 95243292},
                  "commit": {"message": "Change\n\nCo-authored-by: Claude Sonnet 4.6 <noreply@anthropic.com>"}}
        with patch.object(cla, "pages", return_value=[commit]):
            self.assertEqual(cla.contributors("owner/repo", 1, expected_count=1),
                             {"MonikaDvorackova": 95243292})

    def test_ai_attribution_plus_human_coauthor_still_blocks(self):
        commit = {"author": {"login": "alice", "id": 42},
                  "commit": {"message": "Change\n\nCo-authored-by: Claude Sonnet 4.6 <noreply@anthropic.com>\nCo-authored-by: Bob <bob@example.com>"}}
        with patch.object(cla, "pages", return_value=[commit]):
            with self.assertRaises(cla.AuditError):
                cla.contributors("owner/repo", 1, expected_count=1)

    def test_lookalike_ai_attribution_still_blocks(self):
        commit = {"author": {"login": "alice", "id": 42},
                  "commit": {"message": "Change\n\nCo-authored-by: Claude Sonnet 4.6 <attacker@example.com>"}}
        with patch.object(cla, "pages", return_value=[commit]):
            with self.assertRaises(cla.AuditError):
                cla.contributors("owner/repo", 1, expected_count=1)

    def test_maintainer_name_spoof_does_not_bypass(self):
        with patch.object(cla, "get", return_value={"user": {"login": "MonikaDvorackova", "id": 999}, "commits": 1}), patch.object(cla, "contributors", return_value={"MonikaDvorackova": 999}), patch.object(cla, "signatures", return_value=set()):
            self.assertEqual(cla.audit("owner/repo", 1)["unsigned"], ["MonikaDvorackova"])

    def test_indented_coauthor_trailer_fails_closed(self):
        commit = {"author": {"login": "alice", "id": 42},
                  "commit": {"message": "Change\n  Co-authored-by: Bob <bob@example.com>"}}
        with patch.object(cla, "pages", return_value=[commit]):
            with self.assertRaises(cla.AuditError):
                cla.contributors("owner/repo", 1, expected_count=1)

    def test_bot_login_with_wrong_numeric_id_is_unsigned(self):
        with patch.object(cla, "get", return_value={"user": {"login": "dependabot[bot]", "id": 999}, "commits": 1}), patch.object(cla, "contributors", return_value={"dependabot[bot]": 999}), patch.object(cla, "signatures", return_value=set()):
            self.assertEqual(cla.audit("owner/repo", 1)["unsigned"], ["dependabot[bot]"])

    def test_bot_cross_paired_id_is_unsigned(self):
        # dependabot[bot] with github-actions[bot]'s ID must not be exempted.
        # Independent set membership (login in BOT_SET and uid in ID_SET) would
        # incorrectly exempt this pair; a dict lookup does not.
        actions_id = 41898282  # github-actions[bot]'s ID, NOT dependabot's
        with patch.object(cla, "get", return_value={"user": {"login": "dependabot[bot]", "id": actions_id}, "commits": 1}), patch.object(cla, "contributors", return_value={"dependabot[bot]": actions_id}), patch.object(cla, "signatures", return_value=set()):
            self.assertEqual(cla.audit("owner/repo", 1)["unsigned"], ["dependabot[bot]"])

    def test_correct_bot_identity_is_exempted(self):
        with patch.object(cla, "get", return_value={"user": {"login": "dependabot[bot]", "id": 49699333}, "commits": 1}), patch.object(cla, "contributors", return_value={"dependabot[bot]": 49699333}), patch.object(cla, "signatures", return_value=set()):
            self.assertEqual(cla.audit("owner/repo", 1)["unsigned"], [])

    def test_api_error_fails_closed(self):
        with patch.object(cla, "get", return_value={"user": {"login": "alice", "id": 42}, "commits": 1}), patch.object(cla, "contributors", side_effect=cla.AuditError("API unavailable")):
            with self.assertRaises(cla.AuditError):
                cla.audit("owner/repo", 3)

class AiAttributionPolicyTests(unittest.TestCase):
    """Exact-match AI attribution policy: positive and negative cases."""

    def _run(self, message, login="alice", uid=42):
        commit = {"author": {"login": login, "id": uid}, "commit": {"message": f"Change\n\n{message}"}}
        with patch.object(cla, "pages", return_value=[commit]):
            return cla.contributors("owner/repo", 1, expected_count=1)

    def test_exact_haiku_attribution_accepted_in_both_casings(self):
        for trailer in ("Co-authored-by: Claude Haiku 5.5 <noreply@anthropic.com>",
                        "Co-Authored-By: Claude Haiku 5.5 <noreply@anthropic.com>"):
            with self.subTest(trailer=trailer):
                self.assertEqual(self._run(trailer, "MonikaDvorackova", 95243292),
                                 {"MonikaDvorackova": 95243292})

    def test_haiku_attribution_does_not_sign_for_author(self):
        # The AI trailer is metadata. The human author still needs a signature.
        with patch.object(cla, "get", return_value={"user": {"login": "alice", "id": 42}, "commits": 1}), \
             patch.object(cla, "contributors", return_value=self._run("Co-Authored-By: Claude Haiku 5.5 <noreply@anthropic.com>")), \
             patch.object(cla, "signatures", return_value=set()):
            self.assertEqual(cla.audit("owner/repo", 1)["unsigned"], ["alice"])

    def test_negative_cases_fail_closed(self):
        rejected = [
            "Co-authored-by: Claude Haiku 5.5 <attacker@example.com>",        # spoofed address
            "Co-authored-by: Claude Haiku 5.5 <noreply@anthropic.com.evil.test>",  # lookalike domain
            "Co-authored-by: Claude Haiku 5.6 <noreply@anthropic.com>",       # unknown version
            "Co-authored-by: Claude Haiku 5 <noreply@anthropic.com>",         # truncated version
            "Co-authored-by: Claude Haiku 5.5 (fast) <noreply@anthropic.com>",  # variant suffix
            "Co-authored-by: Claude Opus 5.5 <noreply@anthropic.com>",        # other model family
            "Co-authored-by: Claude Haiku <noreply@anthropic.com>",           # family without version
            "Co-authored-by:Claude Haiku 5.5 <noreply@anthropic.com>",        # malformed: missing space
            "CO-AUTHORED-BY: Claude Haiku 5.5 <noreply@anthropic.com>",       # unlisted casing
            "Co-authored-by: Claude Haiku 5.5 <noreply@anthropic.com> extra", # trailing text
            "Co-authored-by: Claude Haiku 5.5",                               # missing address
        ]
        for trailer in rejected:
            with self.subTest(trailer=trailer):
                with self.assertRaises(cla.AuditError):
                    self._run(trailer)

    def test_haiku_plus_human_coauthor_still_blocks(self):
        message = ("Co-Authored-By: Claude Haiku 5.5 <noreply@anthropic.com>\n"
                   "Co-authored-by: Bob <bob@example.com>")
        with self.assertRaises(cla.AuditError):
            self._run(message)

    def test_haiku_trailer_spoofed_as_human_author_still_needs_signature(self):
        # A human-looking author with the AI trailer is not exempted, and the
        # trailer does not create a signer for anyone else.
        self.assertEqual(self._run("Co-authored-by: Claude Haiku 5.5 <noreply@anthropic.com>", "bob", 7), {"bob": 7})


class PrOverRestCapTests(unittest.TestCase):
    """PRs above the REST cap are enumerated from real local history and their authors looked up by SHA."""

    @staticmethod
    def _git(cwd, *args):
        import subprocess
        return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()

    def _history(self, root, extra):
        import pathlib
        work = pathlib.Path(root) / "work"
        origin = pathlib.Path(root) / "origin.git"
        work.mkdir()
        self._git(work, "init", "-q", "-b", "main")
        self._git(work, "config", "user.email", "t@example.test")
        self._git(work, "config", "user.name", "t")
        (work / "f").write_text("0")
        self._git(work, "add", "f")
        self._git(work, "commit", "-q", "-m", "base")
        base = self._git(work, "rev-parse", "HEAD")
        self._git(work, "checkout", "-q", "-b", "head")
        for i in range(extra):
            (work / "f").write_text(f"change {i}")
            self._git(work, "commit", "-qam", f"c{i}")
        head = self._git(work, "rev-parse", "HEAD")
        self._git(root, "init", "-q", "--bare", str(origin))
        self._git(work, "push", "-q", str(origin), "HEAD:refs/pull/7/head", base + ":refs/heads/main")
        return work, origin, base, head

    def test_range_from_local_history_matches_reported_count(self):
        import tempfile
        with tempfile.TemporaryDirectory() as root:
            work, origin, base, head = self._history(root, 260)
            self._git(work, "remote", "add", "origin", str(origin))
            cwd = __import__("os").getcwd()
            try:
                __import__("os").chdir(work)
                shas = cla.range_commit_shas(7, base, head, 260)
            finally:
                __import__("os").chdir(cwd)
            self.assertEqual(len(shas), 260)
            self.assertNotIn(base, shas)
            self.assertEqual(shas[-1], head)

    def test_reported_count_mismatch_fails_closed(self):
        import tempfile
        with tempfile.TemporaryDirectory() as root:
            work, origin, base, head = self._history(root, 260)
            self._git(work, "remote", "add", "origin", str(origin))
            cwd = __import__("os").getcwd()
            try:
                __import__("os").chdir(work)
                with self.assertRaises(cla.AuditError):
                    cla.range_commit_shas(7, base, head, 259)
            finally:
                __import__("os").chdir(cwd)

    def test_head_ref_not_matching_reported_head_fails_closed(self):
        import tempfile
        with tempfile.TemporaryDirectory() as root:
            work, origin, base, head = self._history(root, 260)
            self._git(work, "remote", "add", "origin", str(origin))
            cwd = __import__("os").getcwd()
            try:
                __import__("os").chdir(work)
                with self.assertRaises(cla.AuditError):
                    cla.range_commit_shas(7, base, base, 260)
            finally:
                __import__("os").chdir(cwd)

    def test_missing_or_malformed_shas_fail_closed(self):
        with self.assertRaises(cla.AuditError):
            cla.contributors("owner/repo", 1, expected_count=300)
        with self.assertRaises(cla.AuditError):
            cla.contributors("owner/repo", 1, expected_count=300, base_sha="main", head_sha="HEAD")

    def test_graphql_batches_authors_by_sha_and_fails_on_missing_commit(self):
        shas = [f"{i:040x}" for i in range(120)]
        def page(chunk):
            data = {}
            for i, _ in enumerate(chunk):
                data[f"c{i}"] = {"message": "m", "author": {"user": {"login": "alice", "databaseId": 42}}}
            return {"repository": data}
        calls = []
        def fake(query, variables):
            calls.append(query)
            count = query.count("object(oid:")
            return page(range(count))
        with patch.object(cla, "graphql", side_effect=fake):
            records = cla.graphql_commit_records("owner/repo", shas)
        self.assertEqual(len(records), 120)
        self.assertEqual(len(calls), 3)
        self.assertEqual(records[0]["author"], {"login": "alice", "id": 42})
        with patch.object(cla, "graphql", return_value={"repository": {"c0": None}}):
            with self.assertRaises(cla.AuditError):
                cla.graphql_commit_records("owner/repo", shas[:1])

    def test_unmapped_commit_author_in_history_fails_closed(self):
        shas = [f"{i:040x}" for i in range(2)]
        data = {"repository": {"c0": {"message": "m", "author": {"user": {"login": "a", "databaseId": 1}}},
                               "c1": {"message": "m", "author": {"user": None}}}}
        with patch.object(cla, "graphql", return_value=data):
            records = cla.graphql_commit_records("owner/repo", shas)
        with patch.object(cla, "range_commit_shas", return_value=shas), patch.object(cla, "graphql_commit_records", return_value=records):
            with self.assertRaises(cla.AuditError):
                cla.contributors("owner/repo", 1, expected_count=300, base_sha="a" * 40, head_sha="b" * 40)



# Unit tests use synthetic repositories and identities. Never load the live
# approval manifest or contact GitHub for corporate approval in these tests.
def setUpModule():
    from unittest.mock import patch
    global _corporate_approval_patch
    _corporate_approval_patch = patch("cla_corporate.approved", return_value=False)
    _corporate_approval_patch.start()

def tearDownModule():
    _corporate_approval_patch.stop()

if __name__ == "__main__":
    unittest.main()
