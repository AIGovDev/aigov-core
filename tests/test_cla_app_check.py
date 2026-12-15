"""App-bound CLA publication: the result is published as a check run named like the required context (offline)."""
import importlib.util
import os
import pathlib
import sys
import unittest
from unittest.mock import patch

ROOT = pathlib.Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(ROOT))
spec = importlib.util.spec_from_file_location("cla_enforcement", ROOT / "cla_enforcement.py")
cla = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cla)

SHA = "a" * 40
APP_TOKEN = "ghs_fake_installation_token_0123"


class PublicationChannel(unittest.TestCase):
    def setUp(self):
        self._env = dict(os.environ)

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self._env)

    def test_default_channel_is_the_commit_status_only(self):
        os.environ.pop("CLA_PUBLISH", None)
        with patch.object(cla, "set_status") as status, patch.object(cla, "set_check_run") as check_run:
            cla.publish("owner/repo", SHA, "success", "ok")
            status.assert_called_once_with("owner/repo", SHA, "success", "ok")
            check_run.assert_not_called()

    def test_check_channel_posts_a_check_run_and_no_status(self):
        os.environ["CLA_PUBLISH"] = "check"
        os.environ["CLA_CHECK_TOKEN"] = APP_TOKEN
        with patch.object(cla, "set_status") as status, patch.object(cla, "request", return_value={}) as req:
            cla.publish("owner/repo", SHA, "success", "All contributors have verified CLA evidence")
            status.assert_not_called()
            method, path, payload = req.call_args.args[0], req.call_args.args[1], req.call_args.args[2]
            self.assertEqual((method, path), ("POST", "/repos/owner/repo/check-runs"))
            self.assertEqual(payload["name"], cla.CONTEXT)
            self.assertEqual(payload["head_sha"], SHA)
            self.assertEqual(payload["conclusion"], "success")
            self.assertEqual(req.call_args.kwargs["token"], APP_TOKEN)

    def test_check_channel_maps_unverified_to_failure(self):
        os.environ["CLA_PUBLISH"] = "check"
        os.environ["CLA_CHECK_TOKEN"] = APP_TOKEN
        for state in ("failure", "error"):
            with patch.object(cla, "request", return_value={}) as req:
                cla.publish("owner/repo", SHA, state, "x")
                self.assertEqual(req.call_args.args[2]["conclusion"], "failure", state)

    def test_both_channels_publish_the_same_result(self):
        os.environ["CLA_PUBLISH"] = "both"
        os.environ["CLA_CHECK_TOKEN"] = APP_TOKEN
        with patch.object(cla, "set_status") as status, patch.object(cla, "request", return_value={}) as req:
            cla.publish("owner/repo", SHA, "failure", "Unsigned contributors: alice")
            status.assert_called_once()
            self.assertEqual(req.call_args.args[2]["conclusion"], "failure")

    def test_check_channel_without_app_token_fails_closed(self):
        os.environ["CLA_PUBLISH"] = "check"
        os.environ.pop("CLA_CHECK_TOKEN", None)
        with patch.object(cla, "request") as req, patch.object(cla, "set_status") as status:
            with self.assertRaises(cla.trusted_audit.AuditError):
                cla.publish("owner/repo", SHA, "success", "ok")
            req.assert_not_called()
            status.assert_not_called()

    def test_unknown_channel_is_refused(self):
        os.environ["CLA_PUBLISH"] = "everywhere"
        with self.assertRaises(cla.trusted_audit.AuditError):
            cla.publish("owner/repo", SHA, "success", "ok")

    def test_app_token_never_appears_in_the_payload(self):
        os.environ["CLA_PUBLISH"] = "check"
        os.environ["CLA_CHECK_TOKEN"] = APP_TOKEN
        with patch.object(cla, "request", return_value={}) as req:
            cla.publish("owner/repo", SHA, "success", "ok")
            self.assertNotIn(APP_TOKEN, repr(req.call_args.args))

    def test_invalid_head_sha_is_refused(self):
        os.environ["CLA_PUBLISH"] = "check"
        os.environ["CLA_CHECK_TOKEN"] = APP_TOKEN
        with self.assertRaises(cla.trusted_audit.AuditError):
            cla.publish("owner/repo", "not-a-sha", "success", "ok")


if __name__ == "__main__":
    unittest.main()
