"""Adversarial tests for the protected staging checkout in the CLA workflows (restored form: actions/checkout pinned by SHA).

Guard mutations only: each attack is applied to a copy of the real workflows and the guard must reject it. No network access and
no credential is used. The earlier custom fetch and its runtime tests were removed with that form (approved restoration).
"""
import importlib.util
import os
import pathlib
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
GUARD_PATH = ROOT / "scripts" / "check_cla_workflow_security.py"
_spec = importlib.util.spec_from_file_location("check_cla_workflow_security", GUARD_PATH)
guard = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(guard)

PROD = "cla-v2-production.yml"
TRUSTED = "cla-v2-trusted-shadow.yml"
FAKE_TOKEN = "fake-token-0123456789abcdef"


def copy_workflows(dest: pathlib.Path) -> None:
    (dest / ".github" / "workflows").mkdir(parents=True)
    for name in (PROD, TRUSTED, "cla-security-guard.yml", "cla-v2-shadow.yml"):
        shutil.copy(ROOT / ".github" / "workflows" / name, dest / ".github" / "workflows" / name)


def mutate(name: str, old: str, new: str) -> list[str]:
    """Apply one mutation to a copy of the real tree and return the guard's violations."""
    with tempfile.TemporaryDirectory() as td:
        root = pathlib.Path(td)
        copy_workflows(root)
        path = root / ".github" / "workflows" / name
        text = path.read_text(encoding="utf-8")
        assert text.count(old) == 1, f"mutation anchor must be unique: {old[:50]!r} ({text.count(old)})"
        path.write_text(text.replace(old, new), encoding="utf-8")
        return guard.violations(root)


def fetch_step_run(name: str = PROD) -> str:
    text = (ROOT / ".github" / "workflows" / name).read_text(encoding="utf-8")
    return guard.run_text(guard.step_block(text, guard.FETCH_STEP_MARK))


class StaticBaseline(unittest.TestCase):
    def test_current_workflows_pass_the_guard(self):
        self.assertEqual(guard.violations(ROOT), [])


class GuardRejectsAdversarialMutations(unittest.TestCase):
    """Each mutation changes the restored pinned checkout in one way that must be refused."""

    CHECKOUT = "      - name: Checkout protected staging code only\n        uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262  # v4\n        with:\n          ref: staging\n          persist-credentials: false\n"

    def _assert_rejected(self, found):
        self.assertTrue(found, "the guard accepted an adversarial mutation")

    def test_checkout_by_mutable_tag_is_rejected(self):
        found = mutate(PROD, "actions/checkout@11d5960a326750d5838078e36cf38b85af677262  # v4", "actions/checkout@v4")
        self._assert_rejected(found)

    def test_checkout_of_pull_request_head_is_rejected(self):
        found = mutate(PROD, "          ref: staging\n", "          ref: ${{ github.event.pull_request.head.sha }}\n")
        self._assert_rejected(found)

    def test_credential_persistence_is_rejected(self):
        found = mutate(PROD, "          persist-credentials: false\n", "          persist-credentials: true\n")
        self._assert_rejected(found)

    def test_missing_credential_setting_is_rejected(self):
        found = mutate(PROD, "          persist-credentials: false\n", "")
        self._assert_rejected(found)

    def test_missing_ref_is_rejected(self):
        found = mutate(PROD, "          ref: staging\n", "")
        self._assert_rejected(found)

    def test_event_value_in_the_checkout_is_rejected(self):
        found = mutate(PROD, "          ref: staging\n", "          ref: staging\n          token: ${{ github.event.inputs.x }}\n")
        self._assert_rejected(found)

    def test_removed_checkout_step_is_rejected(self):
        found = mutate(PROD, "      - name: Checkout protected staging code only", "      - name: Something else")
        self._assert_rejected(found)

    def test_trusted_audit_checkout_without_disabled_credentials_is_rejected(self):
        found = mutate(TRUSTED, "      - name: Checkout trusted staging code\n        uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262  # v4\n        with:\n          ref: staging\n",
                       "      - name: Checkout trusted staging code\n        uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262  # v4\n        with:\n          persist-credentials: true\n")
        self._assert_rejected(found)

    def test_trusted_audit_with_status_write_is_rejected(self):
        found = mutate(TRUSTED, "  trusted-shadow:\n", "  trusted-shadow:\n    permissions:\n      statuses: write\n")
        self._assert_rejected(found)

    def test_default_permissions_granted_in_the_engine_are_rejected(self):
        found = mutate(PROD, "permissions: {}", "permissions:\n  contents: write")
        self._assert_rejected(found)
