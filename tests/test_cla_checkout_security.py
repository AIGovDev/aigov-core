"""Adversarial tests for the CLA workflow checkout.

Each attack is applied to a copy of the real workflows. The guard (scripts/check_cla_workflow_security.py) must reject it.
The unmutated tree must pass. No network access, no credential.
"""
import importlib.util
import pathlib
import shutil
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("guard", ROOT / "scripts" / "check_cla_workflow_security.py")
guard = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(guard)

PROD = "cla-v2-production.yml"
TRUSTED = "cla-v2-trusted-shadow.yml"
CHECKOUT_LINE = "uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262  # v4"


def copy_tree(dest: pathlib.Path) -> None:
    (dest / ".github" / "workflows").mkdir(parents=True)
    for name in (PROD, TRUSTED):
        shutil.copy(ROOT / ".github" / "workflows" / name, dest / ".github" / "workflows" / name)


def mutate(name, old, new):
    with tempfile.TemporaryDirectory() as td:
        root = pathlib.Path(td)
        copy_tree(root)
        path = root / ".github" / "workflows" / name
        text = path.read_text(encoding="utf-8")
        assert text.count(old) == 1, f"anchor must be unique: {old[:60]!r} ({text.count(old)})"
        path.write_text(text.replace(old, new), encoding="utf-8")
        return guard.violations(root)


class Baseline(unittest.TestCase):
    def test_real_workflows_pass(self):
        self.assertEqual(guard.violations(ROOT), [])


class AdversarialCheckout(unittest.TestCase):
    def assert_rejected(self, found, needle):
        self.assertTrue(any(needle in v for v in found), f"expected a violation with {needle!r}; got {found}")

    def test_repository_substitution_is_rejected(self):
        found = mutate(PROD, "        with:\n          ref: staging\n",
                       "        with:\n          repository: attacker/aigov-core\n          ref: staging\n")
        self.assert_rejected(found, "must not set repository:")

    def test_ref_from_the_event_is_rejected(self):
        found = mutate(PROD, "          ref: staging\n", "          ref: ${{ github.head_ref }}\n")
        self.assert_rejected(found, "must not be an expression")

    def test_pull_request_head_checkout_is_rejected(self):
        found = mutate(PROD, "          ref: staging\n", "          ref: refs/pull/1/merge\n")
        self.assert_rejected(found, "literal protected branch")

    def test_mutable_tag_is_rejected(self):
        found = mutate(PROD, CHECKOUT_LINE, "uses: actions/checkout@v4")
        self.assert_rejected(found, "pinned to a full commit SHA")

    def test_credentials_kept_after_checkout_are_rejected(self):
        found = mutate(PROD, "          persist-credentials: false\n", "          persist-credentials: true\n")
        self.assert_rejected(found, "persist-credentials: false")

    def test_custom_token_is_rejected(self):
        found = mutate(PROD, "          persist-credentials: false\n",
                       "          persist-credentials: false\n          token: ${{ secrets.LONG_LIVED }}\n")
        self.assert_rejected(found, "must not set token:")

    def test_submodules_are_rejected(self):
        found = mutate(PROD, "          persist-credentials: false\n",
                       "          persist-credentials: false\n          submodules: recursive\n")
        self.assert_rejected(found, "must not set submodules:")

    def test_pr_head_interpolation_is_rejected(self):
        found = mutate(PROD, "          PR_NUMBER: ${{ inputs.pr_number }}\n",
                       "          PR_NUMBER: ${{ inputs.pr_number }}\n          HEAD: ${{ github.event.pull_request.head.sha }}\n")
        self.assert_rejected(found, "never interpolate the untrusted PR head")

    def test_personal_access_token_is_rejected(self):
        found = mutate(PROD, "          GH_TOKEN: ${{ github.token }}\n",
                       "          GH_TOKEN: ${{ secrets.PERSONAL_ACCESS_TOKEN }}\n")
        self.assert_rejected(found, "long-lived PAT")

    def test_trusted_audit_with_status_write_is_rejected(self):
        found = mutate(TRUSTED, "  trusted-shadow:\n", "  trusted-shadow:\n    permissions:\n      statuses: write\n")
        self.assert_rejected(found, "must not hold statuses: write")

    def test_trusted_audit_with_write_permissions_is_rejected(self):
        found = mutate(TRUSTED, "permissions:\n  contents: read\n  pull-requests: read\n",
                       "permissions:\n  contents: write\n  pull-requests: read\n")
        self.assert_rejected(found, "default permissions must be contents: read")

    def test_unprotected_signing_concurrency_is_rejected(self):
        found = mutate(PROD, "group: cla-v2-signatures-global", "group: per-pr")
        self.assert_rejected(found, "cla-v2-signatures-global")

    def test_cancellable_signature_writes_are_rejected(self):
        found = mutate(PROD, "cancel-in-progress: false", "cancel-in-progress: true")
        self.assert_rejected(found, "do not cancel in-flight")

    def test_retired_cla_assistant_reintroduced_is_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            copy_tree(root)
            (root / ".github" / "workflows" / "cla.yml").write_text("name: CLA Assistant\n", encoding="utf-8")
            self.assertTrue(any("cla.yml" in v for v in guard.violations(root)))


if __name__ == "__main__":
    unittest.main()
