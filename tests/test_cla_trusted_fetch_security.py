"""Adversarial tests for the first-party protected staging fetch in the CLA workflows.

Two layers, neither using network access or a real credential:
  1. Guard mutations: each attack is applied to a copy of the real workflows and the guard must reject it.
  2. Runtime: the real fetch script runs under bash with a fake 'git' that records its arguments. Failure modes must exit
     non-zero before any unsafe step. The positive path fetches from a local fixture repository, not from GitHub.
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
    def assert_rejected(self, found, needle):
        self.assertTrue(any(needle in v for v in found), f"expected a violation containing {needle!r}; got {found}")

    def test_repository_substitution_is_rejected(self):
        found = mutate(PROD, 'expected_repository="AIGovDev/aigov-core"', 'expected_repository="attacker/aigov-core"')
        self.assert_rejected(found, "repository identity")

    def test_branch_from_event_is_rejected(self):
        # Interpolate the ref from the event into the run script.
        found = mutate(PROD, 'ls-remote --heads "${remote}" refs/heads/staging',
                       'ls-remote --heads "${remote}" refs/heads/${{ github.head_ref }}')
        self.assert_rejected(found, "interpolate")

    def test_pull_request_ref_fetch_is_rejected(self):
        found = mutate(PROD, 'fetch --quiet --no-tags --no-recurse-submodules --depth 1 "${remote}" "${staging_sha}"',
                       'fetch --quiet --no-tags --no-recurse-submodules --depth 1 "${remote}" refs/pull/1/head')
        self.assert_rejected(found, "pull request")

    def test_pr_head_sha_as_input_is_rejected(self):
        found = mutate(PROD, "          GH_TOKEN: ${{ github.token }}\n        run: |\n          set -euo pipefail\n          expected_repository",
                       "          GH_TOKEN: ${{ github.token }}\n          PR_HEAD: ${{ github.event.pull_request.head.sha }}\n        run: |\n          set -euo pipefail\n          expected_repository")
        self.assert_rejected(found, "only GH_TOKEN")

    def test_token_in_a_command_line_is_rejected(self):
        found = mutate(PROD, 'GIT_CONFIG_VALUE_0="${auth_header}" "${gitc[@]}" fetch',
                       '"${gitc[@]}" -c http.extraheader="AUTHORIZATION: basic x" fetch')
        self.assert_rejected(found, "set only through GIT_CONFIG_KEY_0")

    def test_credential_persistence_is_rejected(self):
        found = mutate(PROD, '          rm -rf .git\n',
                       '          git config --global credential.helper store\n          rm -rf .git\n')
        self.assert_rejected(found, "git configuration must not be written")

    def test_remote_added_is_rejected(self):
        found = mutate(PROD, '          rm -rf .git\n', '          git remote add origin "${remote}"\n          rm -rf .git\n')
        self.assert_rejected(found, "no remote may be added")

    def test_tolerated_failure_is_rejected(self):
        found = mutate(PROD, 'fetch --quiet --no-tags --no-recurse-submodules --depth 1 "${remote}" "${staging_sha}"',
                       'fetch --quiet --no-tags --no-recurse-submodules --depth 1 "${remote}" "${staging_sha}" || true')
        self.assert_rejected(found, "failure must never be tolerated")

    def test_submodules_are_not_refused_or_fetched_is_rejected(self):
        found = mutate(PROD, "--no-recurse-submodules --depth 1", "--depth 1")
        self.assert_rejected(found, "submodules must not be fetched")

    def test_shell_tracing_is_rejected(self):
        found = mutate(PROD, "          set -euo pipefail\n          expected_repository", "          set -euxo pipefail\n          expected_repository")
        self.assert_rejected(found, "shell tracing")

    def test_git_metadata_retained_is_rejected(self):
        found = mutate(PROD, "          rm -rf .git\n", "")
        self.assert_rejected(found, "git metadata must be removed")

    def test_engine_run_outside_the_verified_tree_is_rejected(self):
        found = mutate(PROD, "working-directory: ${{ runner.temp }}/trusted-staging", "working-directory: ${{ github.workspace }}")
        self.assert_rejected(found, "verified fetch directory")

    def test_checkout_without_disabled_credentials_is_rejected(self):
        found = mutate(TRUSTED, "      - name: Execute trusted read-only audit",
                       "      - name: Checkout PR\n        uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262  # v4\n      - name: Execute trusted read-only audit")
        self.assert_rejected(found, "persist-credentials: false")

    def test_removed_fetch_step_is_rejected(self):
        found = mutate(PROD, "      - name: Fetch the protected staging commit (first-party, fail-closed)",
                       "      - name: Disabled fetch")
        self.assert_rejected(found, "fetch step is missing")

    def test_trusted_audit_with_status_write_is_rejected(self):
        found = mutate(TRUSTED, "  trusted-shadow:\n", "  trusted-shadow:\n    permissions:\n      statuses: write\n")
        self.assert_rejected(found, "statuses: write")


# ── Runtime: the real script under bash with a recording fake git ────────────────────────────────────────────────

FAKE_GIT = r"""#!/usr/bin/env bash
# Test double for git. Records argv (never the environment), refuses GitHub hosts, and maps the protected
# remote to a local fixture. Failure injection is controlled by FAKE_GIT_FAIL.
set -u
args=()
skip_next=0
for a in "$@"; do
  if [ "$skip_next" = 1 ]; then skip_next=0; continue; fi
  case "$a" in
    protocol.file.allow=never) skip_next=0; args+=("protocol.file.allow=always") ;;
    https://github.com/*) args+=("$FAKE_FIXTURE") ;;
    *) args+=("$a") ;;
  esac
done
printf '%s\n' "$*" >> "$FAKE_GIT_LOG"
case " $* " in
  *" ls-remote "*) [ "${FAKE_GIT_FAIL:-}" = "ls-remote" ] && { echo "fatal: simulated ls-remote failure" >&2; exit 128; } ;;
  *" fetch "*) [ "${FAKE_GIT_FAIL:-}" = "fetch" ] && { echo "fatal: simulated fetch failure" >&2; exit 128; } ;;
  *" rev-parse HEAD"*) if [ "${FAKE_GIT_FAIL:-}" = "head" ]; then echo "0000000000000000000000000000000000000000"; exit 0; fi ;;
esac
exec "$REAL_GIT" "${args[@]}"
"""


def make_fixture(base: pathlib.Path) -> tuple[pathlib.Path, str]:
    """A bare repository with a staging branch, for the positive path only."""
    work = base / "work"
    work.mkdir()
    env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid",
               GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.invalid")
    subprocess.run(["git", "init", "-q", "-b", "staging", str(work)], check=True, env=env)
    (work / "scripts").mkdir()
    (work / "scripts" / "cla_v2_production.py").write_text("print('engine')\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(work), "add", "-A"], check=True, env=env)
    subprocess.run(["git", "-C", str(work), "commit", "-q", "-m", "staging"], check=True, env=env)
    bare = base / "fixture.git"
    subprocess.run(["git", "clone", "-q", "--bare", str(work), str(bare)], check=True, env=env)
    subprocess.run(["git", "-C", str(bare), "config", "uploadpack.allowReachableSHA1InWant", "true"], check=True)
    sha = subprocess.run(["git", "-C", str(bare), "rev-parse", "refs/heads/staging"], check=True,
                         capture_output=True, text=True).stdout.strip()
    return bare, sha


class RuntimeFetchScript(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        base = pathlib.Path(self._td.name)
        self.base = base
        self.fixture, self.sha = make_fixture(base)
        self.bindir = base / "bin"
        self.bindir.mkdir()
        self.log = base / "git-argv.log"
        real = shutil.which("git")
        fake = self.bindir / "git"
        fake.write_text(FAKE_GIT, encoding="utf-8")
        fake.chmod(0o755)
        self.real_git = real
        self.script = base / "fetch.sh"
        self.script.write_text(fetch_step_run(), encoding="utf-8")

    def tearDown(self):
        self._td.cleanup()

    def run_fetch(self, *, repository="AIGovDev/aigov-core", token=FAKE_TOKEN, fail="", head_ok=True):
        runner = self.base / "runner"
        runner.mkdir(exist_ok=True)
        env = {
            "PATH": f"{self.bindir}{os.pathsep}{os.environ.get('PATH', '')}",
            "HOME": str(self.base),
            "RUNNER_TEMP": str(runner),
            "GITHUB_REPOSITORY": repository,
            "FAKE_FIXTURE": str(self.fixture),
            "FAKE_GIT_LOG": str(self.log),
            "REAL_GIT": self.real_git,
            "FAKE_GIT_FAIL": fail,
        }
        if token is not None:
            env["GH_TOKEN"] = token
        proc = subprocess.run(["bash", str(self.script)], env=env, capture_output=True, text=True, timeout=120)
        calls = self.log.read_text(encoding="utf-8") if self.log.exists() else ""
        return proc, runner, calls

    def test_repository_substitution_refuses_before_any_git_call(self):
        proc, _, calls = self.run_fetch(repository="attacker/aigov-core")
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("Refusing to run", proc.stdout + proc.stderr)
        self.assertEqual(calls, "", "no git command may run for a substituted repository")

    def test_missing_token_refuses_before_any_git_call(self):
        proc, _, calls = self.run_fetch(token=None)
        self.assertNotEqual(proc.returncode, 0)
        self.assertEqual(calls, "")

    def test_unresolvable_branch_fails_closed(self):
        proc, _, _ = self.run_fetch(fail="ls-remote")
        self.assertNotEqual(proc.returncode, 0)

    def test_failed_fetch_fails_closed(self):
        proc, runner, _ = self.run_fetch(fail="fetch")
        self.assertNotEqual(proc.returncode, 0)
        self.assertFalse((runner / "trusted-staging" / "scripts").exists(), "no tree may be used after a failed fetch")

    def test_head_mismatch_fails_closed(self):
        proc, _, _ = self.run_fetch(fail="head")
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("does not match", proc.stdout + proc.stderr)

    def test_token_never_appears_in_arguments_or_output(self):
        proc, _, calls = self.run_fetch()
        self.assertNotIn(FAKE_TOKEN, calls, "the token must not appear in any git argument")
        # The ::add-mask:: lines are runner commands; GitHub consumes them. Exclude them from the leak check.
        visible = "\n".join(l for l in (proc.stdout + proc.stderr).splitlines() if "::add-mask::" not in l)
        self.assertNotIn(FAKE_TOKEN, visible)
        self.assertNotIn("AUTHORIZATION", calls)

    def test_positive_path_verifies_and_leaves_no_git_metadata(self):
        proc, runner, calls = self.run_fetch()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        tree = runner / "trusted-staging"
        self.assertTrue((tree / "scripts" / "cla_v2_production.py").exists())
        self.assertFalse((tree / ".git").exists(), "git metadata must be removed after verification")
        self.assertIn(self.sha, calls)
        self.assertNotIn("refs/pull", calls)

    def test_submodule_declaration_fails_closed(self):
        # A commit that declares a submodule must be refused. Add .gitmodules to the fixture's staging commit.
        work = self.base / "work"
        env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid",
                   GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.invalid")
        (work / ".gitmodules").write_text("[submodule \"x\"]\n\tpath = x\n\turl = https://example.invalid/x.git\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(work), "add", "-A"], check=True, env=env)
        subprocess.run(["git", "-C", str(work), "commit", "-q", "-m", "submodule"], check=True, env=env)
        subprocess.run(["git", "-C", str(work), "push", "-q", str(self.fixture), "staging:staging", "-f"], check=True, env=env)
        sha = subprocess.run(["git", "-C", str(self.fixture), "rev-parse", "refs/heads/staging"], check=True,
                             capture_output=True, text=True).stdout.strip()
        self.assertNotEqual(sha, self.sha)
        proc, runner, _ = self.run_fetch()
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("submodules", proc.stdout + proc.stderr)


if __name__ == "__main__":
    unittest.main()
