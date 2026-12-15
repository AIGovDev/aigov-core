"""Contract tests for the remote execution layer: refusals, timeouts, command failures, identities, topology.

These use injected runners. They prove that the layer refuses and bounds what it must. They do not count as
external acceptance (that requires the provisioned hosts).
"""
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts" / "infra" / "external"))
from guard import DESTRUCTIVE_TOKEN, GuardError, validate  # noqa: E402
from remote import RemoteError, RemoteExecutor, validate_topology  # noqa: E402

KEY = tempfile.NamedTemporaryFile(delete=False).name
MIDS = {"core-a": "a" * 32, "core-b": "b" * 32, "etcd-c": "c" * 32}


def env(**over):
    e = {
        "AIGOV_TEST_EXTERNAL_DESTRUCTIVE": DESTRUCTIVE_TOKEN,
        "AIGOV_TEST_EXTERNAL_SSH_HOSTS": "core-a=ops@10.50.0.2,core-b=ops@10.50.0.3,etcd-c=ops@10.50.0.4",
        "AIGOV_TEST_EXTERNAL_HOSTS": "http://10.50.0.2:8080,http://10.50.0.3:8080",
        "AIGOV_TEST_EXTERNAL_DB_URL": "postgresql://u:p@10.50.0.9:5432/aigov_test?sslmode=require",
        "AIGOV_TEST_SSH_KEY": KEY,
    }
    e.update(over)
    return e


def fake_runner(outputs=None, code=0, raise_timeout=False):
    calls = []
    outputs = outputs or {}

    def run(host, argv, timeout):
        calls.append((host.name, list(argv), timeout))
        if raise_timeout:
            raise subprocess.TimeoutExpired(cmd=argv, timeout=timeout)
        return subprocess.CompletedProcess(argv, code, stdout=outputs.get(host.name, "x" * 50000), stderr="")
    run.calls = calls
    return run


class TopologyTests(unittest.TestCase):
    def setUp(self):
        self.cfg = validate(env())

    def test_accepts_three_distinct_named_machines(self):
        validate_topology(self.cfg, MIDS)

    def test_refuses_incomplete_topology(self):
        cfg = validate(env(AIGOV_TEST_EXTERNAL_SSH_HOSTS="core-a=ops@10.50.0.2,core-b=ops@10.50.0.3,core-z=ops@10.50.0.5"))
        with self.assertRaises(GuardError):
            validate_topology(cfg, MIDS)

    def test_refuses_two_hosts_sharing_one_machine(self):
        same = dict(MIDS, **{"etcd-c": MIDS["core-b"]})
        with self.assertRaises(GuardError):
            validate_topology(self.cfg, same)

    def test_refuses_a_missing_machine_id(self):
        with self.assertRaises(GuardError):
            validate_topology(self.cfg, {"core-a": "a" * 32, "core-b": "b" * 32})

    def test_refuses_a_production_address_or_name(self):
        with self.assertRaises(GuardError):
            validate_topology(self.cfg, MIDS, production={"10.50.0.3"})
        cfg = validate(env(AIGOV_TEST_EXTERNAL_SSH_HOSTS="core-prod-a=ops@10.50.0.2,core-b=ops@10.50.0.3,etcd-c=ops@10.50.0.4"))
        mids = dict(MIDS, **{"core-a": "a" * 32})
        with self.assertRaises(GuardError):
            validate_topology(cfg, {"core-prod-a": "a" * 32, "core-b": "b" * 32, "etcd-c": "c" * 32})

    def test_refuses_a_production_core_url_and_database(self):
        with self.assertRaises(GuardError):
            validate_topology(self.cfg, MIDS, production={"10.50.0.2"})
        with self.assertRaises(GuardError):
            validate_topology(self.cfg, MIDS, production={"10.50.0.9"})


class ExecutorTests(unittest.TestCase):
    def setUp(self):
        self.cfg = validate(env())

    def test_identity_mismatch_is_refused(self):
        runner = fake_runner(outputs={"core-a": "f" * 32, "core-b": MIDS["core-b"], "etcd-c": MIDS["etcd-c"]})
        ex = RemoteExecutor(self.cfg, runner, MIDS)
        with self.assertRaises(GuardError):
            ex.verify_identity()

    def test_identity_match_passes(self):
        outputs = {n: m for n, m in MIDS.items()}
        ex = RemoteExecutor(self.cfg, fake_runner(outputs=outputs), MIDS)
        self.assertEqual(ex.verify_identity(), MIDS)

    def test_a_failing_command_raises(self):
        ex = RemoteExecutor(self.cfg, fake_runner(code=3), MIDS)
        with self.assertRaises(RemoteError):
            ex.run("core-a", ["uname"])

    def test_a_timeout_raises_with_the_bound(self):
        ex = RemoteExecutor(self.cfg, fake_runner(raise_timeout=True), MIDS, timeout=7)
        with self.assertRaises(RemoteError):
            ex.run("core-a", ["uname"])

    def test_every_command_carries_a_timeout(self):
        runner = fake_runner()
        RemoteExecutor(self.cfg, runner, MIDS, timeout=9).run("core-a", ["uname"])
        self.assertEqual(runner.calls[-1][2], 9)

    def test_output_is_bounded(self):
        ex = RemoteExecutor(self.cfg, fake_runner(outputs={"core-a": "y" * 50000}), MIDS)
        self.assertLessEqual(len(ex.run("core-a", ["uname"]).stdout), 4000)

    def test_unknown_host_and_unsafe_program_are_refused(self):
        ex = RemoteExecutor(self.cfg, fake_runner(), MIDS)
        with self.assertRaises(GuardError):
            ex.run("core-z", ["uname"])
        with self.assertRaises(GuardError):
            ex.run("core-a", ["rm", "-rf", "/var"])


if __name__ == "__main__":
    unittest.main()
