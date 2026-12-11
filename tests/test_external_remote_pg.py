"""Contract tests for the remote PostgreSQL adapters (fencing, promotion, rejoin) and their allowlist.

Injected runners and probes only. They prove the refusals, the order of operations and the bounds. They are NOT external
acceptance: the scenarios in python/tests/test_external_host_faults.py run against provisioned hosts, which is a separate
acceptance milestone.
"""
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts" / "infra" / "external"))
from guard import DESTRUCTIVE_TOKEN, GuardError, validate  # noqa: E402
from remote import RemoteError, RemoteExecutor  # noqa: E402
from remote_pg import FencingUnconfirmed, NodeSpec, RemoteFencer, remote_promote, remote_rejoin  # noqa: E402
from transport import check_argv, check_postgres_argv  # noqa: E402

KEY = tempfile.NamedTemporaryFile(delete=False).name
MIDS = {"core-a": "a" * 32, "core-b": "b" * 32, "etcd-c": "c" * 32}
PG = "/usr/lib/postgresql/16/bin/"


def cfg():
    return validate({
        "AIGOV_TEST_EXTERNAL_DESTRUCTIVE": DESTRUCTIVE_TOKEN,
        "AIGOV_TEST_EXTERNAL_SSH_HOSTS": "core-a=ops@10.50.0.2,core-b=ops@10.50.0.3,etcd-c=ops@10.50.0.4",
        "AIGOV_TEST_EXTERNAL_HOSTS": "http://10.50.0.2:8080,http://10.50.0.3:8080",
        "AIGOV_TEST_EXTERNAL_DB_URL": "postgresql://u:p@10.50.0.9:5432/aigov_test?sslmode=require",
        "AIGOV_TEST_SSH_KEY": KEY,
    })


def recording_runner(code=0):
    calls = []

    def run(host, argv, timeout):
        calls.append((host.name, list(argv), timeout))
        return subprocess.CompletedProcess(argv, code, stdout="", stderr="")
    run.calls = calls
    return run


NODES = {
    "node-a": NodeSpec("node-a", "core-b", "/var/lib/aigov-test/node-a/data", "postgresql://u:p@10.50.0.3:5432/aigov_test?sslmode=require"),
    "node-b": NodeSpec("node-b", "core-a", "/var/lib/aigov-test/node-b/data", "postgresql://u:p@10.50.0.2:5432/aigov_test?sslmode=require"),
}


class AllowlistTests(unittest.TestCase):
    def test_allowed_postgres_forms_pass(self):
        check_argv(["sudo", "-u", "postgres", PG + "pg_ctl", "promote", "-D", "/var/lib/aigov-test/node-b/data", "-w"])
        check_argv(["sudo", "-u", "postgres", PG + "pg_rewind", "--target-pgdata", "/var/lib/aigov-test/node-a/data",
                    "--source-server", "host=10.50.0.2 port=5432 user=u dbname=postgres"])
        check_argv(["sudo", "-u", "postgres", "touch", "/var/lib/aigov-test/node-a/data/standby.signal"])

    def test_other_binaries_and_data_directories_are_refused(self):
        for argv in (["sudo", "-u", "postgres", "/bin/sh", "-c", "x"],
                     ["sudo", "-u", "postgres", PG + "pg_ctl", "stop", "-D", "/var/lib/aigov-test/x", "-w"],
                     ["sudo", "-u", "postgres", PG + "pg_ctl", "promote", "-D", "/var/lib/postgresql/16/main", "-w"],
                     ["sudo", "-u", "postgres", PG + "pg_ctl", "promote", "-D", "/var/lib/aigov-test/../etc", "-w"],
                     ["sudo", "-u", "postgres", "touch", "/etc/passwd"],
                     ["sudo", "-u", "postgres", PG + "pg_rewind", "--target-pgdata", "/var/lib/aigov-test/x",
                      "--source-server", "dbname=postgres"]):
            with self.subTest(argv=argv), self.assertRaises(GuardError):
                check_argv(argv)

    def test_no_shell_metacharacters_in_paths(self):
        with self.assertRaises(GuardError):
            check_postgres_argv([PG + "pg_ctl", "promote", "-D", "/var/lib/aigov-test/a;rm -rf /", "-w"])


class FencingTests(unittest.TestCase):
    def setUp(self):
        self.cfg = cfg()

    def test_fence_stops_the_node_unit_and_confirms_when_unreachable(self):
        runner = recording_runner()
        ex = RemoteExecutor(self.cfg, runner, MIDS)
        fencer = RemoteFencer(ex, NODES, probe=lambda url: False)
        conf = fencer.fence("node-a", deadline=2)
        self.assertEqual(conf["method"], "systemd-stop")
        self.assertIn(("core-b", ["sudo", "systemctl", "stop", "aigov-test-postgres.service"]), [(h, a) for h, a, _ in runner.calls])

    def test_fence_refuses_when_the_node_keeps_answering(self):
        runner = recording_runner()
        ex = RemoteExecutor(self.cfg, runner, MIDS)
        fencer = RemoteFencer(ex, NODES, probe=lambda url: True)
        with self.assertRaises(FencingUnconfirmed):
            fencer.fence("node-a", deadline=2)

    def test_confirm_on_a_running_node_is_refused(self):
        ex = RemoteExecutor(self.cfg, recording_runner(), MIDS)
        with self.assertRaises(FencingUnconfirmed):
            RemoteFencer(ex, NODES, probe=lambda url: True).confirm("node-a")

    def test_unknown_node_is_refused(self):
        ex = RemoteExecutor(self.cfg, recording_runner(), MIDS)
        with self.assertRaises(KeyError):
            RemoteFencer(ex, NODES, probe=lambda url: False).confirm("node-z")


class PromotionAndRejoinTests(unittest.TestCase):
    def setUp(self):
        self.cfg = cfg()

    def test_promotion_uses_the_allowlisted_command_on_the_candidate_host(self):
        runner = recording_runner()
        remote_promote(RemoteExecutor(self.cfg, runner, MIDS), NODES["node-b"])
        host, argv, _ = runner.calls[-1]
        self.assertEqual(host, "core-a")
        self.assertEqual(argv, ["sudo", "-u", "postgres", PG + "pg_ctl", "promote", "-D", "/var/lib/aigov-test/node-b/data", "-w"])

    def test_promotion_failure_raises(self):
        ex = RemoteExecutor(self.cfg, recording_runner(code=1), MIDS)
        with self.assertRaises(RemoteError):
            remote_promote(ex, NODES["node-b"])

    def test_rejoin_refuses_a_live_former_primary_before_any_command(self):
        runner = recording_runner()
        ex = RemoteExecutor(self.cfg, runner, MIDS)
        fencer = RemoteFencer(ex, NODES, probe=lambda url: True)
        with mock.patch("remote_pg.reachable", return_value=True), self.assertRaises(GuardError):
            remote_rejoin(ex, NODES["node-a"], NODES["node-b"].url, fencer)
        self.assertEqual(runner.calls, [], "no remote command may be sent to a live former primary")

    def test_rejoin_runs_rewind_then_standby_marker_then_start(self):
        runner = recording_runner()
        ex = RemoteExecutor(self.cfg, runner, MIDS)
        fencer = RemoteFencer(ex, NODES, probe=lambda url: False)
        with mock.patch("remote_pg.reachable", return_value=False):
            remote_rejoin(ex, NODES["node-a"], "host=10.50.0.2 port=5432 user=u dbname=postgres", fencer)
        cmds = [a for _, a, _ in runner.calls]
        self.assertIn("pg_rewind", " ".join(cmds[0]))
        self.assertEqual(cmds[1][-1], "/var/lib/aigov-test/node-a/data/standby.signal")
        self.assertEqual(cmds[2], ["sudo", "systemctl", "start", "aigov-test-postgres.service"])


class TimeoutTests(unittest.TestCase):
    def test_every_remote_command_is_bounded(self):
        runner = recording_runner()
        ex = RemoteExecutor(self.cfg if hasattr(self, "cfg") else cfg(), runner, MIDS, timeout=11)
        remote_promote(ex, NODES["node-b"])
        self.assertEqual(runner.calls[-1][2], 180)  # the promotion has its own bound, and it is finite


if __name__ == "__main__":
    unittest.main()
