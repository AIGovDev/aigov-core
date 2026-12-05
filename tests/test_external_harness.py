"""Unit tests for the external fault harness: the guard, the command allowlist, exact heal and the evidence chain.

These run without any host and prove only the harness refuses unsafe input. They are not external validation.
"""
import json
import os
import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts" / "infra" / "external"))
from evidence import Evidence  # noqa: E402
from faults import Faults  # noqa: E402
from guard import DESTRUCTIVE_TOKEN, GuardError, validate  # noqa: E402
from transport import RecordingTransport, check_argv  # noqa: E402

KEY = tempfile.NamedTemporaryFile(delete=False).name


def good_env(**over):
    env = {
        "AIGOV_TEST_EXTERNAL_DESTRUCTIVE": DESTRUCTIVE_TOKEN,
        "AIGOV_TEST_EXTERNAL_SSH_HOSTS": "core-a=ops@10.50.0.2,core-b=ops@10.50.0.3,etcd-c=ops@10.50.0.4",
        "AIGOV_TEST_EXTERNAL_HOSTS": "http://10.50.0.2:8080,http://10.50.0.3:8080",
        "AIGOV_TEST_EXTERNAL_DB_URL": "postgresql://u:p@10.50.0.9:5432/aigov_test?sslmode=require",
        "AIGOV_TEST_SSH_KEY": KEY,
    }
    env.update(over)
    return env


class GuardTests(unittest.TestCase):
    def test_accepts_a_fully_named_private_configuration(self):
        cfg = validate(good_env())
        self.assertEqual([h.name for h in cfg.hosts], ["core-a", "core-b", "etcd-c"])

    def test_refuses_without_the_destructive_token(self):
        with self.assertRaises(GuardError):
            validate(good_env(AIGOV_TEST_EXTERNAL_DESTRUCTIVE=""))

    def test_refuses_fewer_than_three_hosts(self):
        with self.assertRaises(GuardError):
            validate(good_env(AIGOV_TEST_EXTERNAL_SSH_HOSTS="core-a=ops@10.50.0.2,core-b=ops@10.50.0.3"))

    def test_refuses_a_public_address(self):
        with self.assertRaises(GuardError):
            validate(good_env(AIGOV_TEST_EXTERNAL_SSH_HOSTS="core-a=ops@8.8.8.8,core-b=ops@10.50.0.3,etcd-c=ops@10.50.0.4"))

    def test_refuses_a_public_core_url(self):
        with self.assertRaises(GuardError):
            validate(good_env(AIGOV_TEST_EXTERNAL_HOSTS="http://8.8.8.8:8080,http://10.50.0.3:8080"))

    def test_refuses_a_database_name_without_test(self):
        with self.assertRaises(GuardError):
            validate(good_env(AIGOV_TEST_EXTERNAL_DB_URL="postgresql://u:p@10.50.0.9:5432/aigov?sslmode=require"))

    def test_refuses_a_database_without_tls(self):
        with self.assertRaises(GuardError):
            validate(good_env(AIGOV_TEST_EXTERNAL_DB_URL="postgresql://u:p@10.50.0.9:5432/aigov_test"))

    def test_refuses_a_missing_key_file(self):
        with self.assertRaises(GuardError):
            validate(good_env(AIGOV_TEST_SSH_KEY="/nonexistent/key"))


class AllowlistTests(unittest.TestCase):
    def test_refuses_unlisted_programs(self):
        for argv in (["rm", "-rf", "/"], ["bash", "-c", "x"], ["curl", "http://x"]):
            with self.assertRaises(GuardError):
                check_argv(argv)

    def test_firewall_rules_must_carry_the_marker_and_be_append_or_delete(self):
        with self.assertRaises(GuardError):
            check_argv(["sudo", "iptables", "-A", "INPUT", "-s", "10.50.0.3", "-j", "DROP"])
        with self.assertRaises(GuardError):
            check_argv(["sudo", "iptables", "-F"])
        check_argv(["sudo", "iptables", "-A", "INPUT", "-s", "10.50.0.3", "-m", "comment", "--comment", "aigov-test", "-j", "DROP"])

    def test_services_are_limited_to_one_test_unit(self):
        with self.assertRaises(GuardError):
            check_argv(["sudo", "systemctl", "stop", "sshd.service"])
        with self.assertRaises(GuardError):
            check_argv(["sudo", "systemctl", "stop", "aigov-test-etcd-m2.service", "extra"])
        check_argv(["sudo", "systemctl", "stop", "aigov-test-etcd-m2.service"])


class HealTests(unittest.TestCase):
    def setUp(self):
        self.cfg = validate(good_env())

    def test_heal_removes_exactly_the_rules_it_added_in_reverse_order(self):
        t = RecordingTransport(self.cfg)
        f = Faults(t)
        f.partition("core-b", ["10.50.0.2", "10.50.0.4"])
        self.assertEqual(f.heal(), [])
        adds = [c for c in t.calls if "-A" in c[1]]
        dels = [c for c in t.calls if "-D" in c[1]]
        self.assertEqual([c[1][c[1].index("-s") + 1] for c in dels], [c[1][c[1].index("-s") + 1] for c in adds][::-1])
        self.assertEqual(f.ledger.rules, [])

    def test_heal_reports_failures_without_raising(self):
        t = RecordingTransport(self.cfg, results={"core-b": (1, "")})
        f = Faults(t)
        f.partition("core-b", ["10.50.0.2"])
        errors = f.heal()
        self.assertTrue(errors)  # reported, so the caller still runs the remaining teardown

    def test_restart_undoes_every_stopped_unit(self):
        t = RecordingTransport(self.cfg)
        f = Faults(t)
        f.stop_etcd("core-b", "m2")
        self.assertEqual(f.restart_all(), [])
        self.assertIn(("core-b", ["sudo", "systemctl", "start", "aigov-test-etcd-m2.service"]), t.calls)


class EvidenceTests(unittest.TestCase):
    def test_chain_verifies_and_detects_tampering(self):
        with tempfile.TemporaryDirectory() as d:
            path = pathlib.Path(d) / "e.jsonl"
            ev = Evidence(path)
            ev.write("start", commit="abc")
            ev.write("finish", pytest_exit=0)
            self.assertTrue(Evidence.verify(path))
            lines = path.read_text().splitlines()
            rec = json.loads(lines[0]); rec["commit"] = "forged"
            path.write_text("\n".join([json.dumps(rec, sort_keys=True)] + lines[1:]) + "\n")
            self.assertFalse(Evidence.verify(path))


if __name__ == "__main__":
    unittest.main()
