import contextlib
import json
from importlib.util import find_spec
import os
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
BASE_CONFIG = (HERE / "fixtures/config.toml").read_text()


class Tests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = self.root / "source"
        self.source.mkdir()
        self.drop = self.root / "drop"

    def run_cli(self, *args, **kwargs):
        return subprocess.run([sys.executable, HERE / "ops.py", *map(str, args)],
                              capture_output=True, text=True, timeout=10, **kwargs)

    def test_retention_positive(self):
        r = self.run_cli("retention", HERE / "fixtures/config.toml")
        self.assertEqual(r.returncode, 0)
        self.assertEqual(json.loads(r.stdout)["operational_logs_days"], 14)

    def test_retention_invalid(self):
        p = self.root / "bad.toml"
        p.write_text(BASE_CONFIG.replace("365", "2"))
        self.assertEqual(self.run_cli("retention", p).returncode, 2)

    @unittest.skipUnless(find_spec("yaml"), "optional PyYAML is not installed")
    def test_retention_yaml_matches_toml(self):
        toml = self.run_cli("retention", HERE / "fixtures/config.toml")
        yaml = self.run_cli("retention", HERE / "fixtures/retention.yaml")
        self.assertEqual(toml.returncode, 0, toml.stderr)
        self.assertEqual(yaml.returncode, 0, yaml.stderr)
        self.assertEqual(yaml.stdout, toml.stdout)

    @unittest.skipUnless(find_spec("yaml"), "optional PyYAML is not installed")
    def test_retention_rejects_bad_yaml(self):
        source = (HERE / "fixtures/retention.yaml").read_text()
        for invalid in (
            source.replace("365", "2"),
            source.replace("14", "true"),
            source + "  audit_evidence_days: 1\n",
            source + "unrelated: true\n",
            source + "---\nretention: {}\n",
            source + "#" * 16_385,
        ):
            with self.subTest(case=invalid[:256]):
                path = self.root / "invalid.yaml"
                path.write_text(invalid, encoding="utf-8")
                self.assertEqual(self.run_cli("retention", path).returncode, 2)

    def test_permissions_report(self):
        r = self.run_cli("permissions", HERE / "fixtures/grants.json")
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 2)

    def test_duplicate_grants_refused(self):
        p = self.root / "bad.json"
        single = {"principal":"test","role":"test","scope":"fixture"}
        p.write_text(json.dumps([single, single]))
        self.assertEqual(self.run_cli("permissions", p).returncode, 2)

    def test_complete_transfer_tamper_missing_added(self):
        path = self.source / "evidence.json"
        path.write_text("{}")
        (self.source / "attachments").mkdir()
        (self.source / "attachments" / "note.txt").write_text("synthetic\n")
        self.assertEqual(self.run_cli("collect", self.source, self.drop).returncode, 0)
        self.assertEqual(self.run_cli("verify-transfer", self.drop).returncode, 0)
        archived = self.drop / "evidence.json"
        archived.write_text('{"tampered": true}')
        self.assertEqual(self.run_cli("verify-transfer", self.drop).returncode, 2)
        archived.unlink()
        self.assertEqual(self.run_cli("verify-transfer", self.drop).returncode, 2)
        archived.write_text("{}")
        (self.drop / "extra").touch()
        self.assertEqual(self.run_cli("verify-transfer", self.drop).returncode, 2)

    def test_collect_symlink_and_existing_destination(self):
        (self.source / "a").write_text("test")
        (self.source / "b").symlink_to(self.source / "a")
        self.assertEqual(self.run_cli("collect", self.source, self.drop).returncode, 2)
        self.assertFalse(self.drop.exists())
        (self.source / "b").unlink()
        self.drop.mkdir()
        self.assertEqual(self.run_cli("collect", self.source, self.drop).returncode, 2)
        self.assertEqual(list(self.drop.iterdir()), [])

    def test_synthetic_restore_to_fresh_instance(self):
        original = self.source / "synthetic.sqlite"
        with contextlib.closing(sqlite3.connect(original)) as db:
            db.executescript(
                "CREATE TABLE fixture_metadata(kind TEXT);"
                "INSERT INTO fixture_metadata VALUES('synthetic-v1');"
                "CREATE TABLE evidence(id INTEGER PRIMARY KEY, material TEXT);"
                "INSERT INTO evidence VALUES(1, 'release-001'), (2, 'release-002');"
            )
        self.assertEqual(self.run_cli("collect", self.source, self.drop).returncode, 0)
        original.unlink()
        target = self.root / "restored.sqlite"
        r = self.run_cli("restore-synthetic", self.drop, target)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(r.stdout)["restored_evidence_rows"], 2)
        with contextlib.closing(sqlite3.connect(target)) as db:
            self.assertEqual(db.execute("SELECT id, material FROM evidence ORDER BY id").fetchall(),
                             [(1, "release-001"), (2, "release-002")])
        self.assertEqual(self.run_cli("restore-synthetic", self.drop, target).returncode, 2)

    def test_doctor_correct_revision_and_mismatch(self):
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass
            def do_GET(self):
                self.send_response(200)
                self.end_headers()
                self.wfile.write(json.dumps({"ok": True, "build_revision": server.revision}).encode())
        server = HTTPServer(("127.0.0.1", 0), Handler)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        server.revision = "0f3ed34cda21f2084b56ab846a5b38d54cbaf74a"
        conf = self.root / "doctor.toml"
        conf.write_text(BASE_CONFIG.replace(":8088", ":" + str(server.server_port)))
        good = self.run_cli("doctor", conf)
        self.assertEqual(good.returncode, 0, good.stderr)
        self.assertEqual(json.loads(good.stdout)["database"], "NOT_PROBED")
        server.revision = "a" * 40
        bad = self.run_cli("doctor", conf)
        self.assertEqual(bad.returncode, 1)
        self.assertEqual(json.loads(bad.stdout)["build_revision"], "MISMATCH")

    def test_doctor_reports_db_failure(self):
        with patch.dict(os.environ, {"PATH": ""}):
            r = self.run_cli("doctor", HERE / "fixtures/config.toml", "--probe-postgres")
        self.assertEqual(r.returncode, 1)
        self.assertEqual(json.loads(r.stdout)["database"], "UNREACHABLE")


if __name__ == "__main__":
    unittest.main()
