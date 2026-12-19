#!/usr/bin/env python3
"""Read-only operator probes and offline file custody; Python 3.11+."""
import argparse
import hashlib
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tomllib
import urllib.error
import urllib.parse
import urllib.request
from contextlib import closing
from pathlib import Path

MANIFEST = "MANIFEST.json"
FMT = "aigov.operations-transfer.v1"


def json_out(obj):
    print(json.dumps(obj, indent=2, sort_keys=True))


def validate_retention(retention):
    fields = {"operational_logs_days", "audit_evidence_days"}
    if (
        not isinstance(retention, dict)
        or set(retention) != fields
        or any(type(retention[k]) is not int or retention[k] < 1 for k in fields)
    ):
        raise ValueError("retention needs two positive integer day counts")
    if retention["audit_evidence_days"] < retention["operational_logs_days"]:
        raise ValueError("evidence retention must not be shorter than operational logs")
    return retention


class YamlDependencyError(ValueError):
    """The optional YAML parser is unavailable."""


def retention_file(path):
    if path.suffix.lower() not in {".yaml", ".yml"}:
        return config(path)["retention"]

    try:
        import yaml
    except ImportError as exc:
        raise YamlDependencyError("YAML validation requires optional PyYAML") from exc

    class UniqueMappingLoader(yaml.SafeLoader):
        def construct_mapping(self, node, deep=False):
            mapping = {}
            for key_node, value_node in node.value:
                key = self.construct_object(key_node, deep=deep)
                if not isinstance(key, str) or key in mapping:
                    raise ValueError("YAML mapping keys must be unique strings")
                mapping[key] = self.construct_object(value_node, deep=deep)
            return mapping

    with path.open("rb") as stream:
        raw = stream.read(16_385)
    if len(raw) > 16_384:
        raise ValueError("retention YAML is larger than 16 KiB")
    try:
        cfg = yaml.load(raw, Loader=UniqueMappingLoader)
    except yaml.YAMLError as exc:
        raise ValueError("retention YAML must be a single safe document") from exc
    if not isinstance(cfg, dict) or set(cfg) != {"retention"}:
        raise ValueError("retention YAML must contain only the retention mapping")
    return validate_retention(cfg["retention"])


def config(path):
    with path.open("rb") as stream:
        cfg = tomllib.load(stream)
    validate_retention(cfg["retention"])
    pattern = cfg["core"]["expected_build_revision"]
    if not re.fullmatch(r"[a-f0-9]{40}", pattern):
        raise ValueError("expected_build_revision must be a full lowercase Git SHA")
    url = urllib.parse.urlsplit(cfg["core"]["base_url"])
    if (
        url.scheme not in {"https", "http"}
        or not url.hostname
        or url.username
        or url.password
        or url.path not in ("", "/")
        or url.query
        or url.fragment
        or (url.scheme == "http" and url.hostname not in {"127.0.0.1", "::1", "localhost"})
    ):
        raise ValueError("core.base_url must be an HTTPS origin or loopback HTTP origin")
    return cfg


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def doctor(args):
    cfg = config(args.config)
    core = cfg["core"]
    checks = {"config": "OK", "core_health": "UNREACHABLE", "build_revision": "UNKNOWN",
              "database": "NOT_PROBED"}
    client = urllib.request.build_opener(NoRedirect)
    try:
        with client.open(core["base_url"].rstrip("/") + "/health", timeout=3) as response:
            payload = json.loads(response.read(65537))
            checks["core_health"] = ("OK" if isinstance(payload, dict) and payload.get("ok") is True
                                     else "INVALID_RESPONSE")
            if isinstance(payload, dict):
                actual = payload.get("build_revision")
                checks["build_revision"] = ("UNKNOWN" if not isinstance(actual, str)
                    else "OK" if actual == core["expected_build_revision"] else "MISMATCH")
    except (OSError, ValueError):
        pass
    if args.probe_postgres:
        # Honor protected PGSERVICE/PGPASSFILE settings, never expose them or write.
        env = dict(os.environ)
        env["PGCONNECT_TIMEOUT"] = "3"
        env["PGOPTIONS"] = "-c default_transaction_read_only=on -c statement_timeout=3000"
        cmd = ["psql", "-X", "-w", "-A", "-t", "-v", "ON_ERROR_STOP=1"]
        try:
            result = subprocess.run(cmd, input="SELECT 1;\n", text=True, env=env,
                capture_output=True, timeout=6, check=False)
            checks["database"] = ("OK" if result.returncode == 0 and result.stdout.strip() == "1"
                                  else "UNREACHABLE")
        except (OSError, subprocess.TimeoutExpired):
            checks["database"] = "UNREACHABLE"
    json_out(checks)
    return 0 if all(value == "OK" or key == "database" and value == "NOT_PROBED"
                    for key, value in checks.items()) else 1


def inventory(path):
    data = json.loads(path.read_text(encoding="utf-8"))
    seen = set()
    rows = []
    if not isinstance(data, list):
        raise ValueError("grants must be an array")
    for item in data:
        if set(item) != {"principal", "role", "scope"}:
            raise ValueError("grant fields must be principal, role and scope")
        row = tuple(item[k] for k in ("principal", "role", "scope"))
        if any(not isinstance(s, str) or not re.fullmatch(r"[A-Za-z0-9_.:/@-]{1,128}", s)
               for s in row) or row in seen:
            raise ValueError("invalid or duplicate grant")
        seen.add(row)
        rows.append(dict(zip(("principal", "role", "scope"), row)))
    return sorted(rows, key=lambda x: (x["principal"], x["role"], x["scope"]))


def files(root):
    root = root.resolve(strict=True)
    records = {}
    for p in sorted(root.rglob("*")):
        path = p.relative_to(root).as_posix()
        if p.is_symlink() or not (p.is_file() or p.is_dir()):
            raise ValueError("transfer trees cannot contain symlinks or special files")
        if p.is_file() and path != MANIFEST:
            with p.open("rb") as stream:
                records[path] = hashlib.file_digest(stream, "sha256").hexdigest()
    if not records:
        raise ValueError("empty transfer")
    return records


def collect(source, target):
    if (source / MANIFEST).exists() or target.resolve().is_relative_to(source.resolve()):
        raise ValueError("source cannot contain manifest or destination")
    expected = files(source)
    target.mkdir(mode=0o700)
    try:
        for path in expected:
            destination = target / path
            destination.parent.mkdir(exist_ok=True, parents=True)
            shutil.copyfile(source / path, destination)
        if files(target) != expected:
            raise ValueError("source changed during copy; retry from a stable snapshot")
        (target / MANIFEST).write_text(
            json.dumps({"schema": FMT, "sha256": expected}, sort_keys=True, indent=2) + "\n",
            encoding="utf-8",
        )
    except (OSError, ValueError):
        shutil.rmtree(target)
        raise
    print(f"Copied {len(expected)} files; transport manifest written.")


def verify_transfer(path):
    manifest = path / MANIFEST
    if manifest.is_symlink():
        raise ValueError("manifest must be a regular file")
    data = json.loads(manifest.read_text(encoding="utf-8"))
    if data != {"schema": FMT, "sha256": files(path)}:
        raise ValueError("transfer inventory or SHA-256 mismatch")


def restore_sqlite(args):
    verify_transfer(args.source)
    snapshot = args.source / "synthetic.sqlite"
    with closing(sqlite3.connect(f"{snapshot.resolve().as_uri()}?mode=ro", uri=True)) as src:
        if src.execute("PRAGMA integrity_check").fetchone() != ("ok",):
            raise ValueError("SQLite snapshot integrity check failed")
        if src.execute("SELECT kind FROM fixture_metadata").fetchall() != [("synthetic-v1",)]:
            raise ValueError("restore helper supports only the synthetic fixture")
        with args.target.open("xb"):
            pass
        try:
            with closing(sqlite3.connect(args.target)) as dst:
                src.backup(dst)
                count = dst.execute("SELECT count(*) FROM evidence").fetchone()[0]
        except sqlite3.Error:
            args.target.unlink(missing_ok=True)
            raise
    json_out({"fixture": "synthetic-v1", "restored_evidence_rows": count})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subs = parser.add_subparsers(dest="action", required=True)
    d = subs.add_parser("doctor")
    d.add_argument("config", type=Path)
    d.add_argument("--probe-postgres", action="store_true")
    for name in ("retention", "permissions", "verify-transfer"):
        subs.add_parser(name).add_argument("path", type=Path)
    for name in ("collect", "restore-synthetic"):
        p = subs.add_parser(name)
        p.add_argument("source", type=Path)
        p.add_argument("target", type=Path)
    args = parser.parse_args()
    try:
        if args.action == "doctor":
            return doctor(args)
        if args.action == "retention":
            json_out(retention_file(args.path))
        if args.action == "permissions":
            json_out(inventory(args.path))
        if args.action == "verify-transfer":
            verify_transfer(args.path)
            print("Transfer hashes match; verify signed evidence separately.")
        if args.action == "collect":
            collect(args.source, args.target)
        if args.action == "restore-synthetic":
            restore_sqlite(args)
        return 0
    except (OSError, ValueError, KeyError, TypeError, sqlite3.Error) as exc:
        # Exception payloads may contain configuration values or paths.
        print(f"OPS_ERROR: {type(exc).__name__}; check input and the troubleshooting guide.",
              file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
