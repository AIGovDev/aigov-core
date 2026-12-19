"""Integration rehearsal against a local, pinned Core binary and synthetic tenants."""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import secrets
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

from nacl.signing import SigningKey
from aigov_py.audit_export_signing import sign_audit_export_ed25519

HERE = Path(__file__).resolve().parent


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def require(value, message):
    if not value:
        raise RuntimeError(message)


def rehearsal(core_binary, policy_repo):
    with tempfile.TemporaryDirectory(prefix="aigov-scope-fixture-") as directory:
        root = Path(directory)
        a_key, b_key = secrets.token_hex(24), secrets.token_hex(24)
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        api = f"http://127.0.0.1:{port}"
        ledger = root / "ledger"
        ledger.mkdir()
        # Explicit environment keeps production connections/credentials out of this run.
        env = {
            "PATH": os.environ.get("PATH", ""),
            "HOME": str(root),
            "AIGOV_ENVIRONMENT": "dev",
            "AIGOV_BIND": f"127.0.0.1:{port}",
            "AIGOV_POLICY_DIR": str(policy_repo / "rust"),
            "AIGOV_LEDGER_DIR": str(ledger),
            "AIGOV_API_KEYS": a_key + "," + b_key,
            "AIGOV_API_KEYS_JSON": json.dumps({a_key: "fixture-a", b_key: "fixture-b"}),
        }

        def request(path, key=None, data=None):
            h = {"Content-Type": "application/json"}
            if key:
                h["Authorization"] = "Bearer " + key
            req = urllib.request.Request(api + path, headers=h, data=data)
            try:
                with urllib.request.urlopen(req, timeout=2) as response:
                    return response.status, response.read()
            except urllib.error.HTTPError as error:
                return error.code, error.read()

        trust_file = root / "trusted-test-keys.json"
        trust = []
        signs = {}
        for label in ("a", "b"):
            sk = SigningKey.generate()
            issuer = f"synthetic-export-issuer-{label}"
            trust.append({"issuer_id": issuer,
                          "pubkeys_base64": [base64.b64encode(bytes(sk.verify_key)).decode()]})
            signs[label] = (issuer, base64.b64encode(bytes(sk)).decode())
        trust_file.write_text(json.dumps(trust), encoding="utf-8")

        with (root / "core.log").open("wb") as stream:
            proc = subprocess.Popen([str(core_binary)], cwd=root, env=env,
                                    stdout=stream, stderr=subprocess.STDOUT)
        try:
            for _ in range(80):
                require(proc.poll() is None, "Core exited before readiness")
                try:
                    code, _ = request("/ready")
                    if code == 200:
                        break
                except urllib.error.URLError:
                    pass
                time.sleep(0.1)
            else:
                raise RuntimeError("Core did not become ready")

            def make_export(label, key, run, marker):
                event = {
                    "event_id": f"{label}-{run}-discovery",
                    "event_type": "ai_discovery_reported",
                    "ts_utc": "2026-01-01T00:00:01Z",
                    "actor": f"fixture-{label}",
                    "system": "isolated-customer-export-test",
                    "run_id": run,
                    "payload": {"openai": False, "transformers": marker, "model_artifacts": False},
                }
                code, _ = request("/evidence", key, json.dumps(event).encode())
                require(code == 200, "synthetic evidence ingest failed")
                code, content = request("/api/export/" + run, key)
                require(code == 200, "synthetic export failed")
                raw = root / (f"{label}-{run}-raw.json")
                raw.write_bytes(content)
                signed = root / ("exports-" + label) / (run + ".json")
                sign_audit_export_ed25519(
                    raw, out_path=signed, issuer_id=signs[label][0], signer="local synthetic test",
                    private_key_base64=signs[label][1], created_at_utc="2026-12-01T00:00:00Z",
                )
                return signed

            for label in ("a", "b"):
                (root / ("exports-" + label)).mkdir()
            shared = "same-run-id"
            only_a = "only-first-tenant"
            a_shared = make_export("a", a_key, shared, False)
            make_export("a", a_key, only_a, True)
            b_shared = make_export("b", b_key, shared, True)
            require(sha(a_shared) != sha(b_shared), "two same-ID scopes must differ")
            code, _ = request("/api/export/" + only_a, b_key)
            require(code == 404, "different tenant could read an exclusive run")
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()

        def run_map(label):
            return {
                "schema": "aigov.customer_export_inventory.v1", "scope_reference": f"fixture-{label}",
                "runs": [{"file": p.name, "run_id": p.stem, "sha256": sha(p)}
                         for p in sorted((root / ("exports-" + label)).iterdir())],
            }

        def write_inventory(name, content):
            p = root / name
            p.write_text(json.dumps(content, sort_keys=True), encoding="utf-8")
            return p

        inv_a = write_inventory("pinned-a.json", run_map("a"))
        inv_b = write_inventory("pinned-b.json", run_map("b"))

        def call(expected_status, *args, tr=trust_file, pin=None, code=None):
            p = subprocess.run(
                [sys.executable, str(HERE / "reconcile.py"), *map(str, args),
                 "--trust", str(tr), "--trust-sha256", pin or sha(tr)],
                text=True, capture_output=True, timeout=20,
            )
            require(p.returncode == expected_status,
                    "unexpected verifier outcome: " + p.stderr + p.stdout)
            value = json.loads(p.stdout if expected_status == 0 else p.stderr)
            if code:
                require(value.get("code") == code, "unexpected refusal category")
            return value

        def collect(inv, exports, output, exit_code, diagnostic=None, inv_pin=None, **kw):
            return call(exit_code, "collect", "--inventory", inv, "--inventory-sha256",
                        inv_pin or sha(inv), "--exports", exports, "--output", output,
                        code=diagnostic, **kw)

        package_a, package_b = root / "package-a", root / "package-b"
        positive_a = collect(inv_a, root / "exports-a", package_a, 0)
        positive_b = collect(inv_b, root / "exports-b", package_b, 0)
        require(positive_a["verified_run_count"] == 2 and positive_b["verified_run_count"] == 1,
                "unexpected independent scope counts")
        call(0, "verify", "--package", package_a, "--inventory-sha256", sha(inv_a))
        call(0, "verify", "--package", package_b, "--inventory-sha256", sha(inv_b))
        # Different tenant and same run ID, BOTH with trusted signers. Exact file pin must refuse.
        (package_a / "exports" / a_shared.name).write_bytes(b_shared.read_bytes())
        call(2, "verify", "--package", package_a, "--inventory-sha256", sha(inv_a),
             code="EXPORT_PIN_MISMATCH")
        a_backup = a_shared.read_bytes()
        a_shared.unlink()
        collect(inv_a, root / "exports-a", root / "should-not-exist", 2,
                "MISSING_OR_UNEXPECTED_EXPORT")
        a_shared.write_bytes(a_backup)
        extra = root / "exports-a" / "extra.json"
        extra.write_bytes(b_shared.read_bytes())
        collect(inv_a, root / "exports-a", root / "should-not-exist", 2,
                "MISSING_OR_UNEXPECTED_EXPORT")
        extra.unlink()
        collect(inv_b, root / "exports-b", root / "should-not-exist", 2,
                "INVENTORY_PIN_MISMATCH", inv_pin=sha(inv_a))
        other = root / "other-trust.json"
        other.write_text(json.dumps([trust[1]]), encoding="utf-8")
        collect(inv_a, root / "exports-a", root / "should-not-exist", 2,
                "SIGNATURE_OR_INTEGRITY_REFUSED", tr=other)
        collect(inv_a, root / "exports-a", root / "should-not-exist", 2,
                "TRUST_PIN_MISMATCH", tr=other, pin=sha(trust_file))
        mislabelled = run_map("a")
        mislabelled["runs"][0]["run_id"] = "different-run"
        inv_bad_run = write_inventory("mislabelled.json", mislabelled)
        collect(inv_bad_run, root / "exports-a", root / "should-not-exist", 2,
                "SIGNED_RUN_ID_MISMATCH")
        dup = run_map("a")
        dup["runs"].append(dup["runs"][0])
        inv_dup = write_inventory("duplicate.json", dup)
        collect(inv_dup, root / "exports-a", root / "should-not-exist", 2, "DUPLICATE_RUN_OR_FILE")
        dup_field = root / "duplicate-field.json"
        doc = inv_a.read_text(encoding="utf-8")
        dup_field.write_text(doc.replace('"scope_reference":', '"scope_reference": "duplicate", "scope_reference":'),
                             encoding="utf-8")
        collect(dup_field, root / "exports-a", root / "should-not-exist", 2, "DUPLICATE_JSON_FIELD")
        nonstandard = root / "nonstandard.json"
        nonstandard.write_text(doc.replace('"fixture-a"', 'NaN'), encoding="utf-8")
        collect(nonstandard, root / "exports-a", root / "should-not-exist", 2,
                "NONSTANDARD_JSON_CONSTANT")
        a_shared.unlink()
        a_shared.symlink_to(b_shared)
        collect(inv_a, root / "exports-a", root / "should-not-exist", 2, "NOT_REGULAR_FILE")
        require(not (root / "should-not-exist").exists(), "failed collection wrote an output")
        print(json.dumps({"positive_package_validations": 4, "negative_reconciliation_cases": 11,
                          "cross_tenant_api_read_refused": True,
                          "both_tenants_shared_a_run_id": True,
                          "manifest_complete_only_for_supplied_scope": True}, sort_keys=True))


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--core-binary", type=Path, required=True)
    p.add_argument("--policy-repo", type=Path, required=True)
    ns = p.parse_args()
    rehearsal(ns.core_binary.resolve(strict=True), ns.policy_repo.resolve(strict=True))
