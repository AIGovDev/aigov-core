"""Orchestrate the external-host fault tests and collect evidence. Refuses to run unless the guard passes.

Usage (after explicit owner approval and provisioning):
  AIGOV_TEST_EXTERNAL_DESTRUCTIVE=yes-disposable-test-resources ... python3 scripts/infra/external/run_external_validation.py
"""
from __future__ import annotations

import hashlib
import json
import os
import pathlib
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from evidence import Evidence  # noqa: E402
from faults import Faults  # noqa: E402
from guard import validate  # noqa: E402
from transport import SshTransport  # noqa: E402

ROOT = HERE.parents[2]


def main() -> int:
    cfg = validate(dict(os.environ))  # fail closed before anything runs
    out = pathlib.Path(os.environ.get("AIGOV_TEST_EXTERNAL_OUT", ROOT / "artifacts" / "external-faults"))
    ev = Evidence(out / "evidence.jsonl")
    t = SshTransport(cfg, sink=lambda rec: ev.write("command", **rec))
    commit = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True).stdout.strip()
    ev.write("start", commit=commit, hosts=[h.name for h in cfg.hosts], core_urls=list(cfg.core_urls))
    for h in cfg.hosts:  # machine identity: separate kernels and boot ids
        for argv in (["uname", "-a"], ["cat", "/proc/sys/kernel/random/boot_id"], ["date", "-u"]):
            p = t.run(h.name, argv)
            ev.write("identity", host=h.name, argv=argv, exit=p.returncode, stdout=p.stdout.strip())
    env = dict(os.environ, AIGOV_TEST_EXTERNAL_OUT=str(out))
    log = out / "pytest.log"
    with log.open("w") as f:
        rc = subprocess.run([sys.executable, "-m", "pytest", str(ROOT / "python/tests/test_external_host_faults.py"),
                             "-q", "-rfE", "--timeout=900"], cwd=ROOT / "python", env=env, stdout=f, stderr=subprocess.STDOUT).returncode
    digest = hashlib.sha256(log.read_bytes()).hexdigest()
    ev.write("finish", pytest_exit=rc, log_sha256=digest, evidence_chain_ok=Evidence.verify(out / "evidence.jsonl"))
    (out / "manifest.json").write_text(json.dumps({"commit": commit, "pytest_exit": rc, "log_sha256": digest}, indent=2))
    return rc


if __name__ == "__main__":
    sys.exit(main())
