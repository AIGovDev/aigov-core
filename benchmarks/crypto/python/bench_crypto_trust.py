"""Reproducible timing of the Cryptographic Trust Layer (Python). Same fixture as rust/examples/crypto_trust_bench.rs.

Run from the repository root with the locked environment (uv sync --frozen --extra pqc):
    python/.venv/bin/python benchmarks/crypto/python/bench_crypto_trust.py --out benchmarks/crypto/results
Iterations: --iterations (default 200).
"""

from __future__ import annotations

import argparse
import json
import platform
import statistics
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "python"))

from aigov_py.hybrid_export import public_keys

from aigov_py import crypto_trust as ct

ED_SEED = bytes([0x11]) * 32
ML_SEED = bytes([0x22]) * 32


def _summary(samples_us: list[float]) -> dict:
    ordered = sorted(samples_us)
    p95 = ordered[max(0, -(-len(ordered) * 95 // 100) - 1)]
    return {
        "n": len(ordered),
        "median_us": round(statistics.median(ordered), 1),
        "p95_us": round(p95, 1),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", default="benchmarks/crypto/results")
    parser.add_argument("--iterations", type=int, default=200)
    args = parser.parse_args()
    ed_pub, ml_pub = public_keys(ED_SEED, ML_SEED)
    trust_doc = {
        "schema": ct.SCHEMA_TRUST,
        "issuers": [
            {
                "issuer_id": "bench",
                "keys": [
                    {
                        "profile": "hybrid-v1",
                        "ed25519_public_key_base64": ed_pub,
                        "ml_dsa_65_public_key_base64": ml_pub,
                        "purposes": ["policy_bundle"],
                        "active_from_utc": "2020-01-01T00:00:00Z",
                        "active_until_utc": None,
                        "revoked_at_utc": None,
                    }
                ],
            }
        ],
    }
    trust = ct.load_trust(trust_doc)
    now = datetime(2030, 1, 1, tzinfo=UTC)
    payload = {"policy": "bench", "rules": [1, 2, 3], "note": "fixed fixture"}
    bundle = "f" * 64
    sign_kwargs = {
        "purpose": "policy_bundle",
        "issuer_id": "bench",
        "signer": "bench",
        "created_at_utc": "2029-12-31T00:00:00Z",
        "expires_at_utc": None,
        "payload": payload,
        "ed25519_seed": ED_SEED,
        "ml_dsa_65_seed": ML_SEED,
        "trust": trust,
        "now": now,
        "profile": "hybrid-v1",
        "policy_bundle_digest": bundle,
    }
    envelope = ct.sign_envelope(**sign_kwargs)
    sign_us: list[float] = []
    verify_us: list[float] = []
    for _ in range(args.iterations):
        t = time.perf_counter_ns()
        ct.sign_envelope(**sign_kwargs)
        sign_us.append((time.perf_counter_ns() - t) / 1000)
        t = time.perf_counter_ns()
        verdict = ct.verify_envelope(
            envelope, payload=payload, trust=trust, now=now, policy_bundle_digest=bundle
        )
        verify_us.append((time.perf_counter_ns() - t) / 1000)
        assert verdict.ok
    result = {
        "schema": "aigov.crypto_trust_bench.v1",
        "language": "python",
        "profile": "hybrid-v1",
        "iterations": args.iterations,
        "envelope_bytes_json": len(json.dumps(envelope).encode("utf-8")),
        "operations": {
            "sign_envelope": _summary(sign_us),
            "verify_envelope": _summary(verify_us),
        },
        "environment": {
            "python": platform.python_version(),
            "machine": platform.machine(),
            "system": platform.system(),
        },
    }
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    name = (
        out
        / f"crypto-trust-python-{platform.machine()}-{platform.system().lower()}.json"
    )
    name.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
