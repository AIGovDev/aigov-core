"""Reproducible Python benchmark for the hybrid (Ed25519 + ML-DSA-65) audit-export envelope.

It times the real `aigov_py.hybrid_export` sign and verify functions on the committed fixture
`contracts/fixtures/interop/rust-signed-export-v3.json`, with fixed seeds, so the inputs are the same on every run.

Run from the repository root with the locked environment:
    uv run --project python --frozen python benchmarks/crypto/python/bench_hybrid.py --out benchmarks/crypto/results/
"""

from __future__ import annotations

import argparse
import datetime as dt
import importlib.metadata as md
import json
import platform
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
FIXTURE = ROOT / "contracts/fixtures/interop/rust-signed-export-v3.json"
NOW = dt.datetime(2030, 1, 1, tzinfo=dt.UTC)
CREATED = "2029-12-31T00:00:00Z"
ED_SEED = bytes(range(32))
ML_SEED = bytes(reversed(range(32)))


def _time(fn, iterations: int) -> list[float]:
    samples = []
    for _ in range(iterations):
        start = time.perf_counter_ns()
        fn()
        samples.append((time.perf_counter_ns() - start) / 1000.0)  # microseconds
    return samples


def _summary(samples: list[float]) -> dict[str, float]:
    ordered = sorted(samples)
    p95 = ordered[min(len(ordered) - 1, int(0.95 * len(ordered)))]
    return {
        "median_us": round(statistics.median(samples), 1),
        "p95_us": round(p95, 1),
        "n": len(samples),
    }


def main() -> int:
    from aigov_py.hybrid_export import (
        public_keys,
        sign_hybrid_export,
        verify_hybrid_export,
    )

    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--out", type=Path, required=True, help="directory for the JSON result"
    )
    parser.add_argument("--iterations", type=int, default=200)
    args = parser.parse_args()

    ed_pub, ml_pub = public_keys(ED_SEED, ML_SEED)
    trust = {
        "issuer_id": "bench-issuer",
        "ed25519_public_key_base64": ed_pub,
        "ml_dsa_65_public_key_base64": ml_pub,
        "active_from_utc": "2020-01-01T00:00:00Z",
        "active_until_utc": None,
        "revoked": False,
    }
    export = json.loads(FIXTURE.read_text(encoding="utf-8"))
    record = sign_hybrid_export(
        export, trust, "bench-signer", CREATED, None, ED_SEED, ML_SEED, NOW
    )
    verify_hybrid_export(export, record, trust, NOW)

    sign = _time(
        lambda: sign_hybrid_export(
            export, trust, "bench-signer", CREATED, None, ED_SEED, ML_SEED, NOW
        ),
        args.iterations,
    )
    verify = _time(
        lambda: verify_hybrid_export(export, record, trust, NOW), args.iterations
    )
    result = {
        "benchmark": "hybrid-audit-export-python",
        "operations": {
            "sign_hybrid_export": _summary(sign),
            "verify_hybrid_export": _summary(verify),
        },
        "envelope_bytes_json": len(json.dumps(record, sort_keys=True).encode()),
        "environment": {
            "python": sys.version.split()[0],
            "platform": platform.platform(),
            "machine": platform.machine(),
            "cryptography": md.version("cryptography"),
            "pynacl": md.version("pynacl"),
        },
        "inputs": {
            "fixture": str(FIXTURE.relative_to(ROOT)),
            "seeds": "fixed (bytes(range(32)), reversed)",
        },
        "note": "Indicative wall-clock medians on the machine recorded above. Not a service benchmark.",
    }
    args.out.mkdir(parents=True, exist_ok=True)
    name = f"python-{platform.machine()}-{platform.system().lower()}.json"
    (args.out / name).write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result["operations"], indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
