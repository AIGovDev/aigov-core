#!/usr/bin/env python3
"""Benchmark of N independent Core instances against one PostgreSQL database, compared with one filesystem-ledger Core.

What it does, for each configuration:
- starts N Core processes (separate ledger directories; in database mode they share only the database);
- runs C client threads for a fixed duration, spreading requests across the instances (round robin), each request an
  ai_discovery_reported event with a unique event id;
- measures throughput, p50/p95/p99 latency of successful requests, status counts and refusal rate, CPU seconds and peak RSS per
  instance, and the recovery time: one instance is killed at mid-run, and recovery is the time until the clients get a success
  through the surviving instances;
- verifies afterwards: database chain (recomputed from the rows), no duplicate event ids, and the number of accepted records.

Single tenant: every write waits for the tenant head lock, so this is the contention case. Multi tenant (--tenants K): writes for K
tenants proceed in parallel, which is the case where adding instances can help.

Measured on this host. The clients and every Core share its CPU, so absolute numbers are for this host and this generator only.

Usage:
  AIGOV_DATABASE_URL=... python3 scripts/multihost_benchmark.py --binary rust/target/release/aigov_audit \
      --backend postgres --instances 1,2,4,8 --clients 32 --seconds 10 --tenants 1 --out-dir <dir>
  python3 scripts/multihost_benchmark.py --binary ... --backend filesystem --instances 1 --out-dir <dir>
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from pathlib import Path

KEY_PREFIX = "bench-key"


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class Instance:
    def __init__(self, binary: Path, root: Path, index: int, tenants: list[str], backend: str, db_url: str | None, migrate: bool):
        self.port = free_port()
        self.ledger = root / f"instance-{index}"
        self.ledger.mkdir(parents=True)
        keys = {f"{KEY_PREFIX}-{t}": t for t in tenants}
        env = {k: v for k, v in os.environ.items() if k not in ("DATABASE_URL", "AIGOV_DATABASE_URL", "AIGOV_AUTO_MIGRATE")}
        env.update({
            "AIGOV_ENVIRONMENT": "dev",
            "AIGOV_LEDGER_DIR": str(self.ledger),
            "AIGOV_API_KEYS": ",".join(keys),
            "AIGOV_API_KEYS_JSON": json.dumps(keys),
            "AIGOV_BIND": f"127.0.0.1:{self.port}",
            "AIGOV_MAX_CONCURRENT_REQUESTS": "256",
        })
        if backend == "postgres":
            env["AIGOV_LEDGER_BACKEND"] = "postgres"
            env["AIGOV_DATABASE_URL"] = db_url
            if migrate:
                env["AIGOV_AUTO_MIGRATE"] = "1"
        self.keys = keys
        self.log = open(root / f"core-{index}.log", "w")  # noqa: SIM115
        self.proc = subprocess.Popen([str(binary)], env=env, stdout=self.log, stderr=subprocess.STDOUT)
        deadline = time.time() + 60
        while time.time() < deadline:
            if self.proc.poll() is not None:
                raise RuntimeError(f"Core {index} exited at start: see {root}")
            try:
                c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=2)
                c.request("GET", "/health")
                if c.getresponse().status == 200:
                    return
            except OSError:
                time.sleep(0.2)
        raise RuntimeError(f"Core {index} did not start")

    def cpu_and_rss(self) -> tuple[float, float]:
        """CPU seconds and RSS (MB) of this process, from ps. ps prints CPU time as [[HH:]MM:]SS[.ss] on both macOS and Linux."""
        try:
            out = subprocess.run(["ps", "-o", "time=,rss=", "-p", str(self.proc.pid)], capture_output=True, text=True).stdout.split()
            secs = 0.0
            for part in out[0].split(":"):
                secs = secs * 60 + float(part)
            return secs, float(out[1]) / 1024
        except (IndexError, ValueError, OSError):
            return 0.0, 0.0

    def close(self) -> None:
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        self.log.close()


def event(tenant: str, i: int) -> bytes:
    return json.dumps({
        "event_id": f"b-{tenant}-{uuid.uuid4().hex}",
        "event_type": "ai_discovery_reported",
        "ts_utc": "2026-11-29T12:00:00Z",
        "actor": "bench",
        "system": "bench",
        "run_id": f"run-{tenant}-{i % 64}",
        "payload": {"openai": False},
    }).encode()


def run_configuration(binary: Path, backend: str, instances: int, clients: int, seconds: float, tenants: int,
                      db_url: str | None, out: Path, kill_one: bool) -> dict:
    root = Path(tempfile.mkdtemp(prefix=f"bench-{backend}-{instances}-", dir=out))
    tenant_ids = [f"t{k}" for k in range(tenants)]
    started: list[Instance] = []
    records_before = _record_counts(backend, db_url, tenant_ids)
    try:
        for n in range(instances):
            started.append(Instance(binary, root, n, tenant_ids, backend, db_url, migrate=(n == 0)))
        latencies: list[float] = []
        statuses: dict[str, int] = {}
        recovery: dict[str, float] = {}
        lock = threading.Lock()
        stop_at = time.time() + seconds
        kill_at = time.time() + seconds / 2 if kill_one and instances > 1 else None
        killed_at: list[float] = []
        first_success_after_kill: list[float] = []

        def client(cid: int) -> None:
            conns = {}
            i = 0
            while time.time() < stop_at:
                target = started[(cid + i) % len(started)]
                if target.proc.poll() is not None:
                    i += 1
                    continue
                tenant = tenant_ids[(cid + i) % len(tenant_ids)]
                body = event(tenant, i)
                t0 = time.perf_counter()
                status = "conn_error"
                try:
                    c = conns.get(target.port)
                    if c is None:
                        c = http.client.HTTPConnection("127.0.0.1", target.port, timeout=30)
                        conns[target.port] = c
                    c.request("POST", "/evidence", body, {"Authorization": f"Bearer {KEY_PREFIX}-{tenant}", "Content-Type": "application/json"})
                    r = c.getresponse()
                    r.read()
                    status = str(r.status)
                except OSError:
                    conns.pop(target.port, None)
                now = time.time()
                dt = (time.perf_counter() - t0) * 1000
                with lock:
                    statuses[status] = statuses.get(status, 0) + 1
                    if status == "200":
                        latencies.append(dt)
                        if killed_at and not first_success_after_kill:
                            first_success_after_kill.append(now)
                i += 1

        threads = [threading.Thread(target=client, args=(k,)) for k in range(clients)]
        t_start = time.time()
        for t in threads:
            t.start()
        if kill_at:
            time.sleep(max(0.0, kill_at - time.time()))
            killed_at.append(time.time())
            started[0].proc.kill()
        for t in threads:
            t.join()
        elapsed = time.time() - t_start
        if killed_at and first_success_after_kill:
            recovery["seconds_from_kill_to_next_success"] = round(first_success_after_kill[0] - killed_at[0], 3)

        resources = []
        for inst in started:
            cpu, rss = inst.cpu_and_rss()
            resources.append({"instance": started.index(inst), "cpu_seconds": round(cpu, 2), "rss_mb": round(rss, 1)})

        accepted = statuses.get("200", 0)
        total = sum(statuses.values())
        lat = sorted(latencies)

        def pct(p: float) -> float | None:
            if not lat:
                return None
            return round(lat[min(len(lat) - 1, int(p * len(lat)))], 2)

        verified = verify(backend, db_url, tenant_ids, root, started)
        records_after = _record_counts(backend, db_url, tenant_ids)
        added = sum(records_after.get(t, 0) - records_before.get(t, 0) for t in tenant_ids) if backend == "postgres" else None
        # Every 200 is one appended record, and no record appears that a client was not told about.
        if backend == "postgres":
            verified["records_added_this_run"] = added
            verified["accepted_responses"] = accepted
            verified["matches_accepted"] = added == accepted
        return {
            "backend": backend,
            "instances": instances,
            "clients": clients,
            "tenants": tenants,
            "seconds": round(elapsed, 2),
            "requests": total,
            "statuses": statuses,
            "throughput_rps": round(accepted / elapsed, 1) if elapsed > 0 else 0,
            "p50_ms": pct(0.50),
            "p95_ms": pct(0.95),
            "p99_ms": pct(0.99),
            "refusal_rate": round(1 - accepted / total, 4) if total else None,
            "resources": resources,
            "recovery": recovery,
            "verification": verified,
        }
    finally:
        for inst in started:
            inst.close()


def _record_counts(backend: str, db_url: str | None, tenant_ids: list[str]) -> dict:
    if backend != "postgres":
        return {}
    import psycopg

    with psycopg.connect(db_url) as conn:
        rows = conn.execute("select tenant_id, count(*) from ledger_events where tenant_id = any(%s) group by tenant_id", (tenant_ids,)).fetchall()
    return {t: n for t, n in rows}


def verify(backend: str, db_url: str | None, tenant_ids: list[str], root: Path, started: list[Instance]) -> dict:
    if backend != "postgres":
        return {"checked": "file ledger chain via /verify", "ok": all(_file_verify(i) for i in started)}
    import hashlib

    import psycopg

    result = {}
    with psycopg.connect(db_url) as conn:
        for t in tenant_ids:
            rows = conn.execute("select seq, prev_hash, record_hash, event_json, event_id from ledger_events where tenant_id = %s order by seq", (t,)).fetchall()
            prev = "GENESIS"
            ok = True
            for i, (seq, prev_hash, rh, ej, _eid) in enumerate(rows, start=1):
                if seq != i or prev_hash != prev or rh != hashlib.sha256(f"{prev_hash}\n{ej}".encode()).hexdigest():
                    ok = False
                    break
                prev = rh
            ids = [r[4] for r in rows]
            result[t] = {"records": len(rows), "chain_ok": ok, "duplicate_event_ids": len(ids) - len(set(ids))}
    return result


def _file_verify(inst: Instance) -> bool:
    c = http.client.HTTPConnection("127.0.0.1", inst.port, timeout=30)
    key = next(iter(inst.keys))
    c.request("GET", "/verify", headers={"Authorization": f"Bearer {key}"})
    r = c.getresponse()
    return r.status == 200 and b'"ok":true' in r.read().replace(b" ", b"")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--binary", type=Path, required=True)
    ap.add_argument("--backend", choices=["postgres", "filesystem"], required=True)
    ap.add_argument("--instances", default="1")
    ap.add_argument("--clients", type=int, default=32)
    ap.add_argument("--seconds", type=float, default=10)
    ap.add_argument("--tenants", type=int, default=1)
    ap.add_argument("--kill-one", action="store_true", help="kill instance 0 at mid-run and measure recovery")
    ap.add_argument("--out-dir", type=Path, required=True)
    ap.add_argument("--result", type=Path, required=True)
    args = ap.parse_args()
    args.out_dir.mkdir(parents=True, exist_ok=True)
    db_url = os.environ.get("AIGOV_DATABASE_URL")
    if args.backend == "postgres" and not db_url:
        print("AIGOV_DATABASE_URL is required for --backend postgres", file=sys.stderr)
        return 1
    if args.backend == "postgres":
        import psycopg

        with psycopg.connect(db_url) as conn:
            conn.execute("select 1")
    results = []
    for n in [int(x) for x in args.instances.split(",")]:
        results.append(run_configuration(args.binary, args.backend, n, args.clients, args.seconds, args.tenants, db_url, args.out_dir, args.kill_one))
        print(json.dumps({k: results[-1][k] for k in ("backend", "instances", "throughput_rps", "p95_ms", "refusal_rate")}), flush=True)
    args.result.write_text(json.dumps({"host": os.uname().sysname + " " + os.uname().machine, "runs": results}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
