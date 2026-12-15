#!/usr/bin/env python3
"""Benchmark of N independent Core instances against one PostgreSQL database, compared with one filesystem-ledger Core.

For each configuration:
- starts N Core processes (separate ledger directories; in database mode they share only the database);
- runs the load from several client processes (threads inside one process share the interpreter lock, so one process cannot load
  several fast servers), spreading requests round-robin across the instances, each request an ai_discovery_reported event with a
  unique event id;
- measures throughput and p50/p95/p99 latency of accepted requests, status counts and refusal rate, CPU seconds and RSS per Core
  instance, CPU seconds of the client processes, and recovery: with --kill-one, instance 0 is killed at mid-run, and recovery is the
  time from the kill to the first success on any surviving instance;
- verifies afterwards, in database mode: the chain of each tenant recomputed from the rows, no duplicate event ids, and records
  added in the run equal the accepted responses.

Single tenant: every write waits for the tenant's head lock (the contention case). Several tenants: writes for different tenants
proceed in parallel.

Measured on this host, with the load generator and every Core on the same machine: the numbers are for this host and this generator.

Usage:
  AIGOV_DATABASE_URL=postgresql://... python3 scripts/multihost_benchmark.py --binary rust/target/release/aigov_audit \
      --backend postgres --instances 1,2,4,8 --clients 32 --seconds 10 --tenants 1 --out-dir <dir> --result <file.json>
"""

from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import os
import resource
import socket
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
        self.index = index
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
        deadline = time.time() + 90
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
        """CPU seconds and RSS (MB) of this process. ps prints CPU time as [[HH:]MM:]SS[.ss] on macOS and Linux."""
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


def worker(args: argparse.Namespace) -> None:
    """One client process: several threads, each with persistent connections, round-robin over the instances."""
    ports = [int(p) for p in args.ports.split(",")]
    tenants = args.tenants_list.split(",")
    stop_at = time.time() + args.seconds
    statuses: dict[str, int] = {}
    latencies: list[float] = []
    successes_after_kill: list[float] = []
    lock = threading.Lock()

    def client(cid: int) -> None:
        conns: dict[int, http.client.HTTPConnection] = {}
        i = 0
        while time.time() < stop_at:
            port = ports[(cid + i) % len(ports)]
            tenant = tenants[(cid + i) % len(tenants)]
            body = event(tenant, i)
            t0 = time.perf_counter()
            status = "conn_error"
            try:
                c = conns.get(port)
                if c is None:
                    c = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
                    conns[port] = c
                c.request("POST", "/evidence", body, {"Authorization": f"Bearer {KEY_PREFIX}-{tenant}", "Content-Type": "application/json"})
                r = c.getresponse()
                r.read()
                status = str(r.status)
            except OSError:
                conns.pop(port, None)
            done = time.time()
            dt = (time.perf_counter() - t0) * 1000
            with lock:
                statuses[status] = statuses.get(status, 0) + 1
                if status == "200":
                    latencies.append(dt)
                    if args.kill_at and done > args.kill_at:
                        successes_after_kill.append(done)
            i += 1

    threads = [threading.Thread(target=client, args=(k,)) for k in range(args.clients)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    out = {"statuses": statuses, "latencies_ms": latencies, "first_success_after_kill": min(successes_after_kill) if successes_after_kill else None}
    Path(args.out).write_text(json.dumps(out))


def run_configuration(binary: Path, backend: str, instances: int, clients: int, client_processes: int, seconds: float, tenants: int,
                      db_url: str | None, out: Path, kill_one: bool) -> dict:
    root = Path(tempfile.mkdtemp(prefix=f"bench-{backend}-{instances}-", dir=out))
    tenant_ids = [f"t{k}" for k in range(tenants)]
    started: list[Instance] = []
    try:
        for n in range(instances):
            started.append(Instance(binary, root, n, tenant_ids, backend, db_url, migrate=(n == 0)))
        records_before = _record_counts(backend, db_url, tenant_ids)
        ports = ",".join(str(i.port) for i in started)
        per_process = max(1, clients // client_processes)
        kill_at = time.time() + seconds / 2 if kill_one and instances > 1 else None
        cpu_before = resource.getrusage(resource.RUSAGE_CHILDREN)
        workers = []
        for k in range(client_processes):
            outfile = root / f"client-{k}.json"
            cmd = [sys.executable, __file__, "--worker", "--ports", ports, "--tenants-list", ",".join(tenant_ids),
                   "--clients", str(per_process), "--seconds", str(seconds), "--out", str(outfile)]
            if kill_at:
                cmd += ["--kill-at", str(kill_at)]
            workers.append((subprocess.Popen(cmd), outfile))
        killed_at = None
        if kill_at:
            time.sleep(max(0.0, kill_at - time.time()))
            killed_at = time.time()
            started[0].proc.kill()
        t_start = time.time()
        for p, _ in workers:
            p.wait()
        elapsed = seconds
        cpu_after = resource.getrusage(resource.RUSAGE_CHILDREN)
        client_cpu = (cpu_after.ru_utime + cpu_after.ru_stime) - (cpu_before.ru_utime + cpu_before.ru_stime)

        statuses: dict[str, int] = {}
        latencies: list[float] = []
        first_after: list[float] = []
        for _, outfile in workers:
            data = json.loads(outfile.read_text())
            for k, v in data["statuses"].items():
                statuses[k] = statuses.get(k, 0) + v
            latencies.extend(data["latencies_ms"])
            if data["first_success_after_kill"] is not None:
                first_after.append(data["first_success_after_kill"])
        recovery = {}
        if killed_at and first_after:
            recovery["seconds_from_kill_to_next_success"] = round(min(first_after) - killed_at, 3)

        resources = []
        for inst in started:
            cpu, rss = inst.cpu_and_rss()
            resources.append({"instance": inst.index, "cpu_seconds": round(cpu, 2), "rss_mb": round(rss, 1), "killed": bool(killed_at and inst.index == 0)})

        accepted = statuses.get("200", 0)
        total = sum(statuses.values())
        lat = sorted(latencies)

        def pct(p: float):
            return round(lat[min(len(lat) - 1, int(p * len(lat)))], 2) if lat else None

        verified = verify(backend, db_url, tenant_ids, started)
        if backend == "postgres":
            added = sum(v for v in _record_counts(backend, db_url, tenant_ids).values()) - sum(records_before.values())
            verified["records_added_this_run"] = added
            verified["accepted_responses"] = accepted
            verified["matches_accepted"] = added == accepted
        return {
            "backend": backend,
            "instances": instances,
            "clients": per_process * client_processes,
            "client_processes": client_processes,
            "tenants": tenants,
            "seconds": elapsed,
            "requests": total,
            "statuses": statuses,
            "throughput_rps": round(accepted / elapsed, 1),
            "p50_ms": pct(0.50),
            "p95_ms": pct(0.95),
            "p99_ms": pct(0.99),
            "refusal_rate": round(1 - accepted / total, 4) if total else None,
            "core_resources": resources,
            "client_cpu_seconds": round(client_cpu, 2),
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


def verify(backend: str, db_url: str | None, tenant_ids: list[str], started: list[Instance]) -> dict:
    if backend != "postgres":
        return {"checked": "file ledger chain via /verify", "ok": all(_file_verify(i) for i in started)}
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
    c.request("GET", "/verify", headers={"Authorization": f"Bearer {next(iter(inst.keys))}"})
    r = c.getresponse()
    return r.status == 200 and b'"ok":true' in r.read().replace(b" ", b"")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--worker", action="store_true", help=argparse.SUPPRESS)
    ap.add_argument("--ports", help=argparse.SUPPRESS)
    ap.add_argument("--tenants-list", help=argparse.SUPPRESS)
    ap.add_argument("--kill-at", type=float, default=None, help=argparse.SUPPRESS)
    ap.add_argument("--out", help=argparse.SUPPRESS)
    ap.add_argument("--binary", type=Path)
    ap.add_argument("--backend", choices=["postgres", "filesystem"])
    ap.add_argument("--instances", default="1")
    ap.add_argument("--clients", type=int, default=32)
    ap.add_argument("--client-processes", type=int, default=4)
    ap.add_argument("--seconds", type=float, default=10)
    ap.add_argument("--tenants", type=int, default=1)
    ap.add_argument("--kill-one", action="store_true", help="kill instance 0 at mid-run and measure recovery")
    ap.add_argument("--out-dir", type=Path)
    ap.add_argument("--result", type=Path)
    args = ap.parse_args()
    if args.worker:
        args.seconds = float(args.seconds)
        args.clients = int(args.clients)
        args.kill_at = args.kill_at
        worker(args)
        return 0
    args.out_dir.mkdir(parents=True, exist_ok=True)
    db_url = os.environ.get("AIGOV_DATABASE_URL")
    if args.backend == "postgres" and not db_url:
        print("AIGOV_DATABASE_URL is required for --backend postgres", file=sys.stderr)
        return 1
    results = []
    for n in [int(x) for x in args.instances.split(",")]:
        results.append(run_configuration(args.binary, args.backend, n, args.clients, args.client_processes, args.seconds, args.tenants, db_url, args.out_dir, args.kill_one))
        print(json.dumps({k: results[-1][k] for k in ("backend", "instances", "throughput_rps", "p95_ms", "refusal_rate")}), flush=True)
    args.result.write_text(json.dumps({"host": os.uname().sysname + " " + os.uname().machine, "runs": results}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
