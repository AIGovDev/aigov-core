#!/usr/bin/env python3
"""Check that a real PostgreSQL database enforces the keys and triggers the transaction model relies on.

Usage: AIGOV_TEST_PG_ADMIN_URL=postgresql://... python3 scripts/check_pg_schema_invariants.py [--migrations DIR] [--spec FILE]

Creates a disposable database, applies the migrations in filename order with psql (ON_ERROR_STOP), reads the
catalog, and drops the database. Exit 0 only if every required key and trigger exists. Without the admin URL the
script exits 2 (not run); a skipped check is never reported as passed.
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import subprocess
from pathlib import Path
from urllib.parse import urlparse, urlunparse

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_SPEC = ROOT / "formal" / "refinement" / "schema_invariants.json"


def psql(
    url: str, sql: str | None = None, file: Path | None = None, tuples: bool = False
) -> str:
    cmd = ["psql", url, "-v", "ON_ERROR_STOP=1", "-q"]
    if tuples:
        cmd += ["-t", "-A"]
    if file is not None:
        cmd += ["-f", str(file)]
    else:
        cmd += ["-c", sql or ""]
    res = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if res.returncode != 0:
        raise RuntimeError(f"psql failed: {res.stderr.strip()[:500]}")
    return res.stdout


def with_database(url: str, dbname: str) -> str:
    parts = urlparse(url)
    return urlunparse(parts._replace(path="/" + dbname))


def key_catalog(url: str, table: str) -> set[tuple[bool, tuple[str, ...]]]:
    sql = (
        "SELECT i.indisprimary, i.indisunique, string_agg(a.attname, ',' ORDER BY k.ord) "
        "FROM pg_index i JOIN pg_class t ON t.oid = i.indrelid "
        "JOIN LATERAL unnest(i.indkey) WITH ORDINALITY AS k(attnum, ord) ON true "
        "JOIN pg_attribute a ON a.attrelid = t.oid AND a.attnum = k.attnum "
        f"WHERE t.relname = '{table}' GROUP BY i.indexrelid, i.indisprimary, i.indisunique"
    )
    out = psql(url, sql, tuples=True)
    found: set[tuple[bool, tuple[str, ...]]] = set()
    for line in out.splitlines():
        if not line.strip():
            continue
        primary, unique, cols = line.split("|")
        if unique == "t":
            found.add((primary == "t", tuple(cols.split(","))))
    return found


def trigger_names(url: str, table: str) -> set[str]:
    out = psql(
        url,
        f"SELECT tgname FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid WHERE c.relname = '{table}' AND NOT t.tgisinternal",
        tuples=True,
    )
    return {line.strip() for line in out.splitlines() if line.strip()}


def check(admin_url: str, migrations: Path, spec: dict) -> list[str]:
    dbname = "refinement_" + secrets.token_hex(6)
    psql(admin_url, f"CREATE DATABASE {dbname}")
    url = with_database(admin_url, dbname)
    errors: list[str] = []
    try:
        for f in sorted(migrations.glob("*.sql")):
            psql(url, file=f)
        for key in spec["keys"]:
            found = key_catalog(url, key["table"])
            want = (key["primary"], tuple(key["columns"]))
            if key["primary"]:
                ok = want in found
            else:
                ok = (True, tuple(key["columns"])) in found or want in found
            if not ok:
                errors.append(
                    f"missing {'PRIMARY KEY' if key['primary'] else 'UNIQUE'} on {key['table']}({', '.join(key['columns'])}): {key['why']}"
                )
        for trig in spec["triggers"]:
            if trig["name"] not in trigger_names(url, trig["table"]):
                errors.append(
                    f"missing trigger {trig['name']} on {trig['table']}: {trig['why']}"
                )
    finally:
        psql(admin_url, f"DROP DATABASE IF EXISTS {dbname} WITH (FORCE)")
    return errors


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--migrations", type=Path, default=ROOT / "rust" / "migrations")
    ap.add_argument("--spec", type=Path, default=DEFAULT_SPEC)
    args = ap.parse_args()
    admin = os.environ.get("AIGOV_TEST_PG_ADMIN_URL")
    if not admin:
        print("schema invariant check NOT RUN: AIGOV_TEST_PG_ADMIN_URL is not set")
        return 2
    spec = json.loads(args.spec.read_text(encoding="utf-8"))
    try:
        errors = check(admin, args.migrations, spec)
    except RuntimeError as exc:
        print(f"schema invariant check FAILED: {exc}")
        return 1
    if errors:
        print("schema invariant check FAILED:")
        for e in errors:
            print("  -", e)
        return 1
    print(
        f"schema invariant check passed: {len(spec['keys'])} keys, {len(spec['triggers'])} triggers, migrations {args.migrations.name}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
