"""Failover helpers for the PostgreSQL ledger: promotion candidate selection, and divergent timeline detection.

Promotion procedure (reference; see docs/operations/failover-procedure.md):
1. Fence the old primary: revoke its fencing lease (fencing_authority.Authority.release). Only then may a candidate acquire the authority.
2. Select the promotion candidate with ``select_promotion_candidate``. It is the synchronous standby that has received the most WAL. A tie
   refuses: an ambiguous choice is not made silently.
3. Promote the candidate, and clear the stale synchronous setting (the Core then refuses issuance in sync mode until a standby is attached).
4. Start the Core on the promoted server with fencing enabled, so it acquires the authority at a new epoch.
5. Rejoin the former primary only after ``is_divergent`` shows it is on an older timeline, and then only by a rebuild, never by serving writes.
"""

from __future__ import annotations

import subprocess
from pathlib import Path


class AmbiguousCandidate(RuntimeError):
    """Two or more candidates tie on received WAL. Promotion is refused."""


def received_lsn(url: str) -> int:
    import psycopg

    with psycopg.connect(url, autocommit=True) as c:
        in_recovery = c.execute("select pg_is_in_recovery()").fetchone()[0]
        if not in_recovery:
            raise RuntimeError(f"{url} is not a standby; it cannot be a promotion candidate")
        lsn = c.execute("select coalesce(pg_last_wal_receive_lsn(), pg_last_wal_replay_lsn())::text").fetchone()[0]
    hi, lo = lsn.split("/")
    return (int(hi, 16) << 32) + int(lo, 16)


def select_promotion_candidate(candidates: dict[str, str]) -> str:
    """Return the name of the candidate with the greatest received WAL position. Refuses on a tie or an unreadable candidate."""
    if not candidates:
        raise RuntimeError("no promotion candidates")
    positions = {name: received_lsn(url) for name, url in candidates.items()}
    best = max(positions.values())
    leaders = [name for name, pos in positions.items() if pos == best]
    if len(leaders) != 1:
        raise AmbiguousCandidate(f"candidates {sorted(leaders)} tie at WAL position {best}; choose explicitly")
    return leaders[0]


def timeline_from_control(data_dir: Path, pg_bin: Path) -> int:
    """The timeline of a data directory, read offline with pg_controldata (the server must not be running)."""
    out = subprocess.run([str(pg_bin / "pg_controldata"), str(data_dir)], capture_output=True, text=True, check=True).stdout
    for line in out.splitlines():
        if line.startswith("Latest checkpoint's TimeLineID:"):
            return int(line.split(":", 1)[1].strip())
    raise RuntimeError(f"no timeline in pg_controldata output for {data_dir}")


def is_divergent(former_primary_dir: Path, promoted_timeline: int, pg_bin: Path) -> bool:
    """True when the former primary is on an older timeline than the promoted server. Such a data directory has writes the promoted
    server does not have, so it must be rebuilt before it can rejoin. It must never serve writes as it is."""
    return timeline_from_control(former_primary_dir, pg_bin) < promoted_timeline
