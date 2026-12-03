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

import os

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


def _pg_env() -> dict:
    """Environment for every PostgreSQL tool and server started here.

    The C locale is fixed on purpose: localised pg_controldata prints translated labels that the English
    parsers below cannot match, and on macOS a postmaster started with an unusable locale refuses to start
    ("postmaster became multithreaded during startup"). The server inherits this environment.
    """
    return {**os.environ, "LC_ALL": "C", "LANG": "C"}


def _pg_run(args, **kwargs):
    kwargs.setdefault("env", _pg_env())
    return subprocess.run(args, **kwargs)


def _controldata(data_dir: Path, pg_bin: Path) -> str:
    return _pg_run([str(pg_bin / "pg_controldata"), str(data_dir)], capture_output=True, text=True, check=True).stdout


def timeline_from_control(data_dir: Path, pg_bin: Path) -> int:
    """The timeline of a data directory, read offline with pg_controldata (the server must not be running)."""
    out = _controldata(data_dir, pg_bin)
    for line in out.splitlines():
        if line.startswith("Latest checkpoint's TimeLineID:"):
            return int(line.split(":", 1)[1].strip())
    raise RuntimeError(f"no timeline in pg_controldata output for {data_dir}")


def is_divergent(former_primary_dir: Path, promoted_timeline: int, pg_bin: Path) -> bool:
    """True when the former primary is on an older timeline than the promoted server. Such a data directory has writes the promoted
    server does not have, so it must be rebuilt before it can rejoin. It must never serve writes as it is."""
    return timeline_from_control(former_primary_dir, pg_bin) < promoted_timeline


# --- The executable procedure ----------------------------------------------------------------------------------------------------------

class ProcedureRefused(RuntimeError):
    """A step of the failover or rejoin procedure refused to continue. The system is left unwritable, not guessed at."""


def acknowledged_lsn(primary_url: str) -> int:
    """The primary's flushed WAL position: every commit it has acknowledged is at or below this position."""
    import psycopg

    with psycopg.connect(primary_url, autocommit=True) as c:
        lsn = c.execute("select pg_current_wal_flush_lsn()::text").fetchone()[0]
    hi, lo = lsn.split("/")
    return (int(hi, 16) << 32) + int(lo, 16)


def eligible_candidates(candidates: dict[str, str], acknowledged: int) -> dict[str, str]:
    """Candidates that have received every WAL position the primary acknowledged. A candidate that has not is never promoted, because
    promoting it would lose an acknowledged commit."""
    return {name: url for name, url in candidates.items() if received_lsn(url) >= acknowledged}


def fence_former(*, authority, former_node: str, former_fencer, revoke_former: callable, deadline: float = 30.0) -> None:
    """Fence the former primary (RecordFence). Order is fixed: the authority's holder is revoked, the former primary is physically stopped
    and the stop is confirmed (``FencingUnconfirmed`` otherwise), and only then is its fence recorded in the authority's per-node record.
    The record is never written for a node that the fencer has not confirmed stopped. The lease record is completed last, so a takeover is
    possible only after the former primary is stopped, recorded and its lease is gone."""
    revoke_former()  # application fencing: the former holder's authority is removed
    former_fencer.fence(former_node, deadline=deadline)  # infrastructure fencing: raises FencingUnconfirmed when the stop is not confirmed
    authority.record_node_fenced(former_node)
    authority.fence_current()  # the lease record completes now: the holder's node is recorded (FenceEnd)


def promote_candidate(*, pg_bin: Path, candidate_dir: Path, candidate_url: str, authority, candidate_node: str,
                      current_primaries: list[str], after_promote: callable | None = None) -> None:
    """Promote the candidate under the promotion gate (R-10). Inside the gate, every current primary other than the candidate must be
    recorded as fenced, or nothing is promoted (``PromotionRefused``). The gate is exclusive, so two promotions cannot both pass the check.
    On success the candidate's own record is cleared, since it is now a writable primary. Idempotent for a candidate that is already
    promoted: the gate is then not needed and the call returns."""
    import subprocess

    # The gate is taken even when the candidate is already a primary: the check of the other primaries is what makes the call safe, and
    # a re-run after an interrupted promotion must not skip it.
    others = [m for m in current_primaries if m != candidate_node]
    with authority.promotion_gate(candidate_node, others):
        if _in_recovery(candidate_url):
            _pg_run([str(pg_bin / "pg_ctl"), "promote", "-D", str(candidate_dir), "-w"], check=True, capture_output=True, timeout=120)
        if _in_recovery(candidate_url):
            raise ProcedureRefused("the candidate is still in recovery after promotion")
        authority.clear_node_fenced(candidate_node)
        promoted_timeline(candidate_url)  # records the new timeline in the control file before anything else runs
        if after_promote is not None:
            after_promote()


def fence_and_promote(*, pg_bin: Path, candidate_dir: Path, candidate_url: str, revoke_former: callable,
                      former_fencer, former_node: str, authority, candidate_node: str, current_primaries: list[str],
                      after_promote: callable | None = None, deadline: float = 30.0) -> None:
    """The promotion procedure: ``fence_former`` then ``promote_candidate``. The authority is not acquired here: the Core that will serve
    acquires it when it starts, so the authority is acquired once. Each step is idempotent, so an interrupted run is resumed by running the
    procedure again. ``current_primaries`` must list every node that is a writable primary right now (the topology's declaration; a node
    omitted from it is not checked, which is the residual assumption A-TOPOLOGY in the formal correspondence)."""
    fence_former(authority=authority, former_node=former_node, former_fencer=former_fencer, revoke_former=revoke_former,
                 deadline=deadline)
    promote_candidate(pg_bin=pg_bin, candidate_dir=candidate_dir, candidate_url=candidate_url, authority=authority,
                      candidate_node=candidate_node, current_primaries=current_primaries, after_promote=after_promote)


def attach_target_to_authority(*, authority, node: str, target, resource: str) -> int:
    """Step 3, after the serving Core has acquired the authority: read the current epoch from the quorum, check that it is held by this node,
    and advance the target to it. Until this runs, the target only accepts epochs at or above its own accepted epoch. Raises when the quorum
    cannot answer, or when the holder is another node."""
    current = authority.current()
    if current is None:
        raise ProcedureRefused("no authority is held; the serving Core must acquire it first")
    epoch, holder = current
    if holder != node:
        raise ProcedureRefused(f"the authority is held by {holder!r}, not by {node!r}")
    target.advance_epoch(resource, epoch)
    return epoch


def received_timeline(url: str) -> int | None:
    """The timeline a running standby is streaming. This is the live value; the control file lags until the standby checkpoints."""
    import psycopg

    with psycopg.connect(url, autocommit=True) as c:
        row = c.execute("select received_tli from pg_stat_wal_receiver where status = 'streaming'").fetchone()
    return row[0] if row else None


def promoted_timeline(url: str) -> int:
    """The timeline a promoted server is writing on. Promotion starts a new timeline at once, but the control file records it only at
    the end-of-recovery checkpoint. A checkpoint is forced, and the timeline is read from both the control data and the current WAL file,
    which must agree. Reading the control data alone returns the old timeline and would make a divergent former primary look current."""
    import psycopg

    with psycopg.connect(url, autocommit=True) as c:
        if c.execute("select pg_is_in_recovery()").fetchone()[0]:
            raise ProcedureRefused("the server is still in recovery; it has no timeline of its own yet")
        c.execute("checkpoint")
        control = c.execute("select timeline_id from pg_control_checkpoint()").fetchone()[0]
        wal_file = c.execute("select pg_walfile_name(pg_current_wal_lsn())").fetchone()[0]
    wal_tli = int(wal_file[:8], 16)
    if control != wal_tli:
        raise ProcedureRefused(f"timeline disagreement after checkpoint: control={control} wal={wal_tli}")
    return control


def _in_recovery(url: str) -> bool:
    import psycopg

    with psycopg.connect(url, autocommit=True) as c:
        return bool(c.execute("select pg_is_in_recovery()").fetchone()[0])


def _ensure_clean_shutdown(pg_bin: Path, data_dir: Path) -> None:
    """pg_rewind needs a cleanly shut down target. A crash-stopped former primary is first given its crash recovery on a random port, read-only
    by default, so no client can write while it replays. Then it is shut down cleanly."""
    import subprocess

    out = _controldata(data_dir, pg_bin)
    state = next((line.split(":", 1)[1].strip() for line in out.splitlines() if line.startswith("Database cluster state:")), "")
    if state == "shut down":
        return
    import socket

    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]  # an unused port: no client is expected on it
    probe.close()
    # Crash recovery only: a random port, and read-only by default, so nothing can write while the server replays its WAL.
    _pg_run([str(pg_bin / "pg_ctl"), "start", "-D", str(data_dir), "-l", str(data_dir.parent / "recovery.log"), "-w",
                    "-o", f"-c listen_addresses=127.0.0.1 -c port={port} -c default_transaction_read_only=on"],
                   check=True, capture_output=True, timeout=300)
    _pg_run([str(pg_bin / "pg_ctl"), "stop", "-D", str(data_dir), "-m", "fast", "-w"], check=True, capture_output=True, timeout=300)


def _postmaster_alive(data_dir: Path) -> bool:
    """True when the data directory's postmaster.pid names a live process."""
    pid_file = data_dir / "postmaster.pid"
    if not pid_file.exists():
        return False
    try:
        pid = int(pid_file.read_text().splitlines()[0])
    except (ValueError, IndexError, OSError):
        return True  # an unreadable pid file is treated as live: refuse rather than guess
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def rejoin_as_standby(*, pg_bin: Path, former_dir: Path, former_port: int, new_primary_url: str, new_primary_port: int,
                      promoted_timeline: int, authority, node: str, user: str = "dpvadmin") -> None:
    """Return the former primary as a standby of the promoted server.

    The former primary is rewound with pg_rewind when its timeline is older than the promoted server's (a divergent history). A rewind
    needs the former primary to have been initialised with wal_log_hints or checksums, and it must be stopped. If the rewind fails, this
    refuses and leaves the data directory unstarted: the former primary never serves writes again without a successful rebuild."""
    import subprocess

    # Refuse before anything is written. A live postmaster means the former primary was not fenced: writing standby.signal or the
    # replication settings into its data directory would make it a standby the next time it starts, which is a silent role change.
    if _postmaster_alive(former_dir):
        raise ProcedureRefused("the former primary is still running; it must be fenced and stopped before it can rejoin")
    if is_divergent(former_dir, promoted_timeline, pg_bin):
        _ensure_clean_shutdown(pg_bin, former_dir)
        source = f"host=127.0.0.1 port={new_primary_port} user={user} dbname=postgres"
        done = _pg_run([str(pg_bin / "pg_rewind"), "--target-pgdata", str(former_dir), "--source-server", source],
                              capture_output=True, text=True, timeout=600)
        if done.returncode != 0:
            raise ProcedureRefused(f"pg_rewind failed; the former primary stays stopped: {done.stderr.strip()[-400:]}")
    (former_dir / "standby.signal").touch()
    # pg_rewind copies the source's configuration, including its port. The former primary must listen on its own port and replicate from
    # the new primary. Settings appended last take precedence, so these lines are written after whatever was copied.
    with open(former_dir / "postgresql.auto.conf", "a") as f:
        f.write(f"port = '{former_port}'\n")
        f.write(f"primary_conninfo = 'host=127.0.0.1 port={new_primary_port} user={user} application_name=former_primary'\n")
    _pg_run([str(pg_bin / "pg_ctl"), "start", "-D", str(former_dir), "-l", str(former_dir.parent / "former.log"), "-w"],
                   check=True, capture_output=True, timeout=120)
    import time

    former_url = f"postgresql://{user}@127.0.0.1:{former_port}/postgres"
    deadline = time.time() + 60
    received = None
    while time.time() < deadline:
        try:
            import psycopg

            with psycopg.connect(former_url, autocommit=True) as c:
                if not c.execute("select pg_is_in_recovery()").fetchone()[0]:
                    raise ProcedureRefused("the rejoined former primary came up as a writable server")
                row = c.execute("select received_tli from pg_stat_wal_receiver where status = 'streaming'").fetchone()
                received = row[0] if row else None
        except ProcedureRefused:
            raise
        except Exception:
            received = None
        if received == promoted_timeline:
            authority.clear_node_fenced(node)  # the former primary is a standby again: its fence record no longer applies
            return
        time.sleep(0.5)
    raise ProcedureRefused(f"the rejoined former primary is not streaming the promoted timeline {promoted_timeline} (received {received})")
