------------------------------ MODULE WalAck ------------------------------
(* The acknowledgement barrier of a consequential write (H01-H03 in the checklist).
   A commit writes one WAL position on the primary and waits for the synchronous standby to flush that position before the client is
   answered. The client is answered "acknowledged" only after the standby flushed it. If the standby does not flush before the barrier's
   timeout, the client is refused. A standby that is frozen flushes nothing.

   The implementation's barrier (rust/src/pg_ledger.rs confirm_standby_flush) is the Release guard. NoAckWithoutFlush is the property it
   exists for. The mutant that removes the flush condition from Release must violate it. *)
EXTENDS Naturals

CONSTANTS MaxLsn

VARIABLES primaryLsn, standbyFlush, standbyUp, commitLsn, released, refused

vars == <<primaryLsn, standbyFlush, standbyUp, commitLsn, released, refused>>

Init ==
    /\ primaryLsn = 0
    /\ standbyFlush = 0
    /\ standbyUp = TRUE
    /\ commitLsn = 0
    /\ released = FALSE
    /\ refused = FALSE

(* One commit at a time: the write writes its WAL position and records it as the position to acknowledge. *)
Commit ==
    /\ commitLsn = 0
    /\ primaryLsn < MaxLsn
    /\ primaryLsn' = primaryLsn + 1
    /\ commitLsn' = primaryLsn + 1
    /\ UNCHANGED <<standbyFlush, standbyUp, released, refused>>

StandbyFlush ==
    /\ standbyUp
    /\ standbyFlush < primaryLsn
    /\ standbyFlush' = standbyFlush + 1
    /\ UNCHANGED <<primaryLsn, standbyUp, commitLsn, released, refused>>

Freeze ==
    /\ standbyUp
    /\ standbyUp' = FALSE
    /\ UNCHANGED <<primaryLsn, standbyFlush, commitLsn, released, refused>>

Resume ==
    /\ ~standbyUp
    /\ standbyUp' = TRUE
    /\ UNCHANGED <<primaryLsn, standbyFlush, commitLsn, released, refused>>

(* The client is answered "acknowledged" only when the standby has flushed the commit position. *)
Release ==
    /\ commitLsn > 0
    /\ ~released
    /\ ~refused
    /\ standbyFlush >= commitLsn
    /\ released' = TRUE
    /\ UNCHANGED <<primaryLsn, standbyFlush, standbyUp, commitLsn, refused>>

(* The barrier's timeout: the client is refused. Nothing is acknowledged. *)
Timeout ==
    /\ commitLsn > 0
    /\ ~released
    /\ ~refused
    /\ refused' = TRUE
    /\ UNCHANGED <<primaryLsn, standbyFlush, standbyUp, commitLsn, released>>

Next == Commit \/ StandbyFlush \/ Freeze \/ Resume \/ Release \/ Timeout

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ primaryLsn \in 0..MaxLsn
    /\ standbyFlush \in 0..MaxLsn
    /\ commitLsn \in 0..MaxLsn

NoAckWithoutFlush == released => standbyFlush >= commitLsn

NotBoth == ~(released /\ refused)

=============================================================================
