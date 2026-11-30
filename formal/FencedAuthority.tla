------------------------------ MODULE FencedAuthority ------------------------------
(* Companion to ApprovalLedger.tla (PR #537). Models the authority, fencing, promotion and rejoin protocol of PR #553.

   Authority: the leader key. Acquire takes a new epoch, and only when no holder exists.
   Physical: each node is a primary or a standby. A primary writes only if it is not fenced. Fence stops a node physically.
   Promotion: a standby becomes primary. The procedure requires every other primary to be fenced first.
   Target: applies a mutation only for an epoch at or above the accepted epoch, and never twice for the same authorization.

   RequireFence = TRUE is the implemented procedure. RequireFence = FALSE removes the fence precondition from promotion and acquisition;
   the negative configuration must then violate AtMostOneWritablePrimary. *)
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS Nodes, Ids, MaxEpoch, RequireFence

VARIABLES authEpoch, holder, nodeEpoch, isPrimary, fenced, accepted, applied, log, issued

vars == <<authEpoch, holder, nodeEpoch, isPrimary, fenced, accepted, applied, log, issued>>

Writable(n) == isPrimary[n] /\ ~fenced[n]

Init ==
    /\ authEpoch = 0
    /\ holder = "none"
    /\ nodeEpoch = [n \in Nodes |-> 0]
    /\ isPrimary = [n \in Nodes |-> n = CHOOSE m \in Nodes : TRUE]
    /\ fenced = [n \in Nodes |-> FALSE]
    /\ accepted = 0
    /\ applied = {}
    /\ log = <<>>
    /\ issued = {}

(* The procedure fences every former holder's node before a new authority is taken. *)
OldHolderFenced == \A m \in Nodes : (authEpoch > 0 /\ nodeEpoch[m] = authEpoch) => fenced[m]

Acquire(n) ==
    /\ holder = "none"
    /\ authEpoch < MaxEpoch
    /\ Writable(n)
    /\ (RequireFence => OldHolderFenced)
    /\ authEpoch' = authEpoch + 1
    /\ holder' = n
    /\ nodeEpoch' = [nodeEpoch EXCEPT ![n] = authEpoch + 1]
    /\ UNCHANGED <<isPrimary, fenced, accepted, applied, log, issued>>

Revoke ==
    /\ holder /= "none"
    /\ holder' = "none"
    /\ UNCHANGED <<authEpoch, nodeEpoch, isPrimary, fenced, accepted, applied, log, issued>>

Fence(n) ==
    /\ ~fenced[n]
    /\ fenced' = [fenced EXCEPT ![n] = TRUE]
    /\ UNCHANGED <<authEpoch, holder, nodeEpoch, isPrimary, accepted, applied, log, issued>>

Promote(n) ==
    /\ ~isPrimary[n]
    /\ (RequireFence => \A m \in Nodes : isPrimary[m] => fenced[m])
    /\ isPrimary' = [isPrimary EXCEPT ![n] = TRUE]
    /\ UNCHANGED <<authEpoch, holder, nodeEpoch, fenced, accepted, applied, log, issued>>

(* A former primary rejoins as a standby only after it is fenced and another node is writable. *)
Rejoin(n) ==
    /\ isPrimary[n] /\ fenced[n]
    /\ \E k \in Nodes : k /= n /\ Writable(k)
    /\ isPrimary' = [isPrimary EXCEPT ![n] = FALSE]
    /\ fenced' = [fenced EXCEPT ![n] = FALSE]
    /\ UNCHANGED <<authEpoch, holder, nodeEpoch, accepted, applied, log, issued>>

Issue(n, id) ==
    /\ holder = n
    /\ Writable(n)
    /\ nodeEpoch[n] = authEpoch
    /\ \A r \in issued : r[1] /= id
    /\ issued' = issued \cup {<<id, authEpoch>>}
    /\ UNCHANGED <<authEpoch, holder, nodeEpoch, isPrimary, fenced, accepted, applied, log>>

(* The target: a mutation is applied only for an authorization that was issued, at an epoch not below the accepted epoch, once. *)
Apply(id, e) ==
    /\ <<id, e>> \in issued
    /\ id \notin applied
    /\ e >= accepted
    /\ applied' = applied \cup {id}
    /\ accepted' = e
    /\ log' = Append(log, e)
    /\ UNCHANGED <<authEpoch, holder, nodeEpoch, isPrimary, fenced, issued>>

Advance(e) ==
    /\ e = authEpoch
    /\ e > accepted
    /\ accepted' = e
    /\ UNCHANGED <<authEpoch, holder, nodeEpoch, isPrimary, fenced, applied, log, issued>>

Next ==
    \/ \E n \in Nodes : Acquire(n) \/ Promote(n) \/ Fence(n) \/ Rejoin(n)
    \/ \E n \in Nodes, id \in Ids : Issue(n, id)
    \/ \E id \in Ids, e \in 1..MaxEpoch : Apply(id, e)
    \/ \E e \in 1..MaxEpoch : Advance(e)
    \/ Revoke

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ authEpoch \in 0..MaxEpoch
    /\ accepted \in 0..MaxEpoch
    /\ issued \subseteq (Ids \X (1..MaxEpoch))

(* At most one node is a writable primary at any time. This is the physical safety property the fence exists for. *)
AtMostOneWritablePrimary == Cardinality({n \in Nodes : Writable(n)}) <= 1

(* A mutation is never applied for an epoch below one already applied. *)
MonotoneApply == \A i, j \in 1..Len(log) : i < j => log[i] <= log[j]

(* An authorization exists only for the current epoch or an earlier one. *)
IssuedNotFromTheFuture == \A r \in issued : r[2] <= authEpoch

=============================================================================
