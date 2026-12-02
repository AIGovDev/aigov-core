------------------------------ MODULE FencedAuthority ------------------------------
(* Companion to ApprovalLedger.tla (PR #537). Models the authority, fencing, promotion and rejoin protocol of PR #553.

   Authority: the leader key. Acquire takes a new epoch, and only when no holder exists.
   Fence record (R-10, mechanical): the authority keeps a record gen, with state fenced, held or fencing and the node it refers to
   (genNode). Acquire requires gen = fenced and moves the record to held. Revoking a lease does not change the record, so a revoked
   holder alone never allows a takeover. FenceBegin marks the record fencing; FenceEnd sets it fenced only when the lease is gone AND
   the recorded node is physically fenced (fenced[genNode]). A takeover therefore implies that the last holder was physically fenced,
   by the record, not by an operator's procedure. The record cannot prove that nodes other than the last holder are fenced.
   Physical: each node is a primary or a standby. A primary writes only if it is not fenced. Fence stops a node physically.
   Promotion: a standby becomes primary. RequirePromoteFence = TRUE keeps the procedural precondition that every primary is fenced
   first. It is still procedural: the record covers the last holder, and promotion is not a record transition.
   Target: applies a mutation only for an epoch at or above the accepted epoch, and never twice for the same authorization.

   Configurations (formal/FencedAuthority*.cfg):
   - FencedAuthority.cfg: RequireFence = TRUE, RequirePromoteFence = TRUE. The implemented procedure. Must satisfy the invariants.
   - FencedAuthority-mechanical.cfg: RequirePromoteFence = FALSE. Must violate AtMostOneWritablePrimary: the record alone does not
     protect a primary that never held the authority. This is why promotion keeps its procedural guard.
   - FencedAuthority-negative.cfg: both FALSE. Must violate AtMostOneWritablePrimary. *)
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS Nodes, Ids, MaxEpoch, RequireFence, RequirePromoteFence

VARIABLES authEpoch, holder, nodeEpoch, isPrimary, fenced, accepted, applied, log, issued, gen, genNode

vars == <<authEpoch, holder, nodeEpoch, isPrimary, fenced, accepted, applied, log, issued, gen, genNode>>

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
    /\ gen = "fenced"
    /\ genNode = CHOOSE m \in Nodes : TRUE

(* The fence record. Acquire needs it fenced: no takeover while the previous holder's lease or node may still be live. *)
Acquire(n) ==
    /\ holder = "none"
    /\ authEpoch < MaxEpoch
    /\ Writable(n)
    /\ (RequireFence => gen = "fenced")
    /\ authEpoch' = authEpoch + 1
    /\ holder' = n
    /\ nodeEpoch' = [nodeEpoch EXCEPT ![n] = authEpoch + 1]
    /\ gen' = "held"
    /\ genNode' = n
    /\ UNCHANGED <<isPrimary, fenced, accepted, applied, log, issued>>

Revoke ==
    /\ holder /= "none"
    /\ holder' = "none"
    /\ UNCHANGED <<authEpoch, nodeEpoch, isPrimary, fenced, accepted, applied, log, issued, gen, genNode>>

(* Recording a fence: begin (the record is no longer held), then end only after the lease is gone and the node is physically fenced. *)
FenceBegin ==
    /\ gen = "held"
    /\ gen' = "fencing"
    /\ UNCHANGED <<authEpoch, holder, nodeEpoch, isPrimary, fenced, accepted, applied, log, issued, genNode>>

FenceEnd ==
    /\ gen = "fencing"
    /\ holder = "none"
    /\ fenced[genNode]
    /\ gen' = "fenced"
    /\ UNCHANGED <<authEpoch, holder, nodeEpoch, isPrimary, fenced, accepted, applied, log, issued, genNode>>

Fence(n) ==
    /\ ~fenced[n]
    /\ fenced' = [fenced EXCEPT ![n] = TRUE]
    /\ UNCHANGED <<authEpoch, holder, nodeEpoch, isPrimary, accepted, applied, log, issued, gen, genNode>>

Promote(n) ==
    /\ ~isPrimary[n]
    /\ (RequirePromoteFence => \A m \in Nodes : isPrimary[m] => fenced[m])
    /\ isPrimary' = [isPrimary EXCEPT ![n] = TRUE]
    /\ UNCHANGED <<authEpoch, holder, nodeEpoch, fenced, accepted, applied, log, issued, gen, genNode>>

(* A former primary rejoins as a standby only after it is fenced and another node is writable. *)
Rejoin(n) ==
    /\ isPrimary[n] /\ fenced[n]
    /\ \E k \in Nodes : k /= n /\ Writable(k)
    /\ isPrimary' = [isPrimary EXCEPT ![n] = FALSE]
    /\ fenced' = [fenced EXCEPT ![n] = FALSE]
    /\ UNCHANGED <<authEpoch, holder, nodeEpoch, accepted, applied, log, issued, gen, genNode>>

Issue(n, id) ==
    /\ holder = n
    /\ Writable(n)
    /\ nodeEpoch[n] = authEpoch
    /\ \A r \in issued : r[1] /= id
    /\ issued' = issued \cup {<<id, authEpoch>>}
    /\ UNCHANGED <<authEpoch, holder, nodeEpoch, isPrimary, fenced, accepted, applied, log, gen, genNode>>

(* The target: a mutation is applied only for an authorization that was issued, at an epoch not below the accepted epoch, once. *)
Apply(id, e) ==
    /\ <<id, e>> \in issued
    /\ id \notin applied
    /\ e >= accepted
    /\ applied' = applied \cup {id}
    /\ accepted' = e
    /\ log' = Append(log, e)
    /\ UNCHANGED <<authEpoch, holder, nodeEpoch, isPrimary, fenced, issued, gen, genNode>>

Advance(e) ==
    /\ e = authEpoch
    /\ e > accepted
    /\ accepted' = e
    /\ UNCHANGED <<authEpoch, holder, nodeEpoch, isPrimary, fenced, applied, log, issued, gen, genNode>>

Next ==
    \/ \E n \in Nodes : Acquire(n) \/ Promote(n) \/ Fence(n) \/ Rejoin(n)
    \/ FenceBegin \/ FenceEnd
    \/ \E n \in Nodes, id \in Ids : Issue(n, id)
    \/ \E id \in Ids, e \in 1..MaxEpoch : Apply(id, e)
    \/ \E e \in 1..MaxEpoch : Advance(e)
    \/ Revoke

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ authEpoch \in 0..MaxEpoch
    /\ accepted \in 0..MaxEpoch
    /\ issued \subseteq (Ids \X (1..MaxEpoch))
    /\ gen \in {"fenced", "held", "fencing"}
    /\ genNode \in Nodes

(* At most one node is a writable primary at any time. This is the physical safety property the fence exists for. *)
AtMostOneWritablePrimary == Cardinality({n \in Nodes : Writable(n)}) <= 1

(* A mutation is never applied for an epoch below one already applied. *)
MonotoneApply == \A i, j \in 1..Len(log) : i < j => log[i] <= log[j]

(* An authorization exists only for the current epoch or an earlier one. *)
IssuedNotFromTheFuture == \A r \in issued : r[2] <= authEpoch

=============================================================================
