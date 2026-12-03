---- MODULE ApprovalLedger ----
EXTENDS Naturals, FiniteSets

CONSTANTS
  Nodes, Tenants, Approvals, RequestIds, Bindings, PolicyRevisions, Keys,
  MaxEpoch, NoLeader

VARIABLES
  leader, epoch, policyRevision, activeKey, revokedKeys, revokedApprovals,
  consumed, issued, ledger, authorizations

vars == <<leader, epoch, policyRevision, activeKey, revokedKeys,
         revokedApprovals, consumed, issued, ledger, authorizations>>

RecordTypes ==
  [request : RequestIds,
   tenant : Tenants,
   approval : Approvals,
   binding : Bindings,
   policy : PolicyRevisions,
   key : Keys,
   node : Nodes,
   epoch : 1..MaxEpoch]

Init ==
  /\ leader = NoLeader
  /\ epoch = 0
  /\ policyRevision \in PolicyRevisions
  /\ activeKey \in Keys
  /\ revokedKeys = {}
  /\ revokedApprovals = {}
  /\ consumed = {}
  /\ issued = {}
  /\ ledger = {}
  /\ authorizations = {}

Acquire(n) ==
  /\ leader = NoLeader
  /\ epoch < MaxEpoch
  /\ leader' = n
  /\ epoch' = epoch + 1
  /\ UNCHANGED <<policyRevision, activeKey, revokedKeys, revokedApprovals,
                  consumed, issued, ledger, authorizations>>

TransferAuthority(n) ==
  /\ leader \in Nodes
  /\ n \in Nodes
  /\ n # leader
  /\ epoch < MaxEpoch
  /\ leader' = n
  /\ epoch' = epoch + 1
  /\ UNCHANGED <<policyRevision, activeKey, revokedKeys, revokedApprovals,
                  consumed, issued, ledger, authorizations>>

LoseAuthority ==
  /\ leader \in Nodes
  /\ leader' = NoLeader
  /\ UNCHANGED <<epoch, policyRevision, activeKey, revokedKeys,
                  revokedApprovals, consumed, issued, ledger, authorizations>>

ActivatePolicy(p) ==
  /\ p \in PolicyRevisions
  /\ p # policyRevision
  \* A policy takes effect only when a Core starts, and a Core starts by acquiring the authority (Acquire increments the epoch).
  \* So activation is possible only while no node holds the authority: the holder is stopped (LoseAuthority), then the next
  \* Acquire runs under the new revision. Before this guard was added the model allowed a live holder to change policy without
  \* a new epoch, which the implementation cannot do (R-9).
  /\ leader = NoLeader
  /\ policyRevision' = p
  /\ UNCHANGED <<leader, epoch, activeKey, revokedKeys, revokedApprovals,
                  consumed, issued, ledger, authorizations>>

RotateKey(k) ==
  /\ k \in Keys
  /\ k # activeKey
  /\ k \notin revokedKeys
  /\ activeKey' = k
  /\ UNCHANGED <<leader, epoch, policyRevision, revokedKeys,
                  revokedApprovals, consumed, issued, ledger, authorizations>>

RevokeKey(k) ==
  /\ k \in Keys
  /\ k \notin revokedKeys
  /\ revokedKeys' = revokedKeys \cup {k}
  /\ UNCHANGED <<leader, epoch, policyRevision, activeKey, revokedApprovals,
                  consumed, issued, ledger, authorizations>>

RevokeApproval(a) ==
  /\ a \in Approvals
  /\ a \notin revokedApprovals
  /\ revokedApprovals' = revokedApprovals \cup {a}
  /\ UNCHANGED <<leader, epoch, policyRevision, activeKey, revokedKeys,
                  consumed, issued, ledger, authorizations>>

Authorize(n, t, r, a, b) ==
  /\ leader = n
  /\ n \in Nodes
  /\ t \in Tenants
  /\ a \in Approvals
  /\ b \in Bindings
  /\ r \in RequestIds
  /\ r \notin issued
  /\ a \notin consumed
  /\ a \notin revokedApprovals
  /\ activeKey \notin revokedKeys
  /\ consumed' = consumed \cup {a}
  /\ issued' = issued \cup {r}
  /\ LET rec == [request |-> r, tenant |-> t, approval |-> a, binding |-> b,
                 policy |-> policyRevision, key |-> activeKey, node |-> n, epoch |-> epoch]
     IN /\ ledger' = ledger \cup {rec}
        /\ authorizations' = authorizations \cup {rec}
  /\ UNCHANGED <<leader, epoch, policyRevision, activeKey, revokedKeys,
                  revokedApprovals>>

RetrySame(n, t, r, a, b) ==
  /\ leader = n
  /\ r \in issued
  \* A duplicate is answered only while the authority is the one that issued the record. After a takeover the Core refuses
  \* the retry (the authority has moved on, HTTP 409), so the model's retry requires the record's epoch to be the current one.
  /\ \E rec \in authorizations :
       /\ rec.request = r
       /\ rec.tenant = t
       /\ rec.approval = a
       /\ rec.binding = b
       /\ rec.epoch = epoch
       /\ a \notin revokedApprovals
  /\ UNCHANGED vars

RejectDifferentRetry(r, b) ==
  /\ r \in issued
  /\ \E rec \in authorizations : rec.request = r /\ rec.binding # b
  /\ UNCHANGED vars

Next ==
  \/ \E n \in Nodes : Acquire(n)
  \/ \E n \in Nodes : TransferAuthority(n)
  \/ LoseAuthority
  \/ \E p \in PolicyRevisions : ActivatePolicy(p)
  \/ \E k \in Keys : RotateKey(k)
  \/ \E k \in Keys : RevokeKey(k)
  \/ \E a \in Approvals : RevokeApproval(a)
  \/ \E n \in Nodes, t \in Tenants, r \in RequestIds,
        a \in Approvals, b \in Bindings : Authorize(n, t, r, a, b)
  \/ \E n \in Nodes, t \in Tenants, r \in RequestIds,
        a \in Approvals, b \in Bindings : RetrySame(n, t, r, a, b)
  \/ \E r \in RequestIds, b \in Bindings : RejectDifferentRetry(r, b)

Spec == Init /\ [][Next]_vars

TypeOK ==
  /\ leader \in Nodes \cup {NoLeader}
  /\ epoch \in 0..MaxEpoch
  /\ policyRevision \in PolicyRevisions
  /\ activeKey \in Keys
  /\ revokedKeys \subseteq Keys
  /\ revokedApprovals \subseteq Approvals
  /\ consumed \subseteq Approvals
  /\ issued \subseteq RequestIds
  /\ ledger \subseteq RecordTypes
  /\ authorizations \subseteq RecordTypes

SingleUse ==
  \A a \in Approvals : Cardinality({rec \in ledger : rec.approval = a}) <= 1

AtomicConsumption ==
  consumed = {rec.approval : rec \in ledger}

AuthorizationLedgerAgreement ==
  /\ issued = {rec.request : rec \in ledger}
  /\ authorizations = ledger

BoundApprovalAndPolicy ==
  \A rec \in ledger :
    /\ rec.approval \in Approvals
    /\ rec.policy \in PolicyRevisions
    /\ rec.key \in Keys
    /\ rec.node \in Nodes
    /\ rec.epoch \in 1..MaxEpoch

RetryCannotRewrite ==
  authorizations = ledger

====
