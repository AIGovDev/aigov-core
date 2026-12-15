---- MODULE PgAuthorizationTransaction ----
EXTENDS Naturals, FiniteSets

CONSTANTS Tenants, Approvals, Requests, Bindings, PolicyRevisions, Keys, NoValue

Stages == {"idle", "locked", "pinned", "checked", "reserved", "appended", "signed"}

VARIABLES
  phase, pendingTenant, pendingApproval, pendingRequest, pendingBinding,
  pendingPolicy, pendingKey, activePolicy, activeKey, revokedKeys,
  revokedApprovals, consumed, issued, ledger, authorizations, heads,
  txConsumed, txIssued, txLedger, txAuthorizations, txHeads,
  recorded, retired, durable, disclosed

pendingVars == <<phase, pendingTenant, pendingApproval, pendingRequest,
                 pendingBinding, pendingPolicy, pendingKey>>
dbVars == <<consumed, issued, ledger, authorizations, heads>>
workspaceVars == <<txConsumed, txIssued, txLedger, txAuthorizations, txHeads>>
metadataVars == <<activePolicy, activeKey, revokedKeys, revokedApprovals,
                  recorded, retired, durable, disclosed>>
vars == <<pendingVars, metadataVars, dbVars, workspaceVars>>

RecordType ==
  [tenant : Tenants,
   approval : Approvals,
   request : Requests,
   binding : Bindings,
   policy : PolicyRevisions,
   key : Keys]

PendingRecord ==
  [tenant |-> pendingTenant,
   approval |-> pendingApproval,
   request |-> pendingRequest,
   binding |-> pendingBinding,
   policy |-> pendingPolicy,
   key |-> pendingKey]

Init ==
  /\ phase = "idle"
  /\ pendingTenant = NoValue
  /\ pendingApproval = NoValue
  /\ pendingRequest = NoValue
  /\ pendingBinding = NoValue
  /\ pendingPolicy = NoValue
  /\ pendingKey = NoValue
  /\ activePolicy \in PolicyRevisions
  /\ activeKey \in Keys
  /\ revokedKeys = {}
  /\ revokedApprovals = {}
  /\ consumed = {}
  /\ issued = {}
  /\ ledger = {}
  /\ authorizations = {}
  /\ heads = {}
  /\ txConsumed = {}
  /\ txIssued = {}
  /\ txLedger = {}
  /\ txAuthorizations = {}
  /\ txHeads = {}
  /\ recorded = {}
  /\ retired = {}
  /\ durable = {}
  /\ disclosed = {}

Begin(t, a, r, b) ==
  /\ phase = "idle"
  /\ t \in Tenants
  /\ a \in Approvals
  /\ r \in Requests
  /\ b \in Bindings
  /\ r \notin issued
  /\ <<t, a>> \notin consumed
  /\ a \notin revokedApprovals
  /\ activeKey \notin revokedKeys
  /\ phase' = "locked"
  /\ pendingTenant' = t
  /\ pendingApproval' = a
  /\ pendingRequest' = r
  /\ pendingBinding' = b
  /\ pendingPolicy' = activePolicy
  /\ pendingKey' = activeKey
  /\ UNCHANGED <<metadataVars, dbVars, workspaceVars>>

PinAnchors ==
  /\ phase = "locked"
  /\ phase' = "pinned"
  /\ UNCHANGED <<pendingTenant, pendingApproval, pendingRequest,
                  pendingBinding, pendingPolicy, pendingKey,
                  metadataVars, dbVars, workspaceVars>>

CheckPolicyAndApproval ==
  /\ phase = "pinned"
  /\ pendingTenant \notin retired
  /\ <<pendingTenant, pendingApproval>> \in recorded
  /\ pendingPolicy = activePolicy
  /\ pendingKey = activeKey
  /\ pendingKey \notin revokedKeys
  /\ pendingApproval \notin revokedApprovals
  /\ <<pendingTenant, pendingApproval>> \notin consumed
  /\ pendingRequest \notin issued
  /\ phase' = "checked"
  /\ UNCHANGED <<pendingTenant, pendingApproval, pendingRequest,
                  pendingBinding, pendingPolicy, pendingKey,
                  metadataVars, dbVars, workspaceVars>>

ReserveApproval ==
  /\ phase = "checked"
  /\ phase' = "reserved"
  /\ txConsumed' = txConsumed \cup {<<pendingTenant, pendingApproval>>}
  /\ UNCHANGED <<pendingTenant, pendingApproval, pendingRequest,
                  pendingBinding, pendingPolicy, pendingKey,
                  metadataVars, dbVars, txIssued, txLedger, txAuthorizations, txHeads>>

AppendEventAndHead ==
  /\ phase = "reserved"
  /\ phase' = "appended"
  /\ txIssued' = txIssued \cup {pendingRequest}
  /\ txLedger' = txLedger \cup {PendingRecord}
  /\ txHeads' = txHeads \cup {pendingTenant}
  /\ UNCHANGED <<pendingTenant, pendingApproval, pendingRequest,
                  pendingBinding, pendingPolicy, pendingKey,
                  metadataVars, dbVars, txConsumed, txAuthorizations>>

SignAuthorization ==
  /\ phase = "appended"
  /\ phase' = "signed"
  /\ txAuthorizations' = txAuthorizations \cup {PendingRecord}
  /\ UNCHANGED <<pendingTenant, pendingApproval, pendingRequest,
                  pendingBinding, pendingPolicy, pendingKey,
                  metadataVars, dbVars, txConsumed, txIssued, txLedger, txHeads>>

Commit ==
  /\ phase = "signed"
  /\ PendingRecord \in RecordType
  /\ consumed' = txConsumed
  /\ issued' = txIssued
  /\ ledger' = txLedger
  /\ authorizations' = txAuthorizations
  /\ heads' = txHeads
  /\ phase' = "idle"
  /\ pendingTenant' = NoValue
  /\ pendingApproval' = NoValue
  /\ pendingRequest' = NoValue
  /\ pendingBinding' = NoValue
  /\ pendingPolicy' = NoValue
  /\ pendingKey' = NoValue
  /\ UNCHANGED <<metadataVars, workspaceVars>>

Abort ==
  /\ phase \in Stages \ {"idle"}
  /\ phase' = "idle"
  /\ pendingTenant' = NoValue
  /\ pendingApproval' = NoValue
  /\ pendingRequest' = NoValue
  /\ pendingBinding' = NoValue
  /\ pendingPolicy' = NoValue
  /\ pendingKey' = NoValue
  /\ txConsumed' = consumed
  /\ txIssued' = issued
  /\ txLedger' = ledger
  /\ txAuthorizations' = authorizations
  /\ txHeads' = heads
  /\ UNCHANGED <<metadataVars, dbVars, workspaceVars>>

ActivatePolicy(p) ==
  /\ phase = "idle"
  /\ p \in PolicyRevisions
  /\ p # activePolicy
  /\ activePolicy' = p
  /\ UNCHANGED <<pendingVars, activeKey, revokedKeys, revokedApprovals, recorded, retired, durable, disclosed, dbVars, workspaceVars>>

RotateKey(k) ==
  /\ phase = "idle"
  /\ k \in Keys
  /\ k # activeKey
  /\ k \notin revokedKeys
  /\ activeKey' = k
  /\ UNCHANGED <<pendingVars, activePolicy, revokedKeys, revokedApprovals, recorded, retired, durable, disclosed, dbVars, workspaceVars>>

RevokeKey(k) ==
  /\ phase = "idle"
  /\ k \in Keys
  /\ k \notin revokedKeys
  /\ revokedKeys' = revokedKeys \cup {k}
  /\ UNCHANGED <<pendingVars, activePolicy, activeKey, revokedApprovals, recorded, retired, durable, disclosed, dbVars, workspaceVars>>

RevokeApproval(a) ==
  /\ phase = "idle"
  /\ a \in Approvals
  /\ a \notin revokedApprovals
  /\ revokedApprovals' = revokedApprovals \cup {a}
  /\ UNCHANGED <<pendingVars, activePolicy, activeKey, revokedKeys, recorded, retired, durable, disclosed, dbVars, workspaceVars>>

\* Human approvals are recorded by their own ingest transaction, outside the authorization path.
RecordApproval(t, a) ==
  /\ phase = "idle"
  /\ t \in Tenants
  /\ a \in Approvals
  /\ <<t, a>> \notin recorded
  /\ recorded' = recorded \cup {<<t, a>>}
  /\ UNCHANGED <<pendingVars, activePolicy, activeKey, revokedKeys, revokedApprovals, retired, durable, disclosed, dbVars, workspaceVars>>

\* Tenant retirement takes the tenant head lock; the model serializes it with transactions (phase idle).
RetireTenant(t) ==
  /\ phase = "idle"
  /\ t \in Tenants
  /\ t \notin retired
  /\ retired' = retired \cup {t}
  /\ UNCHANGED <<pendingVars, activePolicy, activeKey, revokedKeys, revokedApprovals, recorded, durable, disclosed, dbVars, workspaceVars>>

\* The synchronous standby acknowledges a committed record. Environmental step; it does not change the database views.
MakeDurable(r) ==
  /\ r \in issued
  /\ r \notin durable
  /\ durable' = durable \cup {r}
  /\ UNCHANGED <<pendingVars, activePolicy, activeKey, revokedKeys, revokedApprovals, recorded, retired, disclosed, dbVars, workspaceVars>>

\* An authorization is disclosed to the caller only after its commit is durable (the standby barrier).
Disclose(r) ==
  /\ phase = "idle"
  /\ r \in durable
  /\ r \notin disclosed
  /\ disclosed' = disclosed \cup {r}
  /\ UNCHANGED <<pendingVars, activePolicy, activeKey, revokedKeys, revokedApprovals, recorded, retired, durable, dbVars, workspaceVars>>

\* Duplicate request path: a request already issued is answered from the stored record and writes nothing.
RetryIssued(r) ==
  /\ phase = "idle"
  /\ r \in issued
  /\ UNCHANGED vars

Next ==
  \/ \E t \in Tenants, a \in Approvals, r \in Requests, b \in Bindings:
       Begin(t, a, r, b)
  \/ PinAnchors
  \/ CheckPolicyAndApproval
  \/ ReserveApproval
  \/ AppendEventAndHead
  \/ SignAuthorization
  \/ Commit
  \/ Abort
  \/ \E p \in PolicyRevisions: ActivatePolicy(p)
  \/ \E k \in Keys: RotateKey(k)
  \/ \E k \in Keys: RevokeKey(k)
  \/ \E a \in Approvals: RevokeApproval(a)
  \/ \E t \in Tenants, a \in Approvals: RecordApproval(t, a)
  \/ \E t \in Tenants: RetireTenant(t)
  \/ \E r \in Requests: MakeDurable(r)
  \/ \E r \in Requests: Disclose(r)
  \/ \E r \in Requests: RetryIssued(r)

Spec == Init /\ [][Next]_vars

TypeOK ==
  /\ phase \in Stages
  /\ pendingTenant \in Tenants \cup {NoValue}
  /\ pendingApproval \in Approvals \cup {NoValue}
  /\ pendingRequest \in Requests \cup {NoValue}
  /\ pendingBinding \in Bindings \cup {NoValue}
  /\ pendingPolicy \in PolicyRevisions \cup {NoValue}
  /\ pendingKey \in Keys \cup {NoValue}
  /\ activePolicy \in PolicyRevisions
  /\ activeKey \in Keys
  /\ revokedKeys \subseteq Keys
  /\ revokedApprovals \subseteq Approvals
  /\ consumed \subseteq (Tenants \X Approvals)
  /\ issued \subseteq Requests
  /\ ledger \subseteq RecordType
  /\ authorizations \subseteq RecordType
  /\ heads \subseteq Tenants
  /\ txConsumed \subseteq (Tenants \X Approvals)
  /\ txIssued \subseteq Requests
  /\ txLedger \subseteq RecordType
  /\ txAuthorizations \subseteq RecordType
  /\ txHeads \subseteq Tenants
  /\ recorded \subseteq (Tenants \X Approvals)
  /\ retired \subseteq Tenants
  /\ durable \subseteq Requests
  /\ disclosed \subseteq Requests

SingleUse ==
  \A t \in Tenants, a \in Approvals :
    Cardinality({rec \in ledger : rec.tenant = t /\ rec.approval = a}) <= 1

AtomicConsumption ==
  consumed = {<<rec.tenant, rec.approval>> : rec \in ledger}

AuthorizationLedgerAgreement ==
  /\ issued = {rec.request : rec \in ledger}
  /\ authorizations = ledger

\* Action property: any step that changes the committed database views must be
\* the Commit step (signed -> idle). Pre-commit stages and Abort never touch dbVars.
NoPartialWrites ==
  [][(dbVars' # dbVars) => (phase = "signed" /\ phase' = "idle")]_vars

RollbackIsInvisible ==
  [][Abort => dbVars' = dbVars]_vars

TransactionWorkspaceClearedOnAbort ==
  [][Abort => workspaceVars' = dbVars]_vars

TransactionWorkspaceMatchesWhenIdle ==
  phase = "idle" =>
    /\ txConsumed = consumed
    /\ txIssued = issued
    /\ txLedger = ledger
    /\ txAuthorizations = authorizations
    /\ txHeads = heads

\* A consumed approval was recorded as a human approval first.
ApprovalsWereRecorded ==
  \A rec \in ledger : <<rec.tenant, rec.approval>> \in recorded

\* Disclosure never precedes durability, and durability never precedes commit.
DisclosureRequiresDurability ==
  /\ disclosed \subseteq durable
  /\ durable \subseteq issued

\* Records appended in a step belong to a tenant that is not retired.
NoAppendForRetiredTenant ==
  [][(ledger' # ledger) => (\A rec \in ledger' \ ledger : rec.tenant \notin retired)]_vars

PendingClearedWhenIdle ==
  phase = "idle" =>
    /\ pendingTenant = NoValue
    /\ pendingApproval = NoValue
    /\ pendingRequest = NoValue
    /\ pendingBinding = NoValue
    /\ pendingPolicy = NoValue
    /\ pendingKey = NoValue

AbstractInit ==
  /\ consumed = {}
  /\ issued = {}
  /\ ledger = {}
  /\ authorizations = {}
  /\ heads = {}

AbstractCommit(rec) ==
  /\ rec \in RecordType
  /\ rec.request \notin issued
  /\ <<rec.tenant, rec.approval>> \notin consumed
  /\ consumed' = consumed \cup {<<rec.tenant, rec.approval>>}
  /\ issued' = issued \cup {rec.request}
  /\ ledger' = ledger \cup {rec}
  /\ authorizations' = authorizations \cup {rec}
  /\ heads' = heads \cup {rec.tenant}

AbstractNext ==
  \/ \E rec \in RecordType: AbstractCommit(rec)
  \/ UNCHANGED dbVars

AbstractSpec == AbstractInit /\ [][AbstractNext]_dbVars

\* Projection to durable database views: each pre-commit SQL stage updates only
\* the transaction workspace; Commit publishes all workspace views atomically;
\* Abort discards the workspace. This checks an abstract step simulation, not
\* correspondence to the actual Rust/SQLx/PostgreSQL implementation. Init matches
\* AbstractInit by inspection (all durable views are empty).
Refinement ==
  [][(dbVars' = dbVars) \/ (\E rec \in RecordType : AbstractCommit(rec))]_vars

====
