---- MODULE PgAuthorizationTransaction ----
EXTENDS Naturals, FiniteSets

CONSTANTS Tenants, Approvals, Requests, Bindings, PolicyRevisions, Keys, NoValue

Stages == {"idle", "locked", "pinned", "checked", "reserved", "appended", "signed"}

VARIABLES
  phase, pendingTenant, pendingApproval, pendingRequest, pendingBinding,
  pendingPolicy, pendingKey, activePolicy, activeKey, revokedKeys,
  revokedApprovals, consumed, issued, ledger, authorizations

pendingVars == <<phase, pendingTenant, pendingApproval, pendingRequest,
                 pendingBinding, pendingPolicy, pendingKey>>
dbVars == <<consumed, issued, ledger, authorizations>>
metadataVars == <<activePolicy, activeKey, revokedKeys, revokedApprovals>>
vars == <<pendingVars, metadataVars, dbVars>>

RecordType ==
  [tenant : Tenants,
   approval : Approvals,
   request : Requests,
   binding : Bindings,
   policy : PolicyRevisions,
   key : Keys]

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
  /\ UNCHANGED <<metadataVars, dbVars>>

PinAnchors ==
  /\ phase = "locked"
  /\ phase' = "pinned"
  /\ UNCHANGED <<pendingTenant, pendingApproval, pendingRequest,
                  pendingBinding, pendingPolicy, pendingKey,
                  metadataVars, dbVars>>

CheckPolicyAndApproval ==
  /\ phase = "pinned"
  /\ pendingPolicy = activePolicy
  /\ pendingKey = activeKey
  /\ pendingKey \notin revokedKeys
  /\ pendingApproval \notin revokedApprovals
  /\ <<pendingTenant, pendingApproval>> \notin consumed
  /\ pendingRequest \notin issued
  /\ phase' = "checked"
  /\ UNCHANGED <<pendingTenant, pendingApproval, pendingRequest,
                  pendingBinding, pendingPolicy, pendingKey,
                  metadataVars, dbVars>>

ReserveApproval ==
  /\ phase = "checked"
  /\ phase' = "reserved"
  /\ UNCHANGED <<pendingTenant, pendingApproval, pendingRequest,
                  pendingBinding, pendingPolicy, pendingKey,
                  metadataVars, dbVars>>

AppendEventAndHead ==
  /\ phase = "reserved"
  /\ phase' = "appended"
  /\ UNCHANGED <<pendingTenant, pendingApproval, pendingRequest,
                  pendingBinding, pendingPolicy, pendingKey,
                  metadataVars, dbVars>>

SignAuthorization ==
  /\ phase = "appended"
  /\ phase' = "signed"
  /\ UNCHANGED <<pendingTenant, pendingApproval, pendingRequest,
                  pendingBinding, pendingPolicy, pendingKey,
                  metadataVars, dbVars>>

Commit ==
  /\ phase = "signed"
  /\ LET rec ==
       [tenant |-> pendingTenant,
        approval |-> pendingApproval,
        request |-> pendingRequest,
        binding |-> pendingBinding,
        policy |-> pendingPolicy,
        key |-> pendingKey]
     IN
       /\ rec \in RecordType
       /\ consumed' = consumed \cup {<<rec.tenant, rec.approval>>}
       /\ issued' = issued \cup {rec.request}
       /\ ledger' = ledger \cup {rec}
       /\ authorizations' = authorizations \cup {rec}
  /\ phase' = "idle"
  /\ pendingTenant' = NoValue
  /\ pendingApproval' = NoValue
  /\ pendingRequest' = NoValue
  /\ pendingBinding' = NoValue
  /\ pendingPolicy' = NoValue
  /\ pendingKey' = NoValue
  /\ UNCHANGED metadataVars

Abort ==
  /\ phase \in Stages \ {"idle"}
  /\ phase' = "idle"
  /\ pendingTenant' = NoValue
  /\ pendingApproval' = NoValue
  /\ pendingRequest' = NoValue
  /\ pendingBinding' = NoValue
  /\ pendingPolicy' = NoValue
  /\ pendingKey' = NoValue
  /\ UNCHANGED <<metadataVars, dbVars>>

ActivatePolicy(p) ==
  /\ phase = "idle"
  /\ p \in PolicyRevisions
  /\ p # activePolicy
  /\ activePolicy' = p
  /\ UNCHANGED <<pendingVars, activeKey, revokedKeys, revokedApprovals, dbVars>>

RotateKey(k) ==
  /\ phase = "idle"
  /\ k \in Keys
  /\ k # activeKey
  /\ k \notin revokedKeys
  /\ activeKey' = k
  /\ UNCHANGED <<pendingVars, activePolicy, revokedKeys, revokedApprovals, dbVars>>

RevokeKey(k) ==
  /\ phase = "idle"
  /\ k \in Keys
  /\ k \notin revokedKeys
  /\ revokedKeys' = revokedKeys \cup {k}
  /\ UNCHANGED <<pendingVars, activePolicy, activeKey, revokedApprovals, dbVars>>

RevokeApproval(a) ==
  /\ phase = "idle"
  /\ a \in Approvals
  /\ a \notin revokedApprovals
  /\ revokedApprovals' = revokedApprovals \cup {a}
  /\ UNCHANGED <<pendingVars, activePolicy, activeKey, revokedKeys, dbVars>>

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

AbstractCommit(rec) ==
  /\ rec \in RecordType
  /\ rec.request \notin issued
  /\ <<rec.tenant, rec.approval>> \notin consumed
  /\ consumed' = consumed \cup {<<rec.tenant, rec.approval>>}
  /\ issued' = issued \cup {rec.request}
  /\ ledger' = ledger \cup {rec}
  /\ authorizations' = authorizations \cup {rec}

AbstractNext ==
  \/ \E rec \in RecordType: AbstractCommit(rec)
  \/ UNCHANGED dbVars

AbstractSpec == AbstractInit /\ [][AbstractNext]_dbVars

\* Identity refinement mapping: the abstract database state is the projection
\* of committed PostgreSQL-visible state. Every pre-commit SQL stage stutters
\* under this mapping; Commit performs one abstract append; Abort stutters.
\* TLC accepts only action-level temporal properties here, so the refinement is
\* stated as a step simulation: every concrete step either leaves dbVars
\* unchanged or is one abstract append. Init matches AbstractInit by inspection
\* (both empty the four database views).
Refinement ==
  [][(dbVars' = dbVars) \/ (\E rec \in RecordType : AbstractCommit(rec))]_vars

====
