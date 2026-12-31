# ADR: authenticated, versioned trust manifest with a persistent freshness anchor

Status: **Proposed. Not accepted. No trust-model change is implemented by this record.**
Accepting it requires the owner's explicit approval, because it introduces a trust root (section 2) and a new trust-state record
(section 4), each an irreversible trust-model decision.

Scope: the authorization trust file (`AIGOV_AUTHORIZATION_TRUST_FILE`, the execution keys and the human-approval issuers) and the
identity-gateway trust file (`AIGOV_IDENTITY_GATEWAY_TRUST_FILE`). Facts about the current model are in
`docs/security/trust-file-integrity.md`. This record does not change Decision A, and it does not extend the authorization scope to
any operation other than `model_promoted`.

## 1. Context and constraints

- **Decision A** (binding): no signing key reaches an SDK, an agent, a trusted adapter or an executor. Executors hold public trust
  only. A proposal that gives any non-Core, non-operator party a signing role for trust is out of bounds.
- **Decision B** (binding): generic evidence never establishes approval.
- No external witness and no paid infrastructure at this stage (programme constraint). The anchor must therefore live in the
  deployment's own PostgreSQL and host.
- Today the trust file is an unsigned, unversioned document, read once at startup (see the security note, section 2 there).

## 2. Trust roots: ownership and provisioning

- **Trust root**: an operator-held hybrid key pair (`hybrid-v1`, purpose `trust_manifest`). The seed is held by the operator's secret
  store and never reaches Core's request path. Core and the executor pin the **public** half in their configuration. The manifest is
  never the source of its own root.
- **Provisioning**: out of band, by the operator, at deployment. The public root is part of the signed deployment configuration, so
  a change to it is a deployment change, reviewed like one.
- **Root rotation**: a new root is accepted only by a transition manifest signed by the outgoing root, which names the incoming root
  and a cutover version (section 6). The transition is recorded in the ledger. Without a surviving old root, rotation is a re-bootstrap
  (section 5), with the operator's explicit acknowledgement.
- **Owner decision required**: whether a root is a new key pair (as above) or the existing `execution_authorization` purpose key
  reused. The latter is rejected here: it would let the key that signs authorizations also sign the trust that verifies them.

## 3. The manifest: authenticity and integrity

- Format: `aigov.trust_manifest.v1`, a hybrid envelope (Ed25519 and ML-DSA-65) under purpose `trust_manifest`, signed by the trust root
  (section 2). The signing domain separates it from every other purpose (existing `crypto_trust` domain rules).
- Content: `version` (section 4), `issued_at_utc`, `expires_at_utc`, `previous_digest` (the digest of the manifest it succeeds, or
  `null` for the first), and the issuers exactly as the current trust file carries them.
- Integrity: `digest = SHA-256(canonical bytes of the manifest body)`. The digest is recorded in the freshness anchor (section 4).
- Verification: Core and the executor accept a manifest only if its signature verifies under the pinned root, its time window holds at
  the verifier's time, and it passes the version rule.

## 4. Monotonic version and persistent freshness

- **Version**: an unsigned 64-bit integer, strictly increasing by 1 per accepted manifest. Equal version with a different digest is
  refused. A `previous_digest` mismatch is refused.
- **Freshness anchor**: a row in the deployment's PostgreSQL database, `trust_anchor(tenant, version, digest, accepted_at)`. Core writes
  it in the same transaction that starts using the manifest. Core refuses any manifest whose version is below the anchor's, or equal to
  it with a different digest.
- **Guarantee**: within one database, a lower version cannot be installed after a higher one has been accepted. A revoked key cannot be
  re-trusted by installing an older manifest.
- **Not guaranteed**: any protection once the database and the manifest file are rolled back together (section 7).

## 5. Bootstrap and recovery

- **First start**: no anchor row exists. Core refuses to start unless the operator supplies the expected first version and digest in
  deployment configuration. An anchor is never created from an unpinned file alone (trust on first use is refused).
- **Recovery from a lost anchor** (database restored from an older backup): the anchor is older than the manifest now on disk. Core
  accepts the manifest only if the operator acknowledges, by an explicit command and recorded reason, that the anchor is being reset.
  The reset is written to the ledger, and the previous anchor is kept in the audit history.
- **Recovery from a lost manifest**: the operator installs the manifest that matches the anchor digest. Core refuses any manifest whose
  digest is not the anchored one.

## 6. Key rotation and revocation semantics

- **Execution and approval keys**: a rotation is a new manifest version that adds the new key and retires the old one by
  `active_until_utc`. A key compromise is a manifest version that sets `revoked_at_utc`.
- **Effect of a revocation**: at the verifier's time, as today (`key_revoked` for an authorization presented after the revocation,
  whenever it was signed). The revocation is effective from the version's acceptance, not from the manifest's `issued_at_utc`.
- **Historical verification**: an evidence review evaluates each key at its signing time, so a revoked key's past records stay
  verifiable (already implemented: `historical=True`).
- **Transition record**: each accepted version is appended to the ledger as a `trust_manifest_accepted` record, with its digest, the
  previous digest and the acceptor. Without that record, the transition is not auditable.

## 7. Database rollback and what is not claimed

- A rollback of the database alone is detected: the anchor is older than what the manifest file was accepted under, or the file's
  version is higher and is accepted as a forward step. A rollback of the database to a state below a revocation that the operator
  has since installed is detected only if the operator's manifest file is also at the newer version.
- **Coordinated rollback** (database and manifest file restored from the same older backup) is **not** protected by this design. Nothing
  in the deployment's own host and database can detect it. Protection against it needs an anchor outside the host (a witness), which is
  excluded at this stage. This record does not claim otherwise.
- A compromised trust root is not protected. The root is the trust. Its custody is an operator control.

## 8. Failure and availability semantics

- Manifest missing, unreadable, unsigned, expired or invalid: **fail closed**. Core does not start, or it refuses new issuance. The
  executor refuses every bundle whose verification needs the affected trust.
- Anchor database unreachable at startup: **fail closed**. At runtime, new issuance stops; verification of already-issued authorizations
  continues only under the last accepted manifest, and that state is reported, never silently treated as fresh.
- No manifest is ever accepted by a fallback (no legacy path, no pinned key from the environment).

## 9. What this changes in Decision A's terms

- The manifest contains public keys only. The trust root's seed stays with the operator, outside the SDK, the agent, the adapter and the
  executor. This is consistent with Decision A.
- The executor still receives public trust only. It gains no signing role. Its check of version and digest is a read of the manifest it
  was given, with the pinned root, so the executor needs the anchor only through Core's accepted state or through its own pinned digest.

## 10. Owner decisions needed before any implementation

1. Accept or reject the trust-root model (section 2), including whether the root is a new purpose.
2. Accept the freshness anchor in the deployment database (section 4), knowing that coordinated rollback is not covered.
3. Choose the first-start and recovery procedure (section 5), including who may acknowledge an anchor reset.
4. Confirm the failure semantics (section 8).

Until those are decided, the trust-file integrity item stays open in the closure report, and the interim option E (refuse a
group- or other-writable trust file) is the only trust hardening in force.
