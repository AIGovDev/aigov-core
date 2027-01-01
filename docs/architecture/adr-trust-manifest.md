# ADR: authenticated, versioned trust manifest with a persistent freshness anchor

Status: **Accepted for implementation, in units**, on the owner's approval of the direction (2027-01-01), subject to the review in section 11.
The review found no conflict with Decision A or Decision B. The concrete choices are in section 11. Coordinated rollback of trusted state
remains unprotected, as section 7 records.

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
- Before this ADR (historical, superseded by sections 11 and 12): the trust file was an unsigned, unversioned document, read once at startup (see the security note, section 2 there).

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

- **Database-only rollback is detected.** If the database is restored to an older anchor while the manifest file is at a newer version,
  the file's version is more than one above the anchor. Core refuses it as a gap (`MANIFEST_VERSION_GAP`). The operator must then install
  the intermediate manifests, which the ledger's transition records show. Nothing is accepted silently.
- **Manifest-only rollback is detected.** An older file is a rollback (`MANIFEST_VERSION_ROLLBACK`) under the anchor.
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

## 10. Owner decisions (resolved)

Resolved by the owner's approval of the direction. The four decisions below are accepted as written, and section 11 gives the concrete
choices. The first decision, the trust-root model, is accepted with the separate `trust_manifest` purpose.

1. Accept or reject the trust-root model (section 2), including whether the root is a new purpose.
2. Accept the freshness anchor in the deployment database (section 4), knowing that coordinated rollback is not covered.
3. Choose the first-start and recovery procedure (section 5), including who may acknowledge an anchor reset.
4. Confirm the failure semantics (section 8).

Until those are decided, the trust-file integrity item stays open in the closure report, and the interim option E (refuse a
group- or other-writable trust file) is the only trust hardening in force.

## 11. Review (2027-01-01) and the concrete choices

Review against Decision A: the manifest holds public keys only. The trust root is an operator key, outside the SDK, the agent, the
adapter and the executor. The executor receives public trust only, and gains no signing role. Consistent.

Review against Decision B: a manifest is trust, not approval. It installs issuers. It never records an approval or an authorization. An
approval still needs the approval lifecycle. Consistent.

Choices made by this review:

1. **Root purpose.** A new purpose `trust_manifest`, domain `aigov.trust_manifest.v1`, added to the shared registry
   (`contracts/crypto-trust/registry.json`) and to both implementations. A separate purpose means the key that signs authorizations
   cannot sign the trust that verifies them.
2. **Bootstrap.** Deployment configuration supplies `AIGOV_TRUST_BOOTSTRAP_VERSION` and `AIGOV_TRUST_BOOTSTRAP_DIGEST`. The first
   manifest must match both exactly (`MANIFEST_BOOTSTRAP_MISMATCH` otherwise). An anchor is never created from an unpinned file.
3. **Anchor.** One row, `trust_anchor(version, digest, accepted_at)`, in the deployment's PostgreSQL. Each accepted transition writes
   the row and an append-only `trust_transitions` record (kind `bootstrap`, `advance` or `reset`, version, digest, previous digest,
   actor, reason, recorded time) in the same transaction.
4. **Reset.** A reset is the only way to move the anchor to a lower version. It needs an explicit operator command with a reason, and it
   is recorded as a transition. It is not implemented in the first units.
5. **Failure semantics.** Any refusal stops issuance. A startup refusal stops Core. The executor refuses each bundle whose verification
   needs the affected trust. No fallback, no pinned key from the environment, no legacy plain trust file.
6. **Verification units.** The pure verifier and the version rule (`rust/src/trust_manifest.rs`, 18 unit tests) are the first unit. The
   PostgreSQL anchor and transition record are the second. Switching startup to require a manifest, and migrating every harness that
   writes a trust file, is the third. Each unit is validated and committed on its own.
8. **Identity-gateway trust is carried in the same manifest (Unit 3).** The payload gains a required field `identity_gateway`: the
   `aigov.identity_gateway_trust.v1` document. One manifest installs both trust documents under one version, one digest and one anchor
   row, so a rollback cannot move one document without the other. The identity document is not an issuers list, so it is kept as its
   own field, not merged into `trust`. `AIGOV_IDENTITY_GATEWAY_TRUST_FILE` is retired: Core refuses to start while it is set.
   This is a format extension of the accepted payload (section 3 names the issuers only), recorded here for review.
7. **Limits carried forward.** Coordinated rollback of the database and the manifest file together is not detected. A compromised trust
   root is not detected. Protection beyond the deployment needs an external witness, which is excluded at this stage.

## 12. Implementation status

- **Unit 1** (verifier and version rule, `rust/src/trust_manifest.rs`) and **Unit 2** (PostgreSQL anchor and transition record,
  `rust/src/trust_anchor.rs`, migration 0016): implemented and validated.
- **Unit 3** (startup enforcement, `rust/src/trust_manifest_startup.rs`): the authorization trust is installed only by a verified,
  anchored manifest. Core refuses to start when the manifest is required and missing or refused, and refuses the retired
  `AIGOV_AUTHORIZATION_TRUST_FILE`. Validated against PostgreSQL: `rust/tests/trust_manifest_startup_pg.rs` (the lifecycle and the
  refusals that write nothing) and `rust/tests/trust_manifest_boot_pg.rs` (full startup, one child process per start).
  Harnesses that start Core with authorization now write a signed manifest and need a fresh database (Python:
  `python/aigov_py/trusted/trust_manifest.py`).
- **Identity-gateway trust (choice 8):** carried in the same manifest as the `identity_gateway` field. The retired
  `AIGOV_IDENTITY_GATEWAY_TRUST_FILE` is refused at startup. Validated in the PostgreSQL startup tests (a payload without the field is
  refused as `MANIFEST_MALFORMED`).
- **Not implemented:** reset (`trust_reset`), runtime re-checking of manifest expiry, and root rotation (ADR sections 2, 5, 6).

### Review of choice 8 against the approved architecture

- **Decision A (key boundary).** The identity document is public: it holds gateway public keys, tenants and validity windows. The gateway
  seed stays with the gateway route and never enters the manifest, Core's configuration or the SDK. The trust root is operator-held and
  pinned, as in section 2. Consistent.
- **Decision B (generic evidence never approves).** A manifest installs trust; it records no approval and no authorization. Approvals
  still go through the approval lifecycle. Consistent.
- **Single anchor (section 4).** One row covers both documents, so a rollback cannot move one document without the other. This is the
  behaviour section 4 asks for, and it avoids a second freshness row that the ADR does not provide for. Consistent.
- **Format (section 3).** Section 3 names the issuers as the manifest's content. The identity document is not an issuers list, so it is
  a separate required field, not merged into `trust`. This is the one extension, recorded here. No other trust document is installed by
  the manifest.
- **Not claimed.** The identity-gateway path is validated against demonstration and test gateways only. It is not evidence of a production
  gateway integration.


