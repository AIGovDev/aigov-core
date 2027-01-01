# Trust-file integrity and freshness: the current model, its gaps, and the options

Status: investigation. **No trust-model decision has been made.** This document records verified facts, the unresolved properties,
and the available alternatives for the owner to decide. Facts are from the Core source at `00642ac6` unless marked otherwise.

## 1. The current model (verified)

| Property | Verified fact |
|---|---|
| What the trust files are | The authorization trust is no longer a file Core reads directly. It is installed by a signed trust manifest (`AIGOV_TRUST_MANIFEST_FILE`, `aigov.trust_manifest.v1`), verified under the operator's pinned trust root (`AIGOV_TRUST_ROOT_FILE`) and accepted against the freshness anchor in PostgreSQL (ADR: `docs/architecture/adr-trust-manifest.md`). `AIGOV_AUTHORIZATION_TRUST_FILE` is retired: Core refuses to start while it is set. The identity-gateway trust (a `aigov.identity_gateway_trust.v1` document) is the manifest's required `identity_gateway` field. `AIGOV_IDENTITY_GATEWAY_TRUST_FILE` is retired and refused. |
| What the authorization trust file names | Issuers with their hybrid keys, purposes, tenants, validity windows and revocation time. It covers the execution keys **and** the human-approval issuers. |
| Top-level fields | Exactly `schema` and `issuers` (`crypto_trust.rs`, `TRUST_FILE_FIELDS`). No version, sequence number, issue time or digest. |
| When it is read | Once, at startup. The manifest is verified and accepted against the anchor before any authorization key is loaded (`trust_manifest_startup.rs` `install_from_env`, called from `aigov_api.rs` `build_app_state`). Any refusal stops startup. No reload, no file watch, no signal handler. |
| Mandatory | Once the authorization seed file or any manifest variable is set, all of the root, the manifest, and the bootstrap version and digest are required. A missing part refuses startup. |
| Permission check | The **seed** file must be owner-only (mode check, `read_seed_file`). The **root** and **manifest** files must not be writable by group or others (`refuse_group_or_other_writable`). |
| Known limits | A coordinated rollback of the database and the manifest file together is not detected (ADR section 7). A compromised trust root is not detected. Expiry is checked at startup only. |
| Revocation | A key's `revoked_at_utc` in the file. It takes effect at the next startup, and at verification time when the file says so. |
| Executor side | The executor receives the trust document as its configuration (`load_trust`). It has no file of its own to check. |

## 2. Unresolved security properties

1. **Rollback.** An older trust file that predates a revocation re-trusts the revoked key. Nothing in Core or the executor can tell
   a newer file from an older one, because the document has no version. The retired registry was anchored in PostgreSQL precisely to
   refuse this. The hybrid contract has no anchor.
2. **Substitution.** Whoever can write the file can add an issuer. Because the same file holds the human-approval issuers, a writer
   can mint approvals for any operation the approval channel accepts. Mitigation today: directory and file ownership only.
3. **No integrity check on the trust file.** The seed file is checked for group and other access. The trust file is not, so a
   group-writable trust file is accepted.
4. **Freshness.** A revocation is visible only after a restart. Between a revocation and the restart, Core keeps trusting the key.
   The file carries no timestamp against which freshness could be judged.
5. **Scope.** The file has no signature. Its only protection is the filesystem.

## 3. Assumptions the current model makes

- The host running Core is trusted, and only the operator can write the trust file.
- Operators restart Core after every trust change, and do not restore older backups over the live file.
- The file's content is what the operator intended. Nothing verifies provenance.

These assumptions are the properties of a single-operator deployment. They are not verified, and they do not hold for a
multi-host deployment that copies the file, nor against an attacker with write access to the host.

## 4. The alternatives

Each option changes the trust model. Choosing one, or combining them, is an owner decision. None has been implemented.

| Option | Closes | Cost and trade-off |
|---|---|---|
| **A. Version and digest in the ledger.** Core appends the trust-file digest and version at startup and refuses to start if the version is lower than the last one recorded. | Rollback (1), and makes a substitution visible in the ledger (2). | Needs a ledger record type and a startup check. Does not stop a writer who controls the ledger too. |
| **B. Anchor in PostgreSQL, as the retired registry did.** A version row, checked on every load. | Rollback (1). | Reintroduces a database anchor that the hybrid contract removed. Does not stop a database writer. |
| **C. Sign the trust file under an operator root, pinned in configuration.** Each file carries a monotonic sequence number and an expiry. | Rollback (1), substitution (2), freshness (4) if the expiry is short. | Introduces a new trust root, which is an irreversible trust-model decision. It requires explicit approval. |
| **D. External witness.** Publish each trust digest to a witness outside the host. | Rollback and substitution, independently of host control. | Requires an external service. Forbidden by the programme constraints unless approved. |
| **E. File integrity checks at startup.** Refuse a trust file writable by group or others, the same rule as the seed file. | Property 3 only. | Cheap and reversible. Does not address rollback or substitution by a privileged writer. |
| **F. Reload on change.** Re-read the trust file at runtime, not only at startup. | Freshness (4). | Changes the availability model. A malformed file must then fail closed without losing the last good trust. |

## 5. What can be done without a decision

- **E** is a hardening step within the existing model. It is independent work and is listed for implementation.
- **F** changes behaviour, and its failure mode needs design. It is not started.
- **A, B, C and D** are decisions. They are not started.

## 6. The decision required

The owner chooses, for the authorization trust file and the identity-gateway trust file: which of A to D is accepted, whether
freshness (F) is required, and whether a new trust root is acceptable. Until that is decided, the closure report must keep row 19 and
the trust-integrity item open.
