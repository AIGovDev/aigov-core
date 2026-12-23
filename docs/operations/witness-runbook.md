# Independent witness: deployment runbook

Status: the witness command and its local drill are implemented (`rust/src/witness.rs`, `rust/src/bin/witness_once.rs`).
**Deployment on a separately administered host is an operational prerequisite that is not performed by this repository.**
Local tests prove the witness refuses the modelled attacks on one machine. They do not prove that the ledger administrator
cannot reach the witness host. Do not describe the ledger as independently anchored until the steps in section 6 are done
and checked by someone other than the ledger administrator.

## 1. Roles and separation

| Role | Holds | Must not hold |
|---|---|---|
| Operator (ledger administrator) | operator signing seeds; the operator trust file | witness seeds; write access to the witness host or its store |
| Witness | witness signing seeds (owner-only file); the witness trust file; a copy of the operator's *public* trust file; the receipt store | operator seeds |
| Verifier (auditor, relying party) | the witness trust file and the operator trust file (public) | any seeds |

The witness trust root and the operator trust root are different files with different keys. A receipt signed by an operator key
is refused, and a checkpoint signed by the witness key is refused.

## 2. Host requirements

- The witness runs on a host, account, and storage that the operator does not administer. A different cloud account or
  organisation is preferred; the same account with a separate IAM principal is the minimum. Record which applies.
- The seed file is owner-only (`chmod 600`). The command refuses a seed file readable by group or others.
- The receipt store is on local disk owned by the witness account. Back it up to storage the operator cannot write to.
- Time: the host's clock is the witness's time source. Record the NTP source. Receipts carry the witness time, and verifiers
  must supply their own trusted verification time (`--at`).

## 3. Installation

Build `witness_once` from a reviewed commit of this repository, and record the commit SHA and the binary's SHA-256.
Do not build it on the operator host.

## 4. Operations

Submit the operator's checkpoint chain (run on the witness host, with the chain file copied in from the operator):

    witness_once submit --store /var/lib/witness/receipts.jsonl \
      --chain chain.json --operator-trust operator-trust.json --witness-trust witness-trust.json \
      --witness-seed /etc/witness/seed.txt --witness-id <id> --at <RFC3339 now>

Exit 0 accepted (`issued` or `already_witnessed`), 1 refused, 2 usage or input error. A refusal writes nothing.

Verify a store (any verifier, on any host that has the public trust files and a copy of the store):

    witness_once verify --store receipts.jsonl --operator-trust operator-trust.json --witness-trust witness-trust.json --at <RFC3339>

Gate a ledger that requires independent anchoring (fail closed):

    witness_once require --store receipts.jsonl --operator-trust ... --witness-trust ... --checkpoint checkpoint.json --at <RFC3339>

Exit 1 with `independent anchoring required ... (fail closed)` means the checkpoint has no receipt. The ledger must not proceed
past that checkpoint.

## 5. Failure and recovery

| Event | Behaviour | Operator action |
|---|---|---|
| Witness unreachable | Submission cannot be receipted. A ledger that requires anchoring must stop accepting new checkpoints. | Restore the witness; resubmit the current chain. Resubmission is idempotent. |
| Crash during a write | The unacknowledged partial last line is dropped on the next open; `recovered_partial_line` is reported. | None. Investigate if it recurs. |
| Store corrupted (a complete line does not parse) | The store refuses to open. The witness never guesses at history. | Restore the store from backup, then compare with the operator's chain. |
| Receipt altered on disk | Verification fails and submissions are refused until the store is restored. | Restore from backup; treat as an incident. |
| Operator presents a rolled-back or forked chain | Refused (`rollback` or `fork`); nothing is written. | Investigate the operator host. This is the attack the witness exists to show. |
| Witness seed lost or suspected leaked | Rotate the witness key in the witness trust file; record the rotation; verifiers judge receipts by the key's validity at receipt time. | Follow the key lifecycle runbook. |

## 6. Prerequisites before claiming independent anchoring

1. Witness host and account controlled by a party other than the ledger administrator, with recorded evidence.
2. Operator credentials verified to have no write access to the witness host, its store, or its seed file.
3. A rollback and tampering drill run on the deployed witness (not local tests), with the results recorded and reviewed.
4. Backup of the receipt store to storage the operator cannot write to, with a restore test.

Until all four are done, the documented status is: witness implemented and locally drilled; independent deployment not performed.
