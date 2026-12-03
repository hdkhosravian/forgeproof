# Authority journal, witness protocol, and failure matrix (T040)

This specification defines the T040 restore domains, atomic write protocol, recovery sequence, and failure matrix governed by [ADR 0014](adr/0014-journal-witness-custody.md) and [Authority and recovery](architecture/authority.md). Independent reviewer sign-off on this diagram and matrix is recorded as **pending**.

## Restore domains and write protocol

```mermaid
flowchart LR
    subgraph BlobDomain["Immutable Blob Store"]
        B["Sealed content-addressed blobs"]
    end
    subgraph JournalDomain["Authority Journal Domain"]
        J["Monotonic hash-chained log<br/>(seq, prev_digest, op_key, payloads)"]
    end
    subgraph WitnessDomain["Independent Witness Domain"]
        W["Atomic high-water checkpoint<br/>(domain, seq, entry_digest, incarnation)"]
    end
    subgraph ProjectionDomain["Rebuildable SQLite Projection"]
        P["Operational tables<br/>(states, leases, mailbox, reservations)"]
    end
    subgraph Custody["Independent Key Custody"]
        K["Disjoint keys: owner | controller |<br/>workload | builder | verifier | custodian"]
    end

    B -- "1. Verify sealed digests" --> J
    K -- "Validate signer scope" --> J
    J -- "2. Append + fsync" --> W
    W -- "3. Anchor watermark + fsync" --> P
    J -- "4. Deterministic replay" --> P
```

### Atomic acknowledgement rule

1. Validate caller authority, live fence, signer scope, and `operation_key` idempotency.
2. Verify every referenced payload digest exists and passes SHA-256 + length verification in `BlobStore`.
3. Append canonical entry `N` chaining `prev_digest = entry[N-1].entry_digest` (or 64 zeros for `N=1`) and `fsync` the journal.
4. Atomically write-temp-fsync-rename the witness checkpoint to `(N, entry_digest, incarnation)` and `fsync` its directory.
5. Only after step 4 completes may the caller receive an acknowledgement or advance the SQLite projection.

### Torn-update rule

- **Journal ahead of witness (`journal.head == witness.seq + 1` with valid chain)**: crash occurred between step 3 and step 4 before caller acknowledgement. On recovery, the unacknowledged tail is rolled back or reconciled deterministically (never silently exposed as acknowledged until witnessed) and a new incarnation is minted.
- **Witness ahead of journal (`witness.seq > journal.head`) or digest mismatch at `witness.seq`**: an acknowledged tail was lost or rolled back. Freeze the entire affected authority domain immediately (`AuthorityFrozenError`) and block all dispatch, publication, and protected reads.

## Failure matrix

| Failure scenario | Independent domain affected | Observable detection | Required recovery & boundary effect |
| --- | --- | --- | --- |
| **SQLite projection DB rollback** | Projection domain only | Projection cursor `<` journal head or incarnation mismatch | Freeze protected reads/dispatch, mint new incarnation in journal+witness, replay journal from genesis/checkpoint (revocations, reservations, contradictions, withdrawals first), reject stale incarnation/revoked release at every resource boundary. |
| **Journal tail rollback / truncation** | Authority journal domain | `witness.sequence > journal.head.sequence` or digest mismatch | Immediately freeze affected authority domain; zero new dispatches, publications, or read grants permitted until operator restores verified journal matching witness. |
| **Witness rollback or stale witness** | Witness domain | Witness digest mismatch or unacknowledged gap `> 1` | Freeze affected authority domain; single-entry torn tail (`gap == 1`) is explicitly quarantined/reconciled during recovery before minting a new incarnation. |
| **Torn journal write (partial line / corrupt JSON)** | Authority journal domain | Canonical parse or `entry_digest`/`prev_digest` verification fails | If corruption occurs at or before `witness.sequence`, freeze authority domain; if strictly an unwitnessed incomplete tail byte beyond `witness.sequence`, truncate incomplete tail only after verifying `witness.sequence` matches the last complete entry. |
| **Missing referenced payload blob** | Blob store | `BlobStore.read(digest)` fails during replay or inventory | Freeze dependent decision graph (and affected authority scope if root authority payload is missing); automatic GC remains disabled. |
| **Still-running old executor / old controller** | Process / host boundary | Presented `(incarnation, epoch, generation)` `<` active journal fence | Resource owner rejects claim, dispatch, publication, and read grant with zero side effects; stale worker teardown is enforced by watchdog. |
| **Key compromise / cross-role reuse** | Key custody | Disjointness check or journaled revocation interval violation | Reject self-approval, packet-supplied roots, and unwitnessed/post-compromise receipts; retain genuinely witnessed pre-compromise receipts only where interval policy allows. |

## Review gate status

- Artifact status: **Implemented pending independent reviewer sign-off** (T040).
- Two-store fault fixture verification: implemented in T041–T050 (`tests/test_authority_journal.py`, `tests/test_recovery_drills.py`).
