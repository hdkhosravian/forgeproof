# ADR 0014: Journal, high-water witness, and key custody domains

- Status: Proposed (independent reviewer sign-off pending)
- Date: 2026-12-02
- Related tasks: T040–T050, T063–T064, T094–T096
- Architecture: [Authority and recovery](../architecture/authority.md), [Journal protocol](../authority-journal.md)
- Refines: [ADR 0002](0002-authority-and-recovery.md), [ADR 0007](0007-journal-acknowledgment.md)

## Context

Restoring an operational SQLite projection or losing the tail of an authority log can resurrect expired leases, erase spent reservations, conceal revocations, or drop acknowledged contradictory evidence. A single local filesystem or database backup shares one failure and restore domain.

## Decision

1. **Three separate restore domains**:
   - **Authority journal domain**: append-only, single-writer, hash-chained linearizable log per authority domain holding admission-relevant decisions, incarnations, leases, PREPARE reservations, settlements, revocations, evidence intake/triage, trust issuance/revocation, mailbox commits, withdrawals, and read-grant dispatches.
   - **Independent high-water witness domain**: separately stored atomic checkpoint holding `(domain_id, sequence, entry_digest, incarnation)` updated strictly after the journal append is fsynced and before any caller acknowledgement is returned.
   - **Rebuildable operational projection domain**: local SQLite database (`forgeproof/storage/sqlite.py`) derived deterministically from the journal, plus the immutable content-addressed `BlobStore` whose referenced digests are verified before any journal append and again on replay.

2. **Atomic record and acknowledgement rules**:
   - Every journal entry carries `(sequence, prev_digest, domain_id, incarnation, event_type, entity, operation_key, intent_fingerprint, fence, payload_digests, timestamp_utc, entry_digest)` encoded via canonical RFC 8785 JSON (`forgeproof/core/canonical.py`).
   - All referenced blobs must be durably sealed and verified in `BlobStore` prior to journal append.
   - Write order is strict: (1) verify blobs -> (2) append & fsync journal entry -> (3) advance & fsync independent witness -> (4) return acknowledgement / project into SQLite.
   - Idempotent replay by `operation_key` returns the original `(sequence, entry_digest)` when `intent_fingerprint` matches and raises a conflict when mutated.
   - Any discontinuity (broken `prev_digest` chain, truncated record, `witness.sequence > journal.head.sequence`, digest mismatch at `witness.sequence`, or missing payload blob) freezes the affected authority scope immediately (`AuthorityFrozenError`) until operator-verified recovery completes.

3. **Independent key custody**:
   - Trust custodian installs an external trust manifest separating `owner`, `controller`, `workload`, `builder`, `verifier`, and `custodian` public keys.
   - Public key material must be pairwise disjoint across privileged roles; packet-supplied trust roots and self-approval are always rejected.
   - Key enrollment and interval-scoped revocation are journaled; receipt reuse validates witnessed commit order against revocation intervals separately from current release trust.

## Alternatives

- **SQLite WAL + outbox alone**: shares a single backup/restore boundary; rolling back the file erases reservations, revocations, and contradictions without detection.
- **Unwitnessed hash chain**: detects interior tampering but cannot detect silent truncation of an acknowledged tail after restore.
- **Shared key across controller and builder/verifier**: collapses independent verification authority and permits self-certification.

## Consequences

- Every acknowledged authority transition incurs two durable syncs (journal + witness) before external visibility.
- Torn pairs or missing witness/journal tails fail closed by freezing protected operations rather than proceeding on stale authority.
- Recovery requires minting a new monotonic `incarnation` in the authority domain before unlocking dispatch or reads, fencing all pre-restore executors at every resource boundary.

## Validation

- Two-store deterministic fault fixtures in `tests/test_authority_s2.py`, `tests/test_audit_fix_t040_t050.py`, `tests/test_deep_audit_regressions.py`, `tests/test_gates_http_pty_and_ed25519.py`, and `tests/test_adversarial_audit_fixes.py` covering DB rollback, journal tail truncation, witness ahead/behind, torn append, missing payload blob, forged witness sequence rejection, and stale incarnation fencing (`AT-N03`, `AT-F02`, `AT-F05`, `AT-F14`).
- Independent human architectural review and sign-off remain pending before live deployment qualification.
