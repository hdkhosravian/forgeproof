# T040 authority recovery proposal

**Status: proposed; blocked on deployment-owner decisions and independent review.** This is a reviewable candidate contract, not an accepted ADR, implemented journal, operational guarantee or reviewer sign-off. [ADR 0007](../adr/0007-journal-acknowledgment.md) remains proposed. The existing SQLite fixture is a rebuildable projection and is not the independent witness described here.

## Candidate restore domains and custody

| Role | Candidate responsibility | Independence and open selection |
| --- | --- | --- |
| Journal `J` | One linearizable sequencer per authority domain; durable append and compare against the current chain head. Store canonical records and references to already durable payloads. | The deployment owner must select a service, its quorum/durability contract, backup, restore and administration. A second directory on the same rollback domain is not sufficient. |
| Witness `W` | Persist a monotonic high-water tuple `(domain, sequencer incarnation, sequence, chain hash)` and acknowledge conditional advances only with a verified chain extension from its current tuple. | The owner must select an independently recoverable and administered witness, including how witness rollback is detected or prevented. It must not restore from the same backup or administrative failure domain as `J` or the projection. A witness that can silently roll back with the journal does not meet this contract. |
| Projection `P` | Rebuild SQLite state, indexes and outbox views from verified journal entries. | Projection backups may be older than `J`; never use their counters or cached verdicts as proof of current authority. |
| Payload store `B` | Durably seal exact referenced bytes before append and verify their length and digest during replay and use. | The owner must specify retention, independent failure/restore behavior, backup and missing-object freeze policy. |
| Resource owner `R` | Claim an operation once only while checking the current journal-authoritative incarnation, fence, scope and deadline at its effect boundary. | If claim and fence check cannot form one authoritative transition, disable that effect. Killing an old process is not evidence that it cannot act. |
| Key custodians | Configure owner, journal, witness, workload, builder and verifier roles with distinct scopes; keep roots outside candidate control. | The owner must name custodians, independent approval, rotation, revocation and recovery procedures. A packet or challenger cannot supply its own trusted root or approve its own authority. |

No vendor, account, key material, VM or actual restore domain has been selected by this proposal. A deployment that cannot establish the stated independence remains held.

## Candidate acknowledgement and recovery ordering

```mermaid
sequenceDiagram
    participant C as Authorized caller
    participant B as Durable payload store
    participant J as Journal sequencer
    participant W as Independent witness
    participant P as Projection
    participant R as Resource owner
    C->>B: Seal and verify exact payload
    C->>J: Append scoped operation and payload digest against head/fence
    J->>J: Durably commit ordered record and chain hash
    J->>W: Conditionally advance checkpoint with extension proof
    W->>W: Durably commit checkpoint
    W-->>J: Witness acknowledgement
    J-->>C: Acknowledge witnessed durable record
    J->>P: Replay witnessed record and outbox intent
    R->>J: Atomically claim once under current fence
    R->>R: Perform authorized effect or retain unknown outcome
```

1. Bind canonical payload identity, scope, immutable operation fingerprint, predecessor, domain and sequencer incarnation. Verify authorization and expected head at the sequencer. A repeated operation key with the same fingerprint returns the original position; changed content conflicts.
2. Seal and verify each payload before the journal references it. The journal must durably commit its ordered record and chain hash before asking the witness to advance. The witness checks continuity from its own durable checkpoint; it must not accept a supplied root or a lower/replaced head as authority.
3. Acknowledge an authority-changing record only after the journal's durable append and the witness's durable checkpoint are both confirmed. A timeout is an unknown outcome, not proof of absence. An unwitnessed journal suffix is not client-acknowledged authority and cannot authorize a protected effect. Do not discard or replay it as safe without resolving the witness and any independently observable effects.
4. Projection follows the witnessed journal. Outbox intents, evidence frontier, revocation, reservations and publication decisions derive from journal order. The resource owner atomically validates the current fence and claims a prepared effect before executing; if it cannot, the effect remains disabled. A remote operation with uncertain outcome retains its reservation until authoritative absence or valid destination-side idempotency permits retry.
5. On restart or restore, freeze affected dispatch, publication and new read grants; establish a fresh incarnation, verify journal-to-witness continuity and required payloads, replay the projection and only then reopen eligible scopes. Missing or contradictory evidence remains a hold. A previously acknowledged packet or receipt remains historical; current trust and authorization govern new grants.

## Failure and review matrix

The table states expected decisions for future deterministic fixtures; it is not a report that those fixtures or a reviewer have passed.

| Fault or stop | Candidate evidence | Required result |
| --- | --- | --- |
| Projection database rolled back | Journal and witness agree beyond the projection cursor | Freeze protected use, replay verified entries and payloads, then reopen only after current fence and policy checks. No duplicate publication or reservation. |
| Journal rolled back or tail lost after acknowledgement | Witness checkpoint is ahead of, or disagrees with, the available chain | Freeze the affected domain. Do not replace the witness checkpoint or silently accept an older journal; repair from authoritative retained evidence or remain held. |
| Witness unavailable, rolled back, or checkpoint cannot be validated | No independently trustworthy current high-water tuple | Freeze the affected domain. A journal hash chain or an old witness backup alone cannot prove no acknowledged tail was lost. |
| Journal ahead of witness after interrupted append | A durable suffix lacks a confirmed witness advance | No client acknowledgement or protected effect from the unwitnessed suffix. Reconcile the actual witness and any uncertainty before continuing; do not infer absence from a timeout. |
| Payload lost or altered | Referenced blob cannot be verified | Freeze dependent authority and reads; do not replay an incomplete record or return substituted bytes. |
| Old executor survives restore | Prior incarnation, revoked release, expired lease or stale fence attempts a claim | Resource owner rejects before external execution. If a prior claim's remote effect is uncertain, retain exposure and hold retry pending reconciliation. |
| Stop after witness acknowledgement before projection/response | Witnessed record exists but projection or client acknowledgement is missing | Replay from the witnessed position. Exact retry returns the original operation identity; no second logical effect. |
| Stop after claim before remote response | Claim is durable but remote effect is uncertain | Classify as unknown, retain the reservation and do not retry without proof of absence or active destination idempotency. |
| Stop after packet commit before notice | Witnessed publication and stable outbox key exist | Replay the notice intent with one logical notification; current read authorization remains independent. |

Future tests must inject barriers on both sides of append, witness, projection, claim and release; cover AT-N03, AT-F02, AT-F05 and AT-F14 through the real authority and resource-owner entry points; count external effects; and record exact revisions, identities, restore domains and missing evidence. The two-store local fault fixture is useful for behavior but cannot itself qualify independent production restore domains.

## Required decisions and sign-off

- **Deployment owner — pending:** choose the actual independently recoverable journal, witness and payload services; specify failure and administrative domains, backups, continuity proofs, rollback detection and tested restore procedures.
- **Authority/key custodians — pending:** name the independently scoped identities, key custody, rotation/revocation, allowed predicates and atomic resource-owner fence/claim mechanism.
- **Independent reviewer — pending:** review and sign this diagram and matrix, including the selected deployment and torn-update behavior. No reviewer has signed this proposal.
- **Implementation gate:** T041 and dependent authority work must not treat this proposal as an accepted decision or the local fixture as witnessed authority. Continue tasks whose prerequisites do not depend on T040.
