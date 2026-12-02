# ADR 0002: Authority and recovery

- Status: Proposed
- Date: 2026-12-02
- Related: T040–T050 and T063–T068, [specification](../specification.md)

## Context

Restoring an operational database can resurrect a lease or erase a reservation, revocation, or contradictory observation. A remote timeout can leave an effect uncertain.

## Decision

Use a single-writer SQLite projection for the pilot and a separately recoverable authority journal with a high-water witness. Journal intent and bounded reservations before external effects. Fence old executors and replay eligibility facts before restoring authority.

## Alternatives

A database and outbox alone share a restore boundary. A distributed platform adds operational costs before the pilot demonstrates a need.

## Consequences

Recovery depends on a qualified independent journal and witness. Unknown effects remain held until reconciled or proven independent.

## Validation

Inject failures around prepare, dispatch, acknowledgment, blob sealing, and publication. Restore stale state and show that old workers, spent reservations, revocations, and evidence holds remain effective.

