# ADR 0007 Journal acknowledgment and replay

- Status: Proposed
- Date: 2026-12-02
- Related tasks: T040–T050, T063–T064
- Architecture: [Boundary and acceptance checks](../architecture/authority.md)

## Context

A single database rollback can revive authorization or erase a charged operation.

## Decision

Require durable journal position and a separately recoverable witness for acknowledged authority changes. Qualify how torn updates are detected before enabling live writes. On restore fence old executors, verify continuity and replay before unlocking protected operations.

## Alternatives

A local counter alone can roll back with the projection. A hash chain without an independent checkpoint cannot detect a missing tail.

## Consequences

Unavailable continuity evidence holds the affected authority. The deployment choice and acknowledgment protocol are T040 outputs.

## Validation

Inject restarts across prepare, witness, projection, claim and settlement. Check exactly one logical claim and preserve uncertain reservations.
