# ADR 0001: Review-first delivery

- Status: Proposed
- Date: 2026-12-02
- Related: T001–T062, [specification](../specification.md)

## Context

A generated patch needs a clear owner, authorized scope, and evidence before a reviewer can rely on it.

## Decision

Begin with one repository, one Linux target, a fake route, and a review packet. The first live lane imports an owner-assisted Haiku proposal. Merge and deployment require separately granted authority.

## Alternatives

Immediate autonomous merge reduces handoff work but introduces a live integration authority before evidence and recovery boundaries are qualified.

## Consequences

The initial product has a narrow scope and an explicit human review step.

## Validation

Reconstruct the tested tree from the delivered patch, verify the launched artifact and recipient access, then exercise stale target, revoked authority, and contradictory evidence cases.

