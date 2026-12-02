# ADR 0012 Evaluation custody and skill promotion

- Status: Proposed
- Date: 2026-12-02
- Related tasks: T074–T093
- Architecture: [Boundary and acceptance checks](../architecture/learning.md)

## Context

Shared task families and repeated confirmation can bias promotion outcomes.

## Decision

Isolate family splits and query accounting. Predeclare comparison rules and consume each look before exposing results. Promote only a reviewed, tested declarative composition. Keep active tasks pinned and preserve scoped rollback and revocation.

## Alternatives

Repeated tuning against sealed results invalidates confirmation. Live self-modification bypasses independent review.

## Consequences

Comparison claims apply to observed populations and tested scopes. Aborts and missing outcomes stay visible.

## Validation

Exercise overlapping families, repeated query attempts across restore, composition conflict, canary rollback and retirement after an exposed failed confirmation.
