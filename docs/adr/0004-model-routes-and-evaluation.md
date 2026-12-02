# ADR 0004: Model routes and evaluation

- Status: Proposed
- Date: 2026-12-02
- Related: T063–T094, [specification](../specification.md)

## Context

Model aliases, credentials, capabilities, usage reporting, and data policies differ by serving route. Repeated evaluation can contaminate a holdout.

## Decision

Separate owner-assisted import from managed dispatch. Qualify each enabled role and deployment independently. Freeze experiment protocols and protect family-level evaluation splits and consumed query budgets.

## Alternatives

Treating a model family name as a route obscures provider identity, capability, and entitlement. Continuous tuning against one test set makes confirmation unreliable.

## Consequences

Some roles and providers remain unavailable until their evidence exists. Every experiment incurs bookkeeping, but can be compared and audited.

## Validation

Test malformed and partial streams, model drift, unknown billing, route revocation, holdout leakage, and query accounting across restore. Measure selected correctness, abstention, uncertainty, and total cost.

