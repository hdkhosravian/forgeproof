# ADR 0011 Context fit and data scope

- Status: Proposed
- Date: 2026-12-02
- Related tasks: T056–T057, T065, T103
- Architecture: [Boundary and acceptance checks](../architecture/interfaces.md)

## Context

Summaries, caches and continuations can retain information from inputs even when the words change.

## Decision

Carry conservative source restrictions across derived state and reauthorize at use. Assemble and measure the final native request with an output reserve. Trim optional excerpts in a fixed order and stop on mandatory overflow.

## Alternatives

A character count cannot establish token fit. Cache keys based only on content do not capture authorization.

## Consequences

A tighter route may deny reuse. Recovery keeps typed obligations and pending effects.

## Validation

Use a mixed-source summary, revoked ACL, changed profile, mandatory overflow, and restart with pending obligations.
