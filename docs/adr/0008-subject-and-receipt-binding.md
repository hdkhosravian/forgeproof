# ADR 0008 Subject and receipt binding

- Status: Proposed
- Date: 2026-12-02
- Related tasks: T022–T030, T051–T055
- Architecture: [Boundary and acceptance checks](../architecture/evidence.md)

## Context

A test result can refer to an artifact other than the one delivered.

## Decision

Bind verified source reconstruction, material identity, actual build output and observed runtime closure. Bind each receipt to criterion, definition, subject, environment and unique invocation. Treat duplicate delivery as the same invocation.

## Alternatives

A build recipe hash alone leaves output identity unproven. Exit status alone gives no independent observation.

## Consequences

A rebuilt artifact with changed bytes needs applicable re-verification. Missing observations hold coverage.

## Validation

Use a failing baseline, known-good fixture, artifact substitution, repeated receipt and independent-driver failure.
