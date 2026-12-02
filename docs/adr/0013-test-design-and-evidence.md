# ADR 0013 Test design and evidence

- Status: Proposed
- Date: 2026-12-02
- Related: [acceptance fixtures](../acceptance-fixtures.md), [implementation guide](../implementation-guide.md), [ADR 0003](0003-isolated-verification.md)

## Context

Forgeproof must identify failures in generated changes, execution boundaries, recovery and delivery. Tests need a trustworthy oracle and repeatable observations.

## Decision

Derive tests from an approved behavior or a specific regression. Exercise the normal entry point at the smallest scope that can observe the claim. Use isolated fixtures, fixed inputs, explicit cleanup and controlled clocks or barriers for concurrency. Assert externally visible results and effects, including zero unauthorized calls and bounded duplicate effects where applicable.

For acceptance evidence, keep the trusted driver and expected outcome outside candidate control. Demonstrate sensitivity with a failing baseline or equivalent negative control and a known-good case. Bind results to the tested subject, environment and invocation. Record infrastructure failures and unresolved flakes separately from product failures.

Keep fast deterministic checks in the ordinary test run. Place VM, live-provider, load and recovery checks in explicitly invoked suites with documented prerequisites. Use synthetic data and fake services unless the applicable release gate requires qualified real infrastructure.

## Alternatives

Tests that only reproduce implementation details can pass while the requirement fails. A single end-to-end suite is costly to diagnose and cannot exercise all controlled failure boundaries.

## Consequences

Tests require explicit fixtures and cleanup. External and high-assurance claims require independently controlled observations. A test failure should identify its violated behavior and leave resources in a known state.

## Validation

For each new test, name the requirement, command and expected result. Run a known failing variant where practical, then the correct implementation. Test retries, timeouts and stale authority when the changed boundary permits them. Preserve the command and observed result in the change record.
