# ADR 0003: Independent verification and artifact identity

- Status: Proposed
- Date: 2026-12-02
- Related: T022–T033 and T051–T055, [specification](../specification.md)

## Context

A patch, a built tree, and a launched artifact can differ. Candidate-controlled tests and output cannot independently attest their own success.

## Decision

Reapply the delivered patch to a clean base and compare the complete permitted tree. Capture actual build outputs and have an independently controlled verifier execute the captured subject. Bind per-criterion receipts to inputs, environment, and observations.

## Alternatives

Trusting a candidate's report or testing a later rebuild cannot establish what exact subject was observed.

## Consequences

The pilot needs isolated execution, a separate driver and signer, explicit runtime closure, and a mechanism to hold uncertain results.

## Validation

Exercise altered bytes, protected path changes, false green reports, missing results, and credible counterexamples through the normal submission and delivery paths.

