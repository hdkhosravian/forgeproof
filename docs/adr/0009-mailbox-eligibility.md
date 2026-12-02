# ADR 0009 Mailbox publication and retrieval

- Status: Proposed
- Date: 2026-12-02
- Related tasks: T031–T033, T044–T046, T056–T058
- Architecture: [Boundary and acceptance checks](../architecture/evidence.md)

## Context

Target movement, new evidence and revocation can race with publication or download.

## Decision

Compare all relevant revisions at publication. Apply recipient, expiry, trust and source-access policy at read grant. Persist the grant before bytes are released. Record Git freshness as an observation scoped to the target and time.

## Alternatives

A precomputed pass flag can become stale. A Git observation cannot serialize changes at the remote repository.

## Consequences

Publication history survives later withdrawal. Access and withdrawal must use current policy and scoped evidence.

## Validation

Race intake and revocation against the commit and grant. Move the ref and verify the corresponding fresh-target request is held.
