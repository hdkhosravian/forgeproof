# ADR 0006 Typed records and idempotent submission

- Status: Proposed
- Date: 2026-12-02
- Related tasks: T008–T016
- Architecture: [Boundary and acceptance checks](../architecture/controller.md)

## Context

Wire formats, record identity, and caller identity can be confused after a retry or upgrade.

## Decision

Validate schema before canonicalizing. Bind type and version to the digest. Derive principal from the authenticated boundary. Store intent and fingerprint with the original response in one transaction. Replays use the same scoped intent.

## Alternatives

Hashing raw request bytes makes harmless key ordering significant. Deduplicating on request text conflates separate submissions.

## Consequences

Golden vectors and schema migrations preserve identity across upgrades.

## Validation

Reorder keys, vary types and versions, repeat after lost acknowledgment, change payload under the same intent and repeat the same text under distinct intents.
