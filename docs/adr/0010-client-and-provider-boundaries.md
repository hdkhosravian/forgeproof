# ADR 0010 Client and provider boundaries

- Status: Proposed
- Date: 2026-12-02
- Related tasks: T019–T020, T034–T038, T065–T073
- Architecture: [Boundary and acceptance checks](../architecture/interfaces.md)

## Context

The plugin, controller and provider have different identifiers, permissions and completion signals.

## Decision

Persist a controller intent before sending. Use the plugin composer to own submission. Keep provider-native transport details at the gateway and validate complete frames before authorizing an effect. Bind route permissions to role, deployment and current grant.

## Alternatives

Using a provider session as task identity couples recovery to external state. Executing partial stream data has no valid completion evidence.

## Consequences

Reconnection and provider transport can evolve separately. Each supported deployment needs its own conformance evidence.

## Validation

Assert zero native prompt dispatches, stable replay after lost ACK, and zero outbound effects for malformed, incomplete or unauthorized operations.
