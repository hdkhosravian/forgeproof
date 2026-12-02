# ADR 0005: Context management and tooling

- Status: Proposed
- Date: 2026-12-02
- Related: Agent guidance, [specification](../specification.md)

## Context

Long specifications and unrestricted tool output increase cost and can hide unresolved obligations. Premature toolchains add complexity to a documentation-stage repository.

## Decision

Keep always-loaded instructions short. Load skills and relevant specification sections on demand. Preserve task IDs, decisions, pending effects, and evidence across compaction. Use a standard-library documentation check now. Introduce pinned Ruff, type checking, and application tests with the first Python code, and qualify TypeScript tools with the plugin.

## Alternatives

Loading the whole specification into every interaction increases context pressure. Installing a large toolchain before code exists creates configuration without validation value.

## Consequences

Contributors retrieve the relevant context deliberately. Mandatory context that does not fit causes an explicit shortfall.

## Validation

Run documentation checks now. When implementation lands, verify formatter, lint, type, and test commands on real files in CI and document their versions.

