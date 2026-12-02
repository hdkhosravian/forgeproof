# Forgeproof architecture

Use the [specification](../specification.md) for product requirements, the [backlog](../implementation-tasks.md) for implementation order, and the [ADR index](../adr/README.md) for proposed decisions. These views translate those requirements into responsibility boundaries and observable behavior. Deployment and API details remain subject to the relevant implementation task and review.

| Working on | Read first | Tasks |
| --- | --- | --- |
| First local slice, entry points, or core types | [Controller and local slice](controller.md) | T001–T021, T034–T039 |
| Durable effects, leases, or recovery | [Authority and recovery](authority.md) | T040–T050, T063–T064 |
| Build, evidence, or review packets | [Evidence and delivery](evidence.md) | T022–T033, T044–T046, T051–T058 |
| OpenCode, model routes, or context | [Client and model boundaries](interfaces.md) | T019–T020, T034–T038, T065–T073 |
| Search, evaluation, or learned skills | [Search and learning](learning.md) | T074–T093 |

Run applicable cases from the [acceptance fixture catalog](../acceptance-fixtures.md). The [implementation guide](../implementation-guide.md) shows how to reduce an assignment to one change and one observable result.
