# Implementing one Forgeproof task

Assign one row from the [backlog](implementation-tasks.md). Use the [architecture map](architecture/README.md) to select a boundary and the [fixture catalog](acceptance-fixtures.md) to find any named regression. Read adjacent rows only to verify dependencies and interfaces.

## Task brief

Fill out these fields before editing. A small documentation fix can use a short description and its existing checker.

| Field | What to write |
| --- | --- |
| Task and prerequisites | Task ID and evidence that each predecessor is ready |
| Scope | Intended change and affected entry point |
| Inputs and authority | Accepted data, identity, scope, and versions |
| Success | Visible result and expected durable or external effects |
| Failure | One representative invalid, stale, interrupted, or unauthorized case and expected effects |
| Checks | Targeted command, expected result, and outputs to retain |
| Handoff | Changed files, observed results, unresolved IDs, and next action |

If an input, deployment choice, or authority decision is missing, record the missing prerequisite and continue independent work. The task row and specification govern outcomes. ADRs are proposed until reviewed.

## Worked assignment for T013

- Reuse canonical request identity from T008 through T010 and the event transaction from T012. Wait for those tests before introducing durable submit.
- Through the task submission entry point, send a synthetic request with one authenticated principal and a unique intent. Force the response to be lost after commit. Replay the same intent and payload. Expect the original task ID and exactly one stored task.
- Repeat with changed content under the original intent. Expect a conflict and unchanged task count. Repeat the original content under a new intent. Expect a new task.
- Use the offline fixture and avoid live transport dependencies. Record the normal entry point used, task count and returned identities in test evidence.

## Worked assignment for T050

- Reuse T042, T045, T047 and T048. Use a fixture with a durable journal, witness and a restorable projection.
- Record a publication, then a revocation and an acknowledged contradiction. Take or select a stale projection before the latter transitions. Also spend a fake reservation.
- Restore the stale projection and exercise the service and packet read entry points. Expect rejected stale access, preserved exposure, a replayed contradiction hold, and no duplicate logical notice.
- Run a second case with the witness ahead of the available journal. Expect the affected authority to remain frozen. Record the clock, barriers and store positions so the case can be repeated.

## Context and completion

Use a targeted search for the task ID, then load one boundary view and one relevant skill. Preserve exact IDs, failure reasons, the verified diff and the next step when compacting. Keep secrets and full traces out of handoff notes.

Run the smallest meaningful check through the normal entry point. On failure, isolate the boundary and update the code or report a blocked prerequisite. Record observed outcomes separately from expected outcomes and attach referenced evidence. An unrun check remains unverified.
