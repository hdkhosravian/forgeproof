# Client and model boundaries

OpenCode presents the session. The controller owns task identity and committed events. The gateway owns provider adaptation, policy checks and accounting. Treat a provider message or tool result as data, and derive authority from the active release and grant.

| Boundary | Procedure | Negative check |
| --- | --- | --- |
| OpenCode submit | Persist intent before sending and replay that intent after a lost response | One controller task and zero native provider prompts |
| Session reconnect | Load committed events from an authorized cursor | Foreign session lacks access even when it knows the task ID |
| Assisted import | Bind owner import to task, base and observed profile | Reject wrong task/base and record opaque usage as unknown |
| Stream assembly | Preserve native identifiers and validate complete terminal input before accepting actions | Partial, duplicate and invalid streams have zero tool dispatches |
| Managed action | Validate role, route, workload, scope, epoch and current fence before claim | Wrong scope yields zero outbound effects |
| Context assembly | Keep mandatory contract and unresolved IDs, drop optional excerpts first, reserve output, check final native envelope | Explicit CONTEXT_SHORTFALL with obligations intact |
| Usage settlement | Preserve raw provider counters, attempt IDs, model identity and known/unknown disposition | Ambiguous request keeps its reserved exposure |

Route qualification is per role and deployment. Use a fake endpoint and benign actions to exercise the protocol before any live qualification. Follow provider-native terminal and error semantics. [Claude streaming protocol](https://platform.claude.com/docs/en/build-with-claude/streaming)
