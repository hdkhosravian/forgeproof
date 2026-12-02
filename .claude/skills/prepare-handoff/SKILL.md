---
name: prepare-handoff
description: Record task state for Forgeproof context compaction, restart, or another implementing model.
---

1. Record task ID, commit or diff, applicable ADRs, tests and actual results in a short handoff. Keep exact source and artifact IDs where relevant.
2. Carry pending effect IDs, active scope, evidence holds and the next action. Use durable typed state for authority, budgets and recovery.
3. On resume check the current diff, authorization and unresolved obligations before continuing. Read only the relevant artifacts.
