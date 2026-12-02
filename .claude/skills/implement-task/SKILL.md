---
name: implement-task
description: Implement a Forgeproof backlog task with minimal scope and evidence.
---

1. Read the task, its predecessors, relevant specification sections, and applicable ADRs. Identify the entry point, invariants, and smallest complete change.
2. Reuse existing code. Keep domain boundaries explicit and external effects behind scoped interfaces. Avoid speculative abstraction.
3. Cover behavior and meaningful failure cases with focused tests. Run relevant checks and inspect the diff.
4. Report the result, evidence, assumptions, and unresolved dependencies. Do not mark an unrun gate as passed.

