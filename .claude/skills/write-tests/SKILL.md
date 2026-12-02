---
name: write-tests
description: Design and implement focused Forgeproof tests with reliable independent oracles.
---

1. Read the task, relevant specification and ADR 0013. Identify the observable claim, entry point and independent expected outcome.
2. Select the smallest useful test scope. Build isolated fixtures with explicit cleanup and deterministic clocks or barriers where needed.
3. Cover the success case and the specific failure or regression. Check state and external effects, including zero effects on denial. Avoid assertions coupled only to private implementation details.
4. For verification claims, keep expected results outside the candidate's control and run a known-failing baseline or equivalent sensitivity control.
5. Run the targeted command and applicable broader checks. Report exact commands, observed outcomes, skipped checks and unresolved flakes.
