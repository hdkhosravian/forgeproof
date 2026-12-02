---
name: define-task-contract
description: Turn a Forgeproof backlog row into an implementable contract with explicit inputs and outcomes.
---

1. Copy the task ID and acceptance sentence. Confirm each predecessor against its test or artifact. Record a blocker for missing authority, data or decisions.
2. Identify one entry point, allowed inputs, persistent and external effects, and the intended error or hold. Record explicit exclusions for the task.
3. Write one positive fixture and one meaningful boundary fixture. For side effects count actual calls at the receiver. Read the implementation guide and controller architecture before starting.
