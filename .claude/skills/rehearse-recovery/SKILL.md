---
name: rehearse-recovery
description: Test restart, replay, reservations and publication with deterministic fault fixtures.
---

1. Read authority architecture. List the durable owner of each record and the fault point you intend to control.
2. Use barriers to stop at the named boundary. Preserve the journal and witness or restore exactly the stale state under test. Resume through the normal entry point.
3. Assert receiver effect count, fence decision, reserved exposure and notification count. Compare held and reconciled cases. Preserve unclear outcomes as unknown.
