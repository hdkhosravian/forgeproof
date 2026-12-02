---
name: qualify-model-route
description: Qualify one Forgeproof provider deployment, role or stream boundary with deterministic inputs.
---

1. Read client and model boundaries. Pin route, role, capability, effective profile, data scope, usage semantics and budget.
2. Exercise complete, partial, duplicate and malformed streams with a fake endpoint. Test wrong scope and cancellation, counting actions at the destination.
3. For live qualification use only the authorized deployment and exposure. Report unknown usage explicitly and preserve reservation on ambiguous effects.
