---
name: verify-delivery
description: Check that a Forgeproof build, receipt and review packet describe the exact tested subject.
---

1. Read the evidence architecture and select the cases named by the task. Record base, patch, tree, artifact, runtime closure and criterion identity.
2. Run the independent driver on baseline and known-good fixtures. Replace one bound value at a time and verify it blocks delivery. Count repeated receipts by invocation.
3. Report observed coverage, unresolved evidence and current target, trust and recipient decisions. A missing mandatory result yields a hold.
