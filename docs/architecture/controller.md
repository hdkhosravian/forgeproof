# Controller and local slice

The Python controller owns task transitions. Its CLI and socket adapters authenticate, parse and translate input. The core applies domain rules to typed input and explicit time. Storage commits decisions and projects status. Build, verifier and gateway adapters own their respective effects. Keep these responsibilities inside the pilot application unless an independent trust or restore boundary requires a separate identity or process.

```mermaid
flowchart LR
    Client["CLI or OpenCode"] --> Transport["Authenticated adapter"]
    Transport --> Core["Task transitions"]
    Core --> Store["Projection and events"]
    Core --> Ports["Build, verify and model interfaces"]
    Ports --> Fake["Deterministic fixtures in offline slice"]
    Ports --> Live["Qualified boundaries when enabled"]
```

| Operation | Fixture input | Observable result |
| --- | --- | --- |
| Submit | Same principal and intent, same canonical request | Original task and committed response, one task |
| Submit | Same principal and intent, changed request | Conflict, zero new tasks |
| Submit | Same text with a new intent | Distinct task |
| Replay | Authorized cursor after event 2 | Authorized events in order after event 2 |
| Replay | Current principal lacks task access | Denial without snapshot or events |
| Continue | Approved scoped continuation before work resumes | A new finite epoch, old execution grants fenced |

At T003 use the agreed Python entry point and standard-library test discovery. T008 adds typed record validation and golden byte vectors. T011–T013 can introduce durable storage and request deduplication in order. Connect a fake provider before doing integration with a real provider. At the offline gate, verify the ordinary entry point from submission through packet retrieval with synthetic input.

Keep task outcome, execution eligibility, effect reconciliation and mailbox access distinct. A lease ending affects execution. A successful publication remains in history. Current packet access depends on its independent policy and evidence.
