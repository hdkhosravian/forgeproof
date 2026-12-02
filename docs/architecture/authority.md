# Authority and recovery

The authority journal orders externally meaningful decisions. SQLite serves a rebuildable operational view. The independent witness anchors acknowledged positions. The resource owner validates the live fence at claim time. A client acknowledgment or local status row cannot establish that a remote side effect occurred.

```mermaid
sequenceDiagram
    participant J as Authority journal
    participant W as Independent witness
    participant P as Local projection
    participant R as Resource owner
    J->>J: Persist preparation and reserve exposure
    J->>W: Anchor acknowledged journal position
    J->>P: Commit prepared operation view
    R->>J: Claim once with current fence
    R->>R: Dispatch within allowed scope
    R->>J: Record settlement or uncertainty
```

| Stop point | Evidence on restart | Expected decision |
| --- | --- | --- |
| Before durable preparation | No eligible preparation | No dispatch |
| After prepare, before projection | Valid recognized preparation | Replay projection before evaluating claim |
| After projection, before claim | Unclaimed preparation and current fence | At most one successful claim |
| After claim, before external response | Outcome could be ambiguous | Reconcile or hold exposure |
| After mailbox commit, before notice | Committed decision with stable notice key | Resume notice without a second logical publication |
| Witness ahead of available journal | Missing acknowledged interval | Keep affected authority frozen |

The exact journal and witness acknowledgement protocol is a T040 deliverable. Document which store can fail or roll back independently, the acknowledged watermark, how a torn update is detected, and how recovery resumes. Use a two-store fault fixture before qualifying a real deployment.

After restoring stale state, freeze protected access and dispatch, establish a new authoritative incarnation, validate witness and journal continuity, verify required blobs, and replay through the head before admitting work. A lost response stays unknown until authoritative evidence resolves it. Expired and revoked executors cannot dispatch or publish.
