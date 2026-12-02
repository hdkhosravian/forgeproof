# Evidence and delivery

The review packet connects independently checkable records. Scope, identity and current authority are separate predicates. Any failed mandatory predicate blocks eligibility.

```mermaid
flowchart TD
    Base["Pinned Git base"] --> Tree["Reconstructed source tree"]
    Patch["Exact delivered patch"] --> Tree
    Tree --> Build["Observed build record"]
    Materials["Frozen materials and recipe"] --> Build
    Build --> Subject["Sealed artifact and runtime closure"]
    Subject --> Check["Independent verifier invocation"]
    Criterion["Approved criterion and plan"] --> Check
    Check --> Receipt["Committed check receipt"]
    Receipt --> Mailbox["Conditional publication"]
    Authority["Live trust, target and evidence revision"] --> Mailbox
```

1. Enumerate source paths and modes from Git objects before materialization. Check both endpoints of changes and compare the complete base and final tree against policy.
2. Apply the delivered patch to a second clean base and compare the complete resulting tree. Build the first reconstructed tree through a clean recipe. Seal its declared outputs after writers stop.
3. Launch the sealed subject only after digest verification. The independent driver binds its observation to the criterion, environment, invocation and challenge. Keep a failing baseline or sensitivity control and a known-good fixture.
4. Commit observations before evaluating coverage. Eligible evidence binds the exact required subject and definition. A credible contradiction holds the affected subject while triage is open. A confirmed contradiction invalidates eligibility.
5. Compare the current authority, contract, plan, target observation, evidence frontier and coverage at publication. Verify recipient, expiry, trust and current source access at retrieval.

| Evidence change | Outcome the fixture must show |
| --- | --- |
| File name matches and content digest differs | Verification or delivery rejects the substitution |
| Same valid receipt arrives three times | One invocation counts |
| Candidate prints a passing result and independent driver disagrees | Mandatory check fails |
| Driver fails to start | Infrastructure failure recorded separately |
| Credible contradiction arrives before publication | Publication held |
| Revocation wins before read grant | Zero new byte grants |

The signed build record describes observed inputs and outputs. A reproducibility claim needs separately observed matching builds. [SLSA build provenance](https://slsa.dev/spec/v1.2/build-provenance)
