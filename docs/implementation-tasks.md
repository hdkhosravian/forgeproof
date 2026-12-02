# Forgeproof Implementation Tasks

Implement one row at a time using the revised specification. [Forgeproof Engineering Specification v1](specification.md) Each row gives the implementation surface, predecessor IDs, a specific change and an observable acceptance result. The rows are planned until the named check has run on the relevant release and platform. Owner decisions and independently reviewed gate rows are human-owned. A coding model can implement the preceding rows and collect their evidence.

# How to assign one task

Use the [implementation guide](implementation-guide.md) for a task brief and worked examples. The [architecture map](architecture/README.md) routes each task family to its boundary, and the [fixture catalog](acceptance-fixtures.md) defines the named checks.

Give the implementer one row, the cited engineering section and the relevant fixture files. Start with T001 for the reference repository. T003 and T004 are ready in parallel. Use the owner's base selection or a synthetic local fixture. T003 fixes the test entry point for the rest of the backlog. Use actual repository names if an implementation already exists and record the mapping. Preserve existing behavior and versioned contracts. Commit the runnable check with its task, use the normal service entry point for integration assertions, and record the command, expected result, observed result, commit, evidence digest and any blocker. Treat a failing predecessor as a dependency to resolve. Split any row spanning unrelated owners or unplanned architecture into subtasks with the same acceptance outcome.

Use proposed package surfaces `core`, `storage`, `authority`, `runtime`, `gateway`, `build`, `verify`, `delivery`, `plugin`, `search`, `lab`, `evaluation` and `ops`. The reference test entry point is `python -m unittest discover -s tests`. Add documented task-specific selectors and separate PTY, VM, recovery and live integration commands as their first tasks land. Make fixture failures deterministic with explicit barriers and fake clocks. Live provider steps use separate accounts and controlled input only after approval. Keep the fixture known fix and independent assertion out of all solver views.

# S0 Fixture and upstream

| Task | Needs | Implement | Acceptance |
| --- | --- | --- | --- |
| T001 | — | Repository owner records base, target, authorized edit/read scope, reviewer and observable reference defect. Use a synthetic owned fixture until a real repo is nominated. | A Git object resolves by pinned ID and an independent reviewer can state the exact expected behavior and artifact command. |
| T002 | T001 | Verifier writes a driver, private known fix and incomplete fix in a fixture-only store. | Fresh base and incomplete fix fail the designated assertion and private known fix passes. Solver input inventory excludes driver and fixes. |
| T003 | — | Core adds Python 3.12 project metadata, directories and the documented offline test command. | Fresh local environment runs one smoke test with no provider credentials. |
| T004 | — | Lab pins the Harness² archive, license and supplied dependency pins and records the reproduction command. | Fresh Linux Python 3.12 run passes the upstream suite and two-task fake demo, recording output, raw call counts and revision. |
| T005 | T002,T004 | Lab implements the benchmark task/domain/source-view mapping in a small adapter. | Two path-safe task IDs in one domain expose only approved files and stable order. |
| T006 | T005 | Lab implements fake execution, artifact export and redacted trajectory callbacks. | Two offline tasks run both modes, later task sees earlier scoped library entry and no oracle payload appears in the export. |
| T007 | T006 | Lab validates cached summary/artifact identity and restart behavior against both modes. | Restart reuses valid results and reruns the affected task when its adopted output is missing or input changes. |

# S1 Offline vertical slice

| Task | Needs | Implement | Acceptance |
| --- | --- | --- | --- |
| T008 | T003 | Core defines canonical v1 records, digest domains and fixed test vectors. | Reordered JSON keys yield identical bytes, a type change yields a different digest, duplicate keys and invalid values are rejected. |
| T009 | T008 | Core defines owner/delegated authority and controller admission signature scopes. | Valid signed policy admits a fixture task, widened scope and controller-signed replacement criteria are denied. |
| T010 | T009 | Core pins task, epoch, release and role bindings. Provide fake default for offline execution and four declared Haiku preferences. | Fake config runs, unknown route fails and a solver override preserves all other role preferences. |
| T011 | T008 | Storage adds versioned SQLite schema, foreign keys and fixture migrations. | Clean and upgraded stores reconstruct identical record identities and reject dangling references. |
| T012 | T011 | Storage adds append and state CAS with event sequence and duplicate conflict handling. | Two writers race one expected version and exactly one state change commits. |
| T013 | T012,T010 | Controller implements submit with durable intent key, content fingerprint and request/repository binding. | Same caller and key after lost ACK yield one task. Same key with changed text conflicts. Two distinct keys with identical text yield two tasks. |
| T014 | T013 | Controller implements status snapshot and ordered event replay by cursor. | Reconnect sees ordered missed events once and a foreign caller sees no task. |
| T015 | T013 | Controller implements steering and signed amendment transitions. | Ordinary text appends history. Scope amendment requires the right signature and advances only affected contract/plan versions. |
| T016 | T013 | Controller implements cancel, pause and explicit continuation. | Duplicate cancel is idempotent. Continuation opens a new signed finite epoch and prior grants remain fenced. |
| T017 | T008 | Storage implements immutable blob stage, seal and verified read. | Kill before and after seal. Corruption and missing files are detected and no partial blob is read. |
| T018 | T017,T012 | Storage commits blob reference, event and outbox row together after durable seal. | Kill between seal and commit and after commit before response. No dangling reference and stable-key notification has one logical effect. |
| T019 | T010 | Gateway implements deterministic event fixtures and roles with different capabilities. | Tool-capable and text-only fakes emit stable declared results and unsupported role actions are denied. |
| T020 | T019 | Gateway assembles fragmented events, preserves native IDs and validates actions at terminal boundaries. | Partial, duplicate, malformed and unterminated streams cause zero controller tool executions. Valid action executes once. |
| T021 | T013,T019,T002,T017 | Controller fake attempt accepts one fixture proposal and records its patch as a blob. | Normal submit produces one candidate with an exact patch digest. Unsupported mode is denied before attempt. |
| T022 | T021 | Build enumerates Git object paths and modes before checkout. | Case collision for the declared platform, traversal, links, submodules and undeclared LFS objects are rejected. |
| T023 | T022 | Build applies the actual delivered binary-capable patch to a clean base and compares full scope. | Approved edit passes. Protected delete, rename endpoint and mode change fail. |
| T024 | T023 | Build pins a dependency-free recipe, environment and fresh output root for the controlled offline fixture. | A fixture emits the declared output. Build that emits nothing fails despite a stale output seeded elsewhere. |
| T025 | T024,T017 | Build seals exact outputs and records observed builder invocation, environment, material and product digests. | Output type, paths and SHA-256 are checked. A changed byte, extra executable or writer still running prevents capture. |
| T026 | T025 | Build independently reapplies the delivered patch and binds full tested tree before signing the BuildRecord. | Tree A patch with tree B artifact is blocked. An authorized equivalent encoding receives its own patch digest. |
| T027 | T002,T009,T025 | Verify compiles criterion-specific A2 obligations with exact driver definition and subject. | A receipt for an unrelated criterion or lower assurance leaves the required criterion open. |
| T028 | T027 | Verify issues fresh challenge/invocation pairs, launches the sealed artifact and observes the external driver. | Baseline is red, known fix green, and same-named different bytes never execute under the original identity. |
| T029 | T028 | Verify binds signed receipt to exact output, environment, challenge and independently scoped signer. | Replaying a receipt counts once, ordinary attempt completion retains sound receipt, a forged or revoked signer is denied. |
| T030 | T029,T015 | Verify ingests diagnostic evidence and produces typed triage dispositions. | Duplicate closes without extra credit, credible contradiction blocks, approved new criterion yields a new plan. |
| T031 | T023 | Delivery implements authenticated Git ref observation and explicit match/stale/unknown results. | Advance the ref and simulate observation failure. Both block the fresh-target claim. |
| T032 | T026,T029,T030,T031,T018 | Delivery builds a conditional review packet and owner status for holds in the offline authority fixture. | Known fix publishes once, stale target, contradiction or changed subject does not publish. No artifact ID in status acts as a capability. |
| T033 | T032 | Delivery implements scoped packet reads with expiry, withdrawal and per-blob integrity checks. | Reviewer reconstructs tree and hashes subject after attempt shutdown. Foreign reviewer and expired or withdrawn packet fail. |
| T034 | T013,T014 | Controller exposes the v1 protocol on owner-only socket plus fake CLI client. | Submit and replay from the CLI. Unauthenticated process and stale client version are denied before admission. |
| T035 | T034 | Plugin pins the OpenCode binary and exports a TUI entry point from trusted config. | Fresh Linux PTY loads the plugin with no provider credentials and shows disconnected state when service vanishes. |
| T036 | T035 | Plugin replaces home composer, creates/reuses session and persists intent before sending. | Enter invokes Forgeproof once and emits zero native provider prompts. Lost ACK and restart recover the original intent. |
| T037 | T036,T015,T016 | Plugin replaces session composer, executes explicit steer/new/cancel actions and rejects unsupported attachment kinds. | Multiline input, paste, duplicate Enter, distinct sessions and normal cancel produce expected controller transitions. |
| T038 | T037,T033 | Plugin renders controller events and verified packet in a persistent plugin-owned view. | Fresh OpenCode process recovers missed updates and can fetch exact approved bundle in the same session correlation. |
| T039 | T038 | Integration adds whole-flow fake acceptance and negatives at same entry point. | OpenCode submits unseen fixture text, reconnects and retrieves packet. Substitution, scope drift and contradiction each block delivery. Record AT-R01, AT-C02, AT-F01, AT-F11. |

# S2 Authority isolation and assisted Haiku

| Task | Needs | Implement | Acceptance |
| --- | --- | --- | --- |
| T040 | T012 | Architecture chooses journal and high-water witness restore domains, atomic record rules and independent key custody. | Reviewer signs the diagram and failure matrix for DB rollback, journal rollback, witness mismatch and old executor. |
| T041 | T040,T017 | Authority implements monotonic append with durable payload reference and witness acknowledgement. | Same intent replay yields original position. Missing journal tail after acknowledged append freezes the affected authority. |
| T042 | T041,T013 | Authority projects epoch, fence, revocation and task contract from journal. | Restore older DB with still-running prior identity. Stale incarnation and revoked release fail at the resource boundary. |
| T043 | T042 | Authority issues bounded leases with earliest deadline and suspend-aware clock handling. | At exact expiry, disconnect or backward wall-clock jump fails to prolong old authority. |
| T044 | T041,T030 | Authority implements durable evidence intake revision and triaged-through frontier. | Acknowledged contradiction and amended plan survive rollback and hold a previously green candidate. |
| T045 | T044,T032,T043 | Authority moves mailbox commit to journal and binds compare conditions for trust, plan, frontier, epoch and evidence. | Deterministic races on both sides of publish give one ordered result. Post-publish revoke creates one withdrawal. |
| T046 | T045,T033 | Delivery fences read grants and applies independently authorized packet access window. | A pre-expiry publish survives as history. Read during its separate access window succeeds only with current ACL/trust. No new read after revoke. |
| T047 | T041,T018 | Storage inventories journal roots and verifies blobs during replay. Keep automatic GC disabled. | A missing payload freezes its dependents and an unknown journal interval freezes its authority domain. A valid restore preserves all accepted references. |
| T048 | T041,T019 | Authority implements PREPARE reservation, capacity check and stable effect fingerprint. | Race final slot and restore the projection. At most one debit is admitted and the spent slot survives. |
| T049 | T029,T041 | Trust custodian enrolls owner, workload, builder and verifier keys with independent authority scopes and journaled issuance. | Reject packet-supplied root, self-approval and backdated unwitnessed receipt. Validate a genuinely witnessed receipt under interval policy. |
| T050 | T042,T045,T047,T048 | Ops runs journal/projector and mailbox recovery drills through service and read entry points. | Restore with known publish, revocation, spent fake reservation and acknowledged contradiction. No stale read, restored permission or duplicate notification. Record AT-N03, AT-F02, AT-F05, AT-F14. |
| T051 | T043 | Runtime qualifies Linux worker host, image digest and supervisor login/boot path. | Benign fixture runs as intended service identity. Expiry proves VM teardown and a fresh guest lacks the old marker. |
| T052 | T051 | Runtime mounts immutable inputs and quota-bound scratch with scoped tools and denied ambient network. | Synthetic unauthorized mount, endpoint, credential and protected fixture reads fail. CPU, memory, process and disk caps hold. |
| T053 | T052,T043 | Runtime validates terminal event, joined children and committed snapshot, and enforces watchdog. | Orphaned parent, late result and missing checkpoint are incomplete. Controller disconnect mid-command produces observed worker-side teardown. |
| T054 | T053,T026 | Build runs the controlled recipe via qualified supervisor with empty output and sealed capture. | VM result and independently reconstructed patch yield exact manifest. Guest has no signer access. |
| T055 | T052,T028 | Verify separates artifact guest, external driver and signer. | Fake green guest output cannot satisfy the designated independent assertion. Known negative control still fails. Record AT-X1/X2. |
| T056 | T042,T033 | Delivery enforces current view and transitive ACLs for every scoped object read/export. | Same-classification disjoint views cannot read each other's digests, including nested and range access. Revocation invalidates stale view. |
| T057 | T056,T010 | Core binds approved source view and derived-output restrictions to future route and owner import. | Synthetic A+B paraphrase, cached continuation and narrower fallback route fail A-only authorization. Record AT-F03/F15. |
| T058 | T056,T046 | Delivery records scoped authorized read dispatch before byte release and enumerates possible recipients for withdrawal. | Kill during transfer, restore, revoke and verify no new grant plus one notice record for the possible prior recipient. |
| T059 | T035,T034 | Ops installs the controller and plugin as a trusted local user deployment for the first supported OS. | Install and rollback preserve unrelated settings. Known working binary checksum, correct peer identity and missing/conflicting plugin states are documented. |
| T060 | T057,T054,T055,T050,T049,T058,T059 | Owner and reviewer approve assisted data view, official Claude Code setup and live isolation/recovery evidence. | Native owner observes effective Haiku and accepts data scope. Service holds on unauthorized account, unavailable model or unqualified boundary. |
| T061 | T060,T015,T021 | Controller imports owner-submitted patch with task/base/profile observation and immutable digest. | Correct import enters ordinary scope/build checks. Duplicate is idempotent and wrong task/base is rejected. |
| T062 | T061,T039,T046 | Integration runs the assisted Haiku pilot from stock OpenCode with the owner and reviewer. | Successful packet reconstructs after restart, labels execution assisted and reports unknown usage if opaque. Review-only gate denies production merge, other roles and search. |

# S3 Managed Haiku and S4 portability

| Task | Needs | Implement | Acceptance |
| --- | --- | --- | --- |
| T063 | T048,T043 | Gateway claims prepared effects once after projection and live fence at the boundary. | Kill before claim, after claim and after request. A stale worker makes zero dispatches and ambiguous exposure remains reserved. |
| T064 | T063 | Gateway records observed provider ID and typed settlement with APPLIED, ABSENT and UNKNOWN_EFFECT. | Lost ACK is queried where supported, inconclusive result holds capacity, retry occurs only on proven absence or valid provider idempotency. |
| T065 | T057,T020 | Gateway preflights complete native context and brings only typed state to restart. | Trim optional excerpts. Mandatory overflow produces CONTEXT_SHORTFALL with unresolved IDs intact. |
| T066 | T064,T065,T053 | Gateway adds typed scoped tool execution and per-action policy recheck. | Wrong audience, workload, route, task, continuation or grant fails before dispatch. One valid benign round trip completes. |
| T067 | T066 | Gateway qualifies deadlines, backoff, usage and cancellation on deterministic fault fixtures. | Bounded retry records every submission. Partial usage is unknown where unavailable, cancellation blocks late authority and reconciles or holds. Record AT-R04/R05, AT-F06, AT-O3, AT-X6. |
| T068 | T067,T060 | Owner authorizes exact programmable Haiku deployment and bounded exposure. Provider implementer registers effective model and credentials at broker. | Explicit route choice and allowlist pass. Subscription credential import, unknown effective model and silent paid fallback are denied. |
| T069 | T068 | Gateway qualifies real managed solver under live cap. | Capture benign tool round trip, effective identity, quotas, terminal marker, cancellation and settlement disposition. Unsupported operations stay disabled. |
| T070 | T069,T062 | Integration runs managed Haiku fixture through OpenCode and independent verifier. | One approved exact packet and one restart recovery with known/unknown settlement accounted. Solver is the sole enabled role. |
| T071 | T070 | Owner chooses a second authorized native deployment. Register its route and capability profile. | Resolver selects independently by config and rejects unknown catalog ID, wrong data grant and disabled role. |
| T072 | T071,T066 | Gateway reuses the protocol adapter after conformance or adds only the missing adapter. | Text or tool capability, native continuation, usage, cancellation and alias drift match the specific deployment profile. |
| T073 | T072,T070 | Integration runs same fixture and recipient checks with the second profile and route isolation controls. | Same approved packet contract succeeds through distinct session and accounting namespace. Haiku remains available after the alternate is revoked. |

# S5 Search and quality modes

| Task | Needs | Implement | Acceptance |
| --- | --- | --- | --- |
| T074 | T070 | Search stores immutable eligible incumbent and candidate ancestry. | Restart and failed branch preserve the passing incumbent. Shared ancestry/exposure prevents false design-independence credit. |
| T075 | T074,T048 | Search stores novelty/discriminator and reservation before wave admission. | Same failure with renamed hypothesis or different hash receives zero novelty after restart. |
| T076 | T074,T069 | Gateway qualifies proposer, selector and diagnostic test author as individually enabled roles. | Each role runs a bounded operation with its own scope and settlement. Selector can select only an offered candidate. |
| T077 | T075,T076 | Search runs approved diagnostic patch-by-test cells with bounded scheduling. | Base and distinct patches are compared in isolated runs. Missing cell is unknown, malformed test remains diagnostic. |
| T078 | T077,T044 | Search triggers independent reproduction and localized repair from a confirmed counterexample. | Previously green subject is held on credible evidence. Repaired subject has new identity and passes full applicable final plan. |
| T079 | T074,T075 | Search implements high mode feasibility and configured comparison/rank order. | Standard may finish at first pass. High holds without enough distinct verified alternatives and returns deterministic ranking or reasoned tie. |
| T080 | T079,T041 | Evaluation records predeclared confirmation design and consumed look ledger. | All-null fake dataset at fixed seed exercises repeated-look procedure, and spent/aborted looks survive continuation. |
| T081 | T080,T078 | Search implements extreme challenge, applicable axes, powered saturation and independent residual-risk decision. | Seeded material improvement is challenged. Repeated or underpowered wave adds no credit. Expiry with an unmet criterion emits QUALITY_SHORTFALL. |
| T082 | T079 | Search persists bundle edges, exact glue and archived prunes by scoped reason. | Two local winners disagree on shared interface and an archived pair remains recoverable. |
| T083 | T082,T078 | Search reopens archive on shared counterexample and schedules joint implementation under finite budget. | Seeded compatible bundle is rebuilt and independently verified. Insufficient budget reports unexplored combinations. |
| T084 | T081,T083 | Evaluation compares selected/any-correct outcomes versus one attempt under matched conditions. | Report family-clustered uncertainty, failures, workload, intervention and resource costs. Record AT-R02/R06/R07, AT-F07/F09 and AT-M1/M4. |

# S6 Learning evaluation and operations

| Task | Needs | Implement | Acceptance |
| --- | --- | --- | --- |
| T085 | T057,T007 | Lab implements allowlisted trace export and per-run/domain library isolation. | Revoked source, hidden labels, scoped ACL mismatch and dummy credential are excluded from the proposer view. Duplicate names in different domains remain isolated. |
| T086 | T085,T076 | Lab uses pinned scheduler and editor transport for one declarative skill proposal. | Both recursion modes retain distinct typed run IDs and independently count solver, editor, retry and selection activity. |
| T087 | T086 | Lab validates skill schema, exact composition and token/character fit. | Positive trigger activates, similar negative case stays inactive, one induced composition conflict is rejected for only its affected scope. |
| T088 | T085 | Evaluation custodian implements split manifest by family, chronology, duplicates and derivations. | No dev/example/index/trace relatives of sealed cases remain accessible to optimizer. |
| T089 | T088,T041 | Evaluation implements journaled query admission across campaigns and custody-scoped output. | Race duplicate/renamed variants for final slot, spend survives restore and unauthenticated output access fails. |
| T090 | T089,T087 | Evaluation freezes promotion/final protocol and completes a dry leakage/exhaustion exercise. | Failed final that informs redesign retires its confirmation set. Gross small-sample gain never satisfies an unsupported global claim. |
| T091 | T090,T045 | Registry installs independently approved declarative release and scoped canary rollback. | Affected tasks and next eligible task see their intended release. An executable change and self-approval are rejected. |
| T092 | T091,T046 | Registry applies scoped revocation and withdrawal across runtime and mailbox. | Revoke with one task active, one queued and one packet issued. Stale worker cannot dispatch, affected reads stop and unaffected route continues. |
| T093 | T092,T084 | Evaluation runs prospective paired frozen incumbent, refined and matched library-off arms. | Record skill use/misuse, quality and regressions, reviewer outcomes and resource accounting. Promote only within the tested scope. |
| T094 | T047 | Storage adds GC pin/delete arbitration and erasure replay when retention demands it. | Pins race deletion safely, erased restored trace remains unavailable and affected claims are held. Record AT-N04 and AT-C03. |
| T095 | T051,T069,T050 | Ops measures host, build, verifier and gateway capacity separately. | Load above cap queues, verifier reserve stays available and teardown frees quota. Record p95 and limits. |
| T096 | T095,T092 | Ops drills outage, old-controller fencing, compensated restore, signer interval revoke and alias drift. | Live restore proves journal/blob continuity and inaccessible revoked objects. Compromised unwitnessed receipt fails, eligible pre-compromise receipt remains valid. |
| T097 | T038,T062 | Ops packages trusted installation, upgrade and rollback on each OS being offered. | Fresh supported macOS and Ubuntu installs pass PTY, service restart, conflicted plugin detection and existing-settings preservation independently. |

# Additional slices and operational controls

| Task | Needs | Implement | Acceptance |
| --- | --- | --- | --- |
| T098 | T054 | Build adds fetch-only immutable dependency bytes and platform marker validation for repositories needing them. | Approved manifest resolves offline by digest. Missing platform inputs, wrong digest and undeclared fetch block. |
| T099 | T098,T052 | Build requests validated dynamic metadata in a credential-free guest under finite iteration limits where needed. | Benign hook writes guest-local marker only, sees no mirror secret, and undeclared material cannot enter frozen build. |
| T100 | T054,T055 | Build and verify support an additional named subject type such as an OCI platform image or service bundle. | Two platform variants resolve separately. Changed interpreter, image layer or migration order requires new applicable evidence. |
| T101 | T055,T049 | Verify implements approval and independent adverse-condition driver for one A3 task class. | Ordinary unit tests stay insufficient. A controlled external failure blocks the required durable-effect criterion. |
| T102 | T101 | Trust custodian defines incumbent-controlled A4 approval and any policy-required formal evidence on one A4 task class. | Missing expert decision, required proof or independently controlled verifier holds. Challenger cannot approve itself. |
| T103 | T065,T057 | Context adds an immutable scoped source index plus per-attempt overlay invalidation when source search becomes insufficient. | Edited symbol is visible only in its own overlay, stale view does not cross a compartment, p95 memory and retrieval accuracy are measured. |
| T104 | T092,T057 | Registry maps mandatory engineering rules to scoped obligations and records independent compliance observations. | Approved routine refactor proceeds under grant and retains rule obligations across restart. Conflicting mandatory behavior yields a specific clarification. |
| T105 | T096,T058 | Ops validates retention classes and recipient-tracking controls for the deployment. | An expired packet becomes unreadable, a hold preserves the permitted audit material, and restore never reexposes an erased payload. |
| T106 | T096,T097,T093,T104,T105 | Release owner records exact supported role/profile/host/target matrix and operational alarms. | Review of applicable AT results, explicit excluded entry-point denials and tested scoped rollback supports each advertised combination. |
| T107 | T106 | Repository authority owner specifies a future conditional merge interface if enabled. | Destination rejects an advanced predecessor and accepts only an authorized verified tree. Complete AT-N06/X3/M1 merge cases for that release. |

Enable dependency resolution, new artifact types, higher assurance levels and semantic indexing only for scopes needing them. The retention drill covers the broader deployment beyond the first synthetic or single-reviewer fixture.

# Gate evidence to retain

| Gate | Grouped original regression cases |
| --- | --- |
| S0/S1 | AT-R01/R03, AT-N01, AT-C02, AT-F01/F04/F10/F11/F12, AT-S1/S4, AT-O2 |
| S2 | AT-R04/R05 for the exposed simulated tool/worker scope, AT-N02/N03/N05, AT-C01/C03 for enabled trust/data flows, AT-F02/F03/F05/F06/F08/F14/F15, AT-O1/O4/O5, AT-X1/X2/X5 |
| S3/S4 | AT-R04/R05 in live dispatch scope, AT-N02, AT-F02/F06/F13/F15, AT-H6, AT-O3, AT-M3, AT-X6 |
| S5 | AT-R02/R06/R07, AT-F07/F09, AT-S2/S3, AT-M1/M2/M4, AT-H3, AT-X3/X4 |
| S6 | AT-R08/R09, AT-N04/N06 in enabled interfaces, AT-H1/H2/H4/H5, AT-L1/L2/L3/L4, remaining C01/C03 and capacity/restore variants |

Keep implementation rows independent of future feature switches. Release the narrow pilot after applicable S0–S2 checks even if managed access, the second route or bench outcomes are still pending. Before enabling a feature whose case was scoped out, reopen the case and run it on the actual interface. For operations beyond review, require separately granted destination authority. No implementation gate is considered passed from wording in this backlog.

