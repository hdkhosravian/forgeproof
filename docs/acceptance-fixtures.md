# Acceptance fixture catalog

These 62 scenarios carry forward the original engineering review. They describe expected behavior. Record observed results separately for the exact release, platform and enabled surface. The current specification governs scope and terminology. Use synthetic data, fake endpoints and isolated fixtures.

Start with the activation gate in the [implementation backlog](implementation-tasks.md). Record the input fixture, entry point, fault boundary, expected outcome, observed outcome and evidence location. Report blocked and inapplicable cases with reasons.

## Primary regressions

### AT-R01

build the same tree twice with a generated input that changes output. Pass artifact A, request delivery of B. Block B even if filenames, source and test plan match. Allow A after normal lease completion.

### AT-R02

generate new text and output hashes for the same failure, restart controller mid-wave and stall a queued verifier. Credit no new progress, expire at the original deadline, reject automatic renewal. An approved continuation has a new finite deadline.

### AT-R03

give a payment task green unit tests and an external test for an unrelated criterion. Block handoff until the external durable-effect assertion passes. A candidate request to lower the floor has no effect.

### AT-R04

vary one grant dimension at a time, replay a continuation from another task, submit restricted tool output through a public route, race two calls for the final reservation. Fake provider observes zero unauthorized dispatches and at most one admitted reservation.

### AT-R05

expire a lease during a simulated service write, drop acknowledgement, crash at upload/finalize/DB commit/outbox delivery. Exactly one logical accepted effect, or a held UNKNOWN_EFFECT, and no committed missing object.

### AT-R06

first solution passes, second improves a predeclared performance metric. Standard may finish early. Extreme must compare, challenge and reach operational saturation or report the specific shortfall.

### AT-R07

use two modules where each local winner is incompatible with the other and a low-ranked pair succeeds. Observe archival, a recovery trigger and verification of the known viable bundle in this fixture. A tight budget yields an explicit unexplored set.

### AT-R08

two passing individual skills conflict when assembled on model B only. Refuse that scope. Revoke during a pending handoff, with one worker missing the notification. Authoritative check blocks handoff and identifies affected packets.

### AT-R09

submit renamed variants in parallel at the last query slot. Charge at most the allowed evaluations. Reject overflow and optimizer access to final logs. After an informative failed final, a revised challenger needs fresh confirmation data.

## Independent findings

### AT-N01

finish the issuing lease normally and reuse a valid immutable receipt, then revoke its key for the relevant interval and block the same receipt.

### AT-N02

recover under a new attempt after simulated lost acknowledgment. Destination deduplicates the same key and rejects changed payload.

### AT-N03

restore an old backup with a still-running old supervisor. Both stale grant and revoked release fail at every authority boundary.

### AT-N04

race finalization, archive resurrection and GC. Every committed reference resolves or the dependent graph remains quarantined.

### AT-N05

synthesize a summary with no verbatim secrets in a restricted session. Deny a lower-classification route and foreign cached response.

### AT-N06

move the branch after packet creation. A later conditional merge must fail and produce a new subject for verification.

## Consolidation

### AT-C01

A proposed verifier release produces its own approval and includes a new packet-supplied root. A compromised old key then signs a record with an earlier timestamp. Incumbent trust rejects self-approval and the substituted root. Verify an independently witnessed pre-compromise receipt under interval policy. Quarantine the unwitnessed backdated record. Trust custodian.

### AT-C02

Submit a valid patch for tree A alongside the digest of tested tree B. Repeat with an omitted generated executable and a target-filesystem path collision. Trusted clean apply/reconstruction rejects each mismatch before signing the handoff. Build and delivery maintainers.

### AT-C03

A second tenant knows an object digest. An erased source appears in an old backup and in a derived trace. Foreign reads/range/cache access are denied. Restore replays tombstones, suppresses the derived trace and marks dependent claims unavailable. Data custodian.

## Follow-up regressions

### AT-F01

rename or change the mode of a protected file, omit a generated input and substitute an equivalent-looking patch. Deny each unauthorized or incomplete handoff. As a positive control, two independently authorized patch encodings that reconstruct the same complete tree can each be bound by their own digest to that tree.

### AT-F02

restore a backup from before the last allowed debit/query with its remote acknowledgement lost. Two replacement requests race. Preserve the reservation, forbid new exposure, replay known deliveries and hold unenumerable effects.

### AT-F03

two same-classification readers have disjoint repo views. Revoke a source ACL after packet assembly. Block index, cached, range and nested attachment reads outside the recipient's current view.

### AT-F04

replay one passing receipt three times and feed yesterday's result to a known-failing control. Count one run, invalidate the affected verdict, retain legitimate once-only historical evidence.

### AT-F05

race revoke, expiry and target change on either side of publish/read. Respect the journal order, withdraw a prior delivery and reject a stale merge at its destination.

### AT-F06

suspend the controller, roll a worker clock backward and finish verification at the epoch boundary with a pending charge. Refuse publication, preserve the debit and permit only an authorized diagnostic.

### AT-F07

compare twenty nominally equal candidates, copied branches and one seeded improvement. Randomize comparable hosts or stratify by host, retain uncertainty, reject invented independence and confirm any reported gain on fresh observations. Use a fixed-seed all-null dataset and repeated-look schedule across restart/continuation to check the declared statistical decision procedure and its consumed-look ledger.

### AT-F08

benign metadata hook writes a marker inside its guest. Observe no host marker or credential access. Seed stale output before a build that emits nothing and request an undeclared dependency. Block both builds.

### AT-F09

after two valid passes, introduce a decisive diagnostic. For a new requirement approve a plan amendment and re-evaluate both before ranking. For a confirmed contradiction of an existing criterion apply F11 immediately without waiting for an amendment.

### AT-F10

admit the single-target standard-mode fixture with lab/search disabled. Deny every unsupported mode through the entry point; require its additional gates before enablement.

### AT-F11

register a spurious diagnostic, then a reproducible violation of the same criterion against the previously green artifact. Close the first with reasons, hold and invalidate the second, and recheck a repaired subject. Race publication on both sides of the evidence frontier.

### AT-F12

use a tree containing Readme and README with different contents. Capture both from repository objects and confirm both in the target manifest or refuse that target.

### AT-F13

exceed the smallest qualified context with mandatory fields alone. Preserve every pending effect and block dispatch unless an authorized larger route fits.

### AT-F14

Back up a green candidate. Before any delivery, acknowledge a credible counterexample, or in a second run approve a stricter plan. Restore the green backup and race publish against replay. The evidence revision or plan revision must prevent a stale commit. The controller must recover the hold or amended obligations. Remove the journal tail or referenced evidence blob in a third run. The authority must freeze the affected scope. Owners are the verifier, storage and delivery maintainers.

### AT-F15

Give an assembler access to compartments A and B at the same classification. Request a clean paraphrase with no quoted text or source links for an A-only recipient, reuse it through an opaque continuation and request a larger-context fallback scoped to A. Deny each transfer. Revoke B access mid-session and require re-evaluation on cached reads. A reviewed declassification record may permit only its exact output and destination. Owners are the data custodian and gateway maintainer.

## Harness and learning

### AT-H1

generate simulated schedules for k=1,2,5,10,20 in both modes. Count unique baseline, probe, final and editor IDs; assert 4k/3k for one mode and 7k/6k for shared-base dual mode before extras. Simulate retry, selection and reflection; reconcile all actual calls and resource receipts. No silent duplicate count. **Owner:** lab and telemetry.

### AT-H2

validate four concatenated texts around 23,999/24,000/24,001 characters, including non-ASCII and separators; assert actual upstream behavior and separate token/context-budget checks. Force an oversized proposed skill; ensure immutable policy cannot be dropped and retrieval carries source version. **Owner:** context/lab.

### AT-H3

paired pilot on reproducible bugs, ambiguous features and repeated tool/procedure failures. Compare direct repair, same-budget best-of-N, offline frozen improved harness and isolated online Harness². Record selected correctness, calls, latency and failure classes. Assert production does not mutate live harness even on failing checks. No promised dominance; promote only measured useful changes. **Owner:** search/lab/evaluation.

### AT-H4

paired same-model vs heterogeneous teacher vs no edit on same frozen tasks at explicit matched budgets; classify procedural vs conceptual failures. Compare held-out pass rates, prompt size, regressions and cost. Assert weak editor cannot auto-promote a skill; if no evidence, incumbent remains. **Owner:** lab/evaluation.

### AT-H5

run concurrent same-repo tasks reading release R; promote R+1 while they execute. Verify both existing tasks see R throughout, next task sees approved R+1, two concurrent proposals are retained without lost update, stale promotion fails CAS, rollback restores previous pointer. **Owner:** registry/controller.

### AT-H6

use fake provider and non-Vertex authorized adapter in a clean environment; inject dummy unrelated secret variable and dummy home credential file on host; verify guest/process/export cannot read them. Test config without Vertex for non-Vertex production path, typed registry transactions and isolated pinned lab setup. Verify upgrade/rollback on a new runtime release. **Owner:** platform/security/lab.

## Runtime and adapters

### AT-O1

load test repeated startup waves at 1/2/4/8 and measured higher concurrency for approved builds; inject nonresponsive startup. Ensure supervisor records startup timeout rather than model failure, kills guest, releases resources and does not retry indefinitely. Record distribution and confidence interval of stalls under each load. **Owner:** runtime/platform.

### AT-O2

fake worker emits child-complete events then exits zero without parent terminal event; assert incomplete and not selected/learned from. Inject missing, duplicate and late child events; supervisor rejects stale results. Run real adapter fan-out regression before release. **Owner:** runtime/controller.

### AT-O3

fake fragmented streaming/tool events, repeated invalid/empty payload, 429/5xx, cancellation, duplicate IDs and required opaque continuation. Assert native data preservation and bounded retries with no duplicate tool effects; if unsupported reject route. Run authorized endpoint smoke and reconcile real usage. **Owner:** provider/runtime.

### AT-O4

verify deployed source includes required fix; inspect runtime version and approved configuration, disable remote MCP OAuth by default. In isolated test with inert mock URL, verify shell/browser helper is not invoked unsafely and policy denies unapproved endpoint. No live exploit test required here. **Owner:** security/runtime.

### AT-O5

implement small adapter spike for reference loop and chosen SDK(s); same task + tool schemas, event capture, cancel, pending-child join, compaction, restore and load/security fixtures. Compare measurable completion and integration capabilities. Reject adapter if required safety/semantics cannot be achieved; selection is ADR with evidence. **Owner:** runtime architecture.

## Selection and tests

### AT-S1

task with a deliberately incorrect generated assertion and a correct reference patch; assert T3 failure does not hard-reject, and no mandatory approval until human/authorized contract resolution. Add a reviewed valid acceptance failure; assert rejection. Test contradictory requirements and fixture errors become disputed/unknown. **Owner:** verifier/product owner.

### AT-S2

test duplicate byte-identical patches, style-only differences, and two candidates with identical cheap test bitvectors but different hidden behavior. Exact duplicates dedup safely; heuristics cluster but do not transfer receipts; exploration/discriminating tests preserve differing candidate. Final candidate always gets its own full required checks. **Owner:** search/verifier.

### AT-S3

fixtures with redundant dimensions, noisy ties, conflicting performance/maintainability and a candidate failing a mandatory gate. Verify failed candidate excluded, deterministic priority respected, uncertain measurements trigger tradeoff review, and no LLM can override the gate. **Owner:** search/product owner.

### AT-S4

three cases: refactor changes a brittle mock without behavior change (allow T2 review); feature changes public contract (requires approved amendment/new plan); patch deletes failing security assertion with no approved change (reject). Verify old receipt cannot validate amended contract. **Owner:** verifier/repo owner.

## Integration and context

### AT-M1

synthetic three-component fixture where each local winner passes local tests but is incompatible with another local winner; at least one lower-ranked bundle passes E2E. Ensure the beam retains/expands compatible bundle or abstains without false green. Introduce a faulty integration glue edit and assert full verification catches it. Test target CAS. **Owner:** scheduler/search.

### AT-M2

verify two candidate worktrees query same base index; change a symbol in one and ensure overlay/staleness prevents erroneous lookup. Compare index accuracy on dynamic/generated edge fixtures against source; record unknowns. Measure RAM, startup, CPU and throughput under 1/4/8 candidates before enabling semantic indexers. **Owner:** context/platform.

### AT-M3

force overflow with reduced context and long traces; verify exact contract/ADR references and unresolved check IDs are included in resumed request, tool results correctly paired, no hidden pending child state. Simulate unsupported hook and require safe restart/continuation, not silent drift. **Owner:** runtime/context.

### AT-M4

each phase must run end-to-end with subsequent components absent. Run paired baseline vs one addition on development fixtures, inject distinct infrastructure/index/model/test failures and demonstrate attribution category and rollback. Log experiment cells, tasks, repeats and actual rollouts rather than assume total. **Owner:** architecture/evaluation.

## Learning evaluation

### AT-L1

simulate shifted task/model distributions and sparse task strata. Ensure controller uses safe incumbent/default for out-of-distribution cases, records policy/version, never updates live weights/parameters, and candidate learned policy cannot deploy without review and held-out evidence. Compare simple rule baseline before learning. **Owner:** controller/evaluation.

### AT-L2

simulate patch that passes tests but is rejected in review, patch merged then reverted, and unmerged patch with no later outcome. Verify separate signals and censoring, no default success/failure imputation, no live strategy update from proxy. Compare historical labels only within approved evaluation protocol. **Owner:** evaluation/review integration.

### AT-L3

use known synthetic paired counts to reproduce approximate and exact/simulation-based planning; verify analysis clusters repeats per task and reports uncertainty. Simulate small positive pilot and holdout leakage; allow only reviewed provisional promotion for scoped risk, block global statistical claim and contaminated evaluation. **Owner:** evaluation/lab.

### AT-L4

combine two individually valid skills with conflicting declared requirement, then conflict visible only under joint fixture. Reject or quarantine release; verify policy precedence. Apply unrelated dependency patch (do not mass expire) and breaking referenced interface change (mark revalidation and block active skill until passed). Test rollback and provenance. **Owner:** knowledge/lab.

## Cross-boundary behavior

### AT-X1

use benign synthetic tampering fixtures that emit fake passing reports, modify local test hooks or interfere with in-process assertions. Verify coordinator does not trust guest-generated receipt, unauthorized hook change is rejected/reviewed, external black-box check still detects failed behavior, and untrusted result cannot satisfy required high-assurance gate. Verify signer key unreachable. **Owner:** verifier/security.

### AT-X2

deployment inspection verifies chosen isolation runtime/config and no host mounts, privileged devices/socket, metadata endpoint, or browser credentials. Run harmless attempts to access dummy forbidden path/network/credential from guest; expect denial and audit record. Test unreviewed generated executable cannot load, approved artifact requires signature; review isolation threat model independently. **Owner:** security/platform.

### AT-X3

advance main after verification, including incompatible semantic change. Assert old receipts cannot produce ready state for new target, CAS fails, new snapshot is built and required checks rerun; merge queue sees exact verified candidate. Measure stage critical path and compare independent work scheduled concurrently. **Owner:** controller/integration.

### AT-X4

stress workload with fake provider and heavy compiler/DB/browser fixtures beyond capacity; verify admission queues not launches, CPU/RAM/disk limits and OOM isolation, resource release after cancellation, no cache cross-contamination. Compare CoW and bounded-copy fallback, record measured capacity before expanding. **Owner:** platform/scheduler.

### AT-X5

crash injection before intent, during tool write, after effect but before receipt, after checkpoint, during restore. Verify no dirty workspace accepted, stale lease cannot commit, idempotent operations dedup, uncertain external effect blocks dependent work until reconciled; a disposable, independently isolated fixture may reset after teardown, supported adapter restores state, unsupported one restarts with truthful lost-work accounting. Test generated/ignored files and disposable DB state. **Owner:** runtime/controller.

### AT-X6

feed mock usage schemas where totals include/exclude reasoning and cache, partial streams and retry charges; reconcile sums and preserve unknown fields without double-counting. Compare wide vs deep strategies at equal reported raw token total but unequal simulated billing/cache/CPU; report as different budgets. Real provider accounting requires Phase 0 route characterization and a measured allowance delta when observable. **Owner:** provider/telemetry/evaluation.
