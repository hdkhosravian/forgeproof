# Forgeproof backlog status (T040–T107)

This page states only what current evidence supports. It replaces an earlier version that claimed a Python 3.11.2 runtime, "no remaining code gaps" and a passed gate state. None of those claims held up: the project pins Python 3.12 (`pyproject.toml`), and the gaps below are real. No implementation gate in the [implementation backlog](implementation-tasks.md) is declared passed here.

## Observed environment

Observed on 2026-12-04 in the `forgeproof-linux` Docker image, run as `linux/amd64` on a macOS arm64 host (emulated):

- Python 3.12.16, SQLite 3.40.1, OpenSSL 3.0.22, `cryptography` 50.0.0, Linux x86_64.
- The host default `python3` is 3.9 and is unsupported. No other interpreter version and no native Linux or native macOS run has been observed.
- No CI configuration exists in the repository, so nothing has run on a pinned CI image.

## Test runs behind this page

Each module was run by name inside that container (`python -m unittest discover -s tests -p <module>.py`) and passed at the moment of the run. Other work was editing the tree at the same time, so treat results as a point-in-time sample. The full suite was not run, and the Node tests, the live OpenCode PTY tests (they need `FORGEPROOF_OPENCODE_BINARY`) and the S0/S1 fixture modules were not part of this audit.

`test_extensions_t098_t107`, `test_audit_s6_extensions_and_release`, `test_gates_http_pty_and_ed25519`, `test_deep_audit_regressions`, `test_adversarial_audit_fixes`, `test_audit_fix_t098_t107_and_gates`, `test_authority_s2`, `test_s2_isolation_and_assisted`, `test_s3_s4_gateway_portability`, `test_s5_search_and_modes`, `test_s6_learning_registry_ops`, `test_audit_s1_submission_and_mailbox`, `test_audit_s2_authority_and_custody`, `test_audit_s3_providers_and_ops`, `test_audit_s4_search_and_bundles`, `test_audit_s5_eval_and_learning`.

`test_adversarial_audit_fixes` failed once mid-audit because another change tightened the assisted gate in `forgeproof/controller/assisted_import.py`; it passed on the later run.

## Slice status

"Unit-tested" means the module exists and its tests pass in the container above. It does not mean the behavior is reachable from a controller, build pipeline or CLI.

| Tasks | Scope | Modules | Status |
| --- | --- | --- | --- |
| T040 | Journal, witness and key custody ADR | [ADR 0014](adr/0014-journal-witness-custody.md), [authority journal](authority-journal.md), `forgeproof/authority/signoffs.py` | Code unit-tested. No real reviewer signature exists. |
| T041–T050 | Authority journal, projection, leases, evidence, mailbox, reads, inventory, reservations, trust, recovery drills | `forgeproof/authority/`, `forgeproof/delivery/mailbox_reads.py`, `forgeproof/storage/inventory.py`, `forgeproof/ops/recovery.py` | Unit-tested with synthetic fixtures. Some trust tests inject an HMAC verifier instead of Ed25519. |
| T051–T062 | Isolation, isolated build and verify, ACLs, data scope, recipients, local deploy, assisted pilot | `forgeproof/runtime/`, `forgeproof/build/isolated.py`, `forgeproof/verify/isolated.py`, `forgeproof/delivery/`, `forgeproof/ops/` | Unit-tested. The "guest" is an in-process callback and sandbox object, not a VM or OS-level isolation. No live owner session. |
| T063–T073 | Gateway and multi-route portability | `forgeproof/gateway/` | Unit-tested, including loopback HTTP servers. No live provider endpoint was exercised. |
| T074–T084 | Search, waves, modes, bundles, comparison | `forgeproof/search/`, `forgeproof/evaluation/` | Unit-tested on deterministic fixtures. |
| T085–T097 | Lab, evaluation custody, registry, revocation, GC, capacity, drills, packaging | `forgeproof/lab/`, `forgeproof/evaluation/`, `forgeproof/registry/`, `forgeproof/storage/gc.py`, `forgeproof/ops/` | Unit-tested. Packaging and PTY ran on Linux only. No macOS host run. |
| T098–T107 | Offline dependencies, metadata hooks, subject types, A3 and A4, scoped index, mandatory rules, retention, release matrix, conditional merge | `forgeproof/build/{dependencies,metadata_hooks,subjects}.py`, `forgeproof/verify/assurance.py`, `forgeproof/context/index.py`, `forgeproof/registry/rules.py`, `forgeproof/ops/{retention,release_matrix}.py`, `forgeproof/delivery/conditional_merge.py` | Library modules unit-tested (`tests/test_extensions_t098_t107.py`, `tests/test_audit_s6_extensions_and_release.py`, `tests/test_audit_fix_t098_t107_and_gates.py`). See the gaps below. |

## T098–T107 audit

Defects found and fixed in this audit, each with a regression test in `tests/test_audit_fix_t098_t107_and_gates.py` that fails on the previous code:

- T098: two approved specs for one name and platform silently resolved to the first. Resolution now raises `AmbiguousDependencyError`.
- T101: `evaluate_a3_gate` skipped signature checks when no `verifier_keys` were passed, so any caller could forge a passing receipt. It now fails closed.
- T102: `evaluate_a4_gate` accepted a challenger-supplied formal-evidence claim with no stored blob and no signed incumbent checker receipt. Both are now required whenever a formal kind is required.
- T103: an overlay edit hid same-name symbols in unedited files, invalidation ignored compartment and source, and `lookup(live_active_sources=...)` could widen the opened view. All three are fixed.
- T104: compliance observations were written but never read back. `RuleObligationRegistry.compliance_status` now reports SATISFIED, VIOLATED or UNOBSERVED per obligation across restart.
- T107: `LocalBareGitConditionalMergeDestination` could move the ref to a commit with the verified tree but unrelated history, and passed caller text to git unchecked. It now rejects non-fast-forward candidates (`REJECTED_NOT_FAST_FORWARD`) and non-hex object ids.

Gaps that remain:

- None of these modules is called from the controller, the build pipeline or `scripts/forgeproof_ops.py`; only `authority/signoffs.py` imports the release matrix. "Undeclared material cannot enter the frozen build" is enforced inside the hook runner only, not in a build. Decision on `scripts/forgeproof_ops.py`: no T098-T107 check is wired there. The dependency resolver and sandbox checks need a staged archive store, a manifest and an in-process hook callable, so a CLI would only wrap the test fixtures. These modules stay library-only.
- T099: the metadata hook now runs in a forked child with a scrubbed environment, its working directory in the guest scratch directory, stdio on `/dev/null`, `RLIMIT_CPU`/`FSIZE`/`NPROC`/`CORE` limits and a hard `SIGKILL` of its process group on timeout. The reply returns as JSON, never pickle. Remaining limits: `fork` shares the parent memory image (not a fresh interpreter or VM), hook closure state does not persist between steps, and the rlimits are best effort per platform. Linux was observed; macOS was not.
- T100: subject identities hash declared digests. Callers may now pass the real bytes (`manifest_bytes`, `layer_blobs`, `binary_bytes`, `service_artifact_bytes`, `migration_blobs`) and the builder rejects bytes that do not hash to the declared digest. Nothing parses an OCI layout or computes the digests itself, and `interpreted_bundle` digests stay unverified.
- T102: `evaluate_a4_gate` trusts its caller to pass the required formal kinds and the incumbent key set.
- T103: `p95_memory_bytes` is a payload-size estimate, not process memory. No production-size accuracy or memory measurement exists.
- T104: rule registration records a `signer_id` string and verifies no signature. Obligations apply to exact scope strings only.
- T105: the retention drill erases and revokes real objects it is given, and `short_packet` and `erasure_required` classes only journal a record.
- T106: `READY` now also requires a passing, release-bound `PrerequisiteEvidence` ref of the expected kind for each of T093, T096, T097, T104 and T105, and the owner sign-off digest binds those refs. The matrix checks kind, release id, outcome and a sha256 digest. It does not open the referenced record or re-run the drill, so the refs are still owner-asserted pointers.
- T107: `receipt_verified` and `verified_tree_digest` on `VerifiedMergeCandidate` are caller assertions, and the grant principal is a caller-supplied string. The destination does not re-verify a receipt. Hosted merge stays gated off.

## Second audit pass (search, registry, extensions)

Tests are in `tests/test_audit_fix2_search_registry_ext.py`. Behavior that changed, with the tests that were updated to match the specification:

- T081: `evaluate_extreme_mode` returns `EXTREME_PENDING` while the epoch is open and `QUALITY_SHORTFALL` only when `expired` (deadline, spend or stagnation limit) is set with an unmet criterion. Two existing tests that expected a shortfall without `expired` now pass `expired=True`.
- T083: a bare boolean joint check yields `NOT_INDEPENDENTLY_VERIFIED` with `bundle.verified == False`. `VERIFIED_BUNDLE` needs trust-custodian evidence, and `author_ids` rejects a verifier that authored a candidate.
- T076: `invoke_selector` requires `eligible_candidate_ids` and refuses, before any provider call, an offer outside it.
- T077: `run_diagnostic_matrix` requires `approved_test_ids` and raises for any other test.
- T078: `reproduce_and_repair` requires `candidate_author_ids` and refuses a reproducer (`signer`) that is one of them.
- T080: each look must extend the previous data-bearing look as an exact prefix (`NonCumulativeLookError`, not charged). Strict growth is not enforced because the design does not declare information spacing.
- T087: trigger patterns are limited to 256 characters, no backreferences and no repeat or alternation nested in an unbounded repeat. Input is matched on its first 16384 characters. This is a structural heuristic, not a linear-time engine.
- T091/T093: when the active release has `canary_percentage < 100` and a previous release exists, `pin_task` routes a task to the canary by `sha256(release_id, task_id) % 100`. One existing test now installs its release at 100 percent so the next task is eligible.

## Second audit pass (gateway, runtime, ops)

Fixed, with regressions in `tests/test_audit_fix2_gateway_runtime_ops.py`:

- T060/T061: `AssistedGateDecision` is still a plain dataclass, so `AssistedImportController` now needs a `GateSignoffLedger` and re-derives the admission from the journaled Ed25519 reviewer sign-off (`verify_t060_decision`). The sign-off metadata binds the evidence digest to every boolean gate input and the observed model. A sign-off without that binding holds.
- T062: `run_assisted_pilot_e2e` derives the gate inputs from probes it runs: sandbox denial probes in a guest (including AT-X2), `run_recovery_drill`, enrolled unrevoked keys and `inspect_deployment` on caller-supplied paths. Owner attestations default to False and `deployment` to None, so the pilot raises `AssistedPilotHeldError` unless they are given. Limits: the isolation probes exercise the in-process sandbox policy (`vm_isolation_provided` is recorded False), and the recovery drill runs on its own temporary journal, not the pilot journal.
- T064/AT-O3: a 200 without a usable payload is held; `SettlementManager.settle(ABSENT)` and a lookup-reported ABSENT release capacity only with `live_incarnation` (else the effect stays `UNKNOWN_EFFECT`).
- T065/T072: `MultiRouteResolver.invoke` always measures the payload it sends; a caller-supplied preflight can only add a shortfall.
- `env:` credential references read only `FORGEPROOF_*` variables or names in the adapter's `env_allowlist` (the `qualify-http` CLI declares its `--api-key-env`).
- `qualify-http` requires `--alias-expires-at-s` (future epoch second) and reports the probe-transcript digest, which now hashes the probe responses rather than only the derived booleans.
- AT-O1: `JobSupervisor.run_job(startup_timeout_s=...)` records `STARTUP_TIMEOUT` (not a model failure) and tears the guest down. `run_job_with_startup_backoff` retries only that status, with exponential backoff and an attempt cap. Not done: the load test at 1/2/4/8 and stall distribution and confidence intervals; the stall signal is the worker's first heartbeat, and an in-process worker thread is abandoned, not killed; subprocess jobs have no startup signal.
- AT-X2: `GuestSandbox.load_executable` denies a guest-written executable unless its digest has a verified reviewer signature. It is a policy gate, not a noexec mount.
- Process cap: `run_subprocess_job` now sets `RLIMIT_NPROC` from `max_processes`. The kernel enforces it per real uid and root bypasses it, so it caps a guest only under its own non-root uid (a cgroup pids limit would be per guest). `GuestSandbox.invoke_tool` quotas are still caller-declared accounting.
- T093: a family-bootstrap lower bound exactly at the floor no longer promotes, and `min_ci95_lower` below 0 is rejected. The T091-T093 fixture in `tests/test_s6_learning_registry_ops.py` had a degenerate lower bound of exactly 0.0 with two families; two more families were added.

## Gate evidence for the nine unreferenced AT IDs

Before this audit these IDs were not referenced by any test or code. Tests are in `tests/test_audit_fix_t098_t107_and_gates.py` unless noted.

| AT | Evidence | What it does not show |
| --- | --- | --- |
| AT-C02 | Isolated build rejects omitted, extra and colliding outputs before signing. A patch for tree A cannot bind a tree-B build (also `tests/test_build_binding.py`). | `run_isolated_build` takes no expected tested-tree digest, so the tree A versus B check exists only on the fixture build path. |
| AT-F01 | Protected rename and mode change: `tests/test_patch_scope.py`. Distinct digests for equivalent encodings: `tests/test_build_binding.py`. Omitted generated output: the AT-C02 test. | Real hosted-repository patch handling. |
| AT-F06 | Backward clock and epoch-boundary publication refused, pending debit survives projection rebuild, diagnostic intake still works. | No single controller suspend flow. `EvidenceLedger.intake` accepts any signer string, so "authorized diagnostic" is not enforced. |
| AT-F08 | Hook marker stays in guest scratch, undeclared dependency and credential requests block, stale output cannot satisfy an empty build. | The hook-to-build sequencing lives in the test, not in product code. See T099. |
| AT-L1 | Out-of-distribution tasks are excluded from rates and flagged. Sparse strata cannot promote. Self-approved and executable releases are refused. | No controller selects an incumbent policy at runtime. `ReleaseRegistry.install_release` does not require held-out evidence. |
| AT-L2 | Test pass, review rejection, revert and censored outcomes stay separate and nothing is imputed. A revert blocks promotion. | No live strategy-update path exists to check against. |
| AT-N01 | A real Ed25519 receipt stays valid after its lease completes, then fails once its key is revoked for the interval. Fixture receipt tests also cover revocation. | |
| AT-O3 | Bounded retries on 429 and 5xx, cancellation holds, fragmented and duplicate tool events run the effect once (also `tests/test_stream_gateway.py`). | An HTTP 200 with a missing or empty payload is now held as `UNKNOWN_HELD`, not applied. No authorized endpoint smoke or real usage reconciliation. |
| AT-O5 | None. | Needs an SDK adapter spike, load and security fixtures, and a selection ADR with evidence. None exists. |

The other gate IDs are referenced mostly in module docstrings rather than test names, because tests are labelled by task number. Whether each has a real test through a real entry point was not audited ID by ID.

## Second audit pass (authority, delivery, plugin, transport, install)

- Publish requires receipts with independently witnessed issuance from an unrevoked verifier key, bound to the task. Coverage is derived from receipts against the contract criteria; `verdict_covered=True` is ignored and no custodian gives `HOLD_COVERAGE`.
- PREPARE enforces the earliest of request, lease and epoch deadline. Pool limits are journaled.
- A pending new requirement holds publish (`HOLD_EVIDENCE_FRONTIER`). `EvidenceLedger(trust=...)` requires a signed intake; without `trust` intake is unauthenticated because `search/repair.py` calls it that way.
- Packet reads deny when a receipt signer is revoked or a diagnostic recorded after publish holds the subject. `acl_check` must be callable.
- Controller errors carry typed codes (`STALE_VERSION`, `CONFLICT`, `DENIED`, `INVALID`, `UNAVAILABLE`). The plugin retries only transient failures and records a rejected action otherwise. Plugin flow logic is in `flows.mjs`/`controller.mjs` and tested without the OpenCode binary.
- `forgeproof/transport/unix.py` reads peer identity with `SO_PEERCRED` on Linux and `LOCAL_PEERCRED` on Darwin and fails closed elsewhere. The Darwin path ran only through the host's Python 3.12 socket tests and crafted-bytes tests.
- `install_trusted_user_deployment` now requires, by default, that the checksum equal the pinned OpenCode binary checksum for the platform. `opencode-pin.json` has Linux x64 checksums only, so a macOS install fails closed as not qualified until a verified macOS checksum is recorded. Fixtures installing a stand-in binary pass `pin=None` explicitly, as does `ops/packaging.py` (its lifecycle uses a stand-in), so those paths do not prove the pinned binary (`tests/test_install_pin.py`).
- `TrustCustodian` requires authenticated custodians by default. `TrustCustodian.install_manifest` (CLI `install-trust-manifest`) installs the independently supplied `forgeproof.trust-manifest.v1` JSON on an empty trust table (replay-safe, conflicting manifests rejected); later enroll/revoke need signed custodian requests (CLI `revoke-key` now takes `--custodian-private-key-hex`). Fixtures that exercise other behavior pass `require_authenticated_custodian=False`. The manifest file itself is trusted by where it is installed; nothing here signs or distributes it (`tests/test_trust_manifest.py`).

Still open after the second pass:

- A caller-asserted `target_status` is accepted when no target observer is configured.
- T060 gate decisions are verified against a journaled reviewer sign-off, but no real reviewer sign-off exists.
- T098-T107 modules are library-only and are not wired into the controller or CLI.

## Latest full-suite result

`scripts/run_linux_tests.sh` (linux/amd64 container, Python 3.12, node 20, `cryptography==50.0.0`, run under emulation on an arm64 macOS host, with the pinned OpenCode v1.19.6 Linux x64 binary supplied through `FORGEPROOF_OPENCODE_BINARY`): 509 tests, OK, 2 skipped (the pinned Harness² source check, which needs that archive on `PYTHONPATH`, and the kernel fork-refusal check, which needs a non-root uid). The binary was downloaded from the upstream release and both its archive and executable hashes matched `plugin/forgeproof/opencode-pin.json` (`scripts/dev_setup.sh`). With it, `test_opencode_pty.py` and `test_home_composer_pty.py` ran and passed: a fresh PTY loads the plugin with no credentials and shows disconnection, and a dropped acknowledgement recovers one task with zero native messages. `python3 scripts/check_docs.py` passes. Without the binary, those two tests skip. The suite does not pass on a bare macOS host, because the fixtures are Linux x86_64 only. See [the local setup guide](local-setup.md).

## External prerequisites not satisfied

1. Human Ed25519 sign-offs for `T040_ADR_REVIEW`, `T060_ASSISTED_PILOT`, `T102_A4_EXPERT`, `T106_RELEASE_MATRIX` and, if merge is enabled, `T107_DESTINATION_MERGE_GRANT`. `scripts/forgeproof_ops.py signoff` exists, and no real sign-off has been recorded.
2. Live provider credentials for `qualify-http`, a reviewed macOS OpenCode checksum in the pin file, and macOS hardware for `verify-packaging --os-target macos-arm64`.
3. A CI run on pinned Python 3.12 with `cryptography==50.0.0`.
