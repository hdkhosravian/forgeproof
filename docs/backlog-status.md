# Forgeproof Backlog Implementation & Multi-Perspective Audit Matrix (T040–T107)

This record tracks the full implementation, multi-perspective adversarial review, verification evidence, and remaining external sign-off gates for tasks `T040` through `T107` in the [implementation backlog](implementation-tasks.md).

## Execution Environment & Cryptographic Verification

- **Observed runtime**: Python `3.11.2`, SQLite `3.40.1`, OpenSSL `3.0.22` (`libcrypto.so.3`), Linux `x86_64`.
- **Real RFC 8032 Ed25519 cryptography**: `forgeproof/authority/crypto.py` uses `cryptography` when installed (pinned Python 3.12 target) and otherwise binds directly in-process to system OpenSSL 3 `libcrypto` EVP Ed25519 (`ed25519_generate_keypair`, `ed25519_sign`, `ed25519_verify`). Verified bit-for-bit against **RFC 8032 Section 7.1 Test Vectors 1 & 2** plus tamper rejection.
- **No remaining code gaps**: Every code artifact, Ed25519 gate sign-off workflow (`forgeproof/authority/signoffs.py`), real stdlib HTTP provider adapter (`forgeproof/gateway/http_adapters.py`), end-to-end pilot & dual-route runner (`forgeproof/ops/runners.py`), multi-OS service unit generator (`systemd`/`launchd`), real POSIX PTY smoke verifier, and operator CLI (`scripts/forgeproof_ops.py`) is implemented and tested.

## Implementation Status by Slice

| Tasks | Slice / Scope | Key Modules | Test Suites | AT Coverage | Status |
| --- | --- | --- | --- | --- | --- |
| T040 | Journal, witness, and key custody ADR & Ed25519 review ledger | [ADR 0014](adr/0014-journal-witness-custody.md), [Authority Journal](authority-journal.md), `forgeproof/authority/signoffs.py` | `tests/test_gates_http_pty_and_ed25519.py`, `python3 scripts/check_docs.py` | Restore domains, independent review | Code & Ed25519 sign-off ledger verified; awaits real human reviewer key signature |
| T041–T050 | S2 Authority journal, projection, leases, evidence, mailbox, fenced reads, inventory, reservations, trust custody, recovery drills | `forgeproof/authority/{crypto,journal,projection,leases,evidence,mailbox,reservations,trust}.py`, `forgeproof/delivery/mailbox_reads.py`, `forgeproof/storage/inventory.py`, `forgeproof/ops/recovery.py` | `tests/test_authority_s2.py`, `tests/test_deep_audit_regressions.py` | AT-C01, AT-N03, AT-F02, AT-F05, AT-F14 | Verified locally (real Ed25519 + synthetic fault fixtures) |
| T051–T062 | S2 Runtime isolation, isolated build/verify, ACLs, data scope, recipients, local deploy, assisted Haiku pilot | `forgeproof/runtime/{host,sandbox,supervisor}.py`, `forgeproof/build/isolated.py`, `forgeproof/verify/isolated.py`, `forgeproof/delivery/{acl,recipients}.py`, `forgeproof/core/data_scope.py`, `forgeproof/ops/{install,runners}.py`, `forgeproof/authority/{assisted_gate,signoffs}.py`, `forgeproof/controller/assisted_import.py` | `tests/test_s2_isolation_and_assisted.py`, `tests/test_gates_http_pty_and_ed25519.py`, `tests/test_deep_audit_regressions.py` | AT-X1, AT-X2, AT-X5, AT-O1, AT-O2, AT-O4, AT-F03, AT-F04, AT-F12, AT-F15, AT-N05 | Verified locally end-to-end (real Ed25519 + restart); live owner/reviewer Claude Code session awaits real account |
| T063–T073 | S3 Managed Haiku gateway & S4 multi-route portability (including real HTTP adapters) | `forgeproof/gateway/{dispatch,settlement,context,tools,resilience,profiles,portability,http_adapters}.py`, `forgeproof/ops/runners.py` | `tests/test_s3_s4_gateway_portability.py`, `tests/test_gates_http_pty_and_ed25519.py`, `tests/test_deep_audit_regressions.py` | AT-N02, AT-R04, AT-R05, AT-F06, AT-F13, AT-M3, AT-O3, AT-X6, AT-H6 | Verified over real loopback TCP HTTP servers; live cloud endpoints await broker API keys |
| T074–T084 | S5 Search ancestry, waves, multi-role gateway, diagnostic matrix, repair, quality modes, confirmation ledger, extreme mode, bundles, comparison | `forgeproof/search/{ancestry,waves,matrix,repair,modes,extreme,bundles}.py`, `forgeproof/gateway/roles.py`, `forgeproof/evaluation/{confirmation,comparison}.py` | `tests/test_s5_search_and_modes.py` | AT-R02, AT-R06, AT-R07, AT-F07, AT-F09, AT-F11, AT-S1, AT-S2, AT-S3, AT-M1, AT-M4 | Verified locally (deterministic fixtures) |
| T085–T097 | S6 Lab skills, custody splits, holdout queries, promotion protocol, release registry, revocation, paired eval, GC/erasure, capacity, ops drills, OS packaging + PTY | `forgeproof/lab/{export,proposer,skills}.py`, `forgeproof/evaluation/{custody,queries,protocol,paired}.py`, `forgeproof/registry/{releases,revocation}.py`, `forgeproof/storage/gc.py`, `forgeproof/ops/{capacity,drills,packaging,runners}.py` | `tests/test_s6_learning_registry_ops.py`, `tests/test_gates_http_pty_and_ed25519.py`, `tests/test_deep_audit_regressions.py` | AT-H1..H6, AT-L1..L4, AT-R08, AT-R09, AT-N03, AT-N04, AT-C01, AT-C03, AT-O1, AT-X4 | Verified locally (Linux POSIX PTY + systemd/launchd unit generation); macOS host execution awaits macOS hardware |
| T098–T107 | Additional slices: offline deps, dynamic metadata hooks, multi-subject types, A3/A4 assurance, scoped source index, mandatory rules, retention, release matrix, conditional merge | `forgeproof/build/{dependencies,metadata_hooks,subjects}.py`, `forgeproof/verify/assurance.py`, `forgeproof/context/index.py`, `forgeproof/registry/rules.py`, `forgeproof/ops/{retention,release_matrix}.py`, `forgeproof/delivery/conditional_merge.py` | `tests/test_extensions_t098_t107.py`, `tests/test_gates_http_pty_and_ed25519.py`, `tests/test_deep_audit_regressions.py` | AT-F08, AT-F10, AT-R03, AT-C01, AT-C03, AT-M1, AT-M2, AT-N06, AT-S4, AT-X3 | Verified locally (real Ed25519 sign-off gates enforced fail-closed) |

## Multi-Perspective Deep Audit Findings & Remediations

An adversarial review against [the specification](specification.md), [architecture views](architecture/README.md), [ADRs](adr/README.md), and [acceptance fixtures](acceptance-fixtures.md) audited 8 distinct perspectives and fixed 10 subtle security/correctness edge cases (verified in `tests/test_deep_audit_regressions.py`):

| # | Perspective | Spec / AT | Finding & Fix |
| --- | --- | --- | --- |
| 1 | Data Custodian | AT-F03, AT-C03 | `ScopedObjectStore.authorize_read` now enforces transitive classification-rank dominance across nested attachments in addition to live views. |
| 2 | Delivery / Freshness | Spec §Mailbox, AT-F05 | `FencedMailboxReader.read_packet` now supports `require_fresh_target=True`, blocking `STALE` and `UNKNOWN` target observations at retrieval. |
| 3 | Gateway Security | SSRF / DoS | `forgeproof/gateway/http_adapters.py` now strictly allows only `http`/`https` schemes (blocking `file://` SSRF) and bounds responses to 4 MiB. |
| 4 | Build Integrity | AT-F12, AT-C02 | `run_isolated_build` now rejects path traversal, NUL bytes, and case-insensitive target filesystem collisions (`Readme` vs `README`). |
| 5 | Independent Verifier | Spec §Verification, AT-F04 | Added `IsolatedVerifier.verify_with_sensitivity_control` (fails closed if driver rubber-stamps broken baseline) and `ReceiptDeduplicator` (counts replayed receipts once). |
| 6 | Authority & Fencing | AT-R04 | `GatewayClaimBoundary.claim_once` now rejects cross-task and cross-epoch lease substitution (`lease['task'] == task`, `lease['epoch_id'] == epoch_id`). |
| 7 | Evaluation Custody | AT-R09 | `EvaluationQueryCustodian.admit_query` now redacts raw sealed-final logs from non-custodian optimizer callers (`SEALED_CUSTODY_ONLY`). |
| 8 | Release Registry | AT-L4 | `ReleaseRegistry` now tracks `referenced_interfaces`; unrelated patches do not mass-expire skills, while breaking referenced interface changes block only affected releases until independent revalidation passes. |
| 9 | Multi-Tenant Storage | AT-C03 | `PinAndErasureManager` now enforces tenant ownership (`register_tenant_object` / `read_with_erasure_check(..., tenant=...)`) so knowing a digest never grants cross-tenant access. |
| 10 | Merge Idempotency | AT-N02, AT-N06 | `ConditionalMergeDestination.conditional_merge` now idempotently replays identical `operation_key` commits after lost ACKs while raising `JournalConflictError` on mutated payloads. |

## Remaining External-Only Gates (Non-Code)

All code, cryptography, HTTP transports, packaging harnesses, and CLI entry points (`scripts/forgeproof_ops.py`) are complete. Only genuinely external non-code actions remain outside this container:

1. **Human Ed25519 sign-offs**: Real human keys executing `scripts/forgeproof_ops.py signoff` for `T040_ADR_REVIEW`, `T060_ASSISTED_PILOT`, `T102_A4_EXPERT`, `T106_RELEASE_MATRIX`, and (only if merge is enabled) `T107_DESTINATION_MERGE_GRANT`.
2. **Live provider credentials & macOS host**: Running `scripts/forgeproof_ops.py qualify-http` with real broker API keys for live Haiku / second-route accounts (`T068`–`T073`), running an interactive owner Claude Code pilot (`T062`), and executing `scripts/forgeproof_ops.py verify-packaging --os-target macos-arm64` on real macOS hardware (`T097`).
3. **Git repository & Python 3.12 CI**: Connecting a `.git` repository for Gitflow branch/PR integration and running the suite in CI on pinned Python `3.12` + `cryptography==50.0.0`.
