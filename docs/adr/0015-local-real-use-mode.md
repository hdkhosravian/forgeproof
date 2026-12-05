# ADR 0015: Local real-use mode

- Status: Proposed
- Date: 2026-12-05
- Related: [ADR 0001](0001-review-first-delivery.md), [ADR 0003](0003-isolated-verification.md), [ADR 0004](0004-model-routes-and-evaluation.md), [ADR 0008](0008-subject-and-receipt-binding.md), [local setup](../local-setup.md)

## Context

The first lane in ADR 0001 is one synthetic repository, one Linux target, a fake route and an owner-assisted proposal. That proved the records, authority and recovery boundaries, but nothing could run on an ordinary repository, so the system could not be used or judged on real work. The repository owner has now directed that Forgeproof run on real repositories with a real model route, accepting the earlier fixture-only limits as superseded where they conflict.

## Decision

Add a local mode (`forgeproof/local/`, command `forgeproof`) that runs the same stages on any local git repository:

1. **Submit.** The owner key signs a contract: request text, base commit, allowed scope, protected paths and the exact verification commands.
2. **Propose.** A proposer works in a throwaway export of the base commit and returns bytes. It holds no keys and no approval authority. The default proposer is `opencode run`, so any OpenCode provider (for example Claude Agent) is the model route. A patch from a person or another tool is also accepted.
3. **Build.** The builder key signs a record binding the base, patch digest and resulting tree digest. Paths outside scope, protected paths, binary, mode, symlink and reserved (`.git`, `.forgeproof`) changes are held before anything is applied.
4. **Verify.** The verifier key signs a receipt after independently re-applying the patch, requiring the same tree digest, and running the owner's commands on the base tree and on the patched tree in fresh exports with a scrubbed environment, a time limit and capped output. The receipt records whether the checks distinguished the patch (`FIXED`, `NO_REGRESSION`, `FAILED`).
5. **Decide.** The controller key signs `PUBLISHED` or a typed hold. Every stage is an idempotent entry in the authority journal with its witness, so a repeated intent resumes or replays.
6. **Deliver.** A packet directory holds the contract, patch, build record, receipt and decision. `forgeproof verify` rechecks signatures, linkage and the rebuilt tree. `forgeproof apply` applies a verified, published patch to a clean working tree at the same base commit and never commits. Merge stays a human step, as in ADR 0001.

Four distinct role keys are generated per repository under `<git-dir>/forgeproof/keys` (mode 0600; inside `.git`, so never in the working tree or a clone), and a trust file must hold four different public keys.

## Alternatives

Reusing the fixture pipeline unchanged would keep its tight fixture assumptions (one artifact path, a pinned environment). Running checks only inside a VM would give stronger isolation but blocks use on a developer machine. Letting the proposer's own session run the tests would let the candidate vouch for itself, which the specification forbids.

## Consequences

- Forgeproof can be used on real repositories now, with a real model route and real checks.
- **Isolation is a subprocess, not a VM.** The owner's commands and the repository's code run with the user's privileges, on the user's network. Only run it on repositories and commands you trust. The scrubbed environment, time limit and output cap reduce accidents, not malice.
- **Role separation is procedural.** All four keys sit on one machine, so a user with file access can sign any role. The signatures show that the stages ran in order and the artifacts are unchanged, not that independent parties approved them.
- A check is only as good as the owner's commands. `require_baseline_failure` refuses a fix that the checks could not have detected.
- Scratch copies live in the system temp directory, outside the repository, and the proposer gets a scrubbed environment (no inherited API keys or tokens) but your real HOME, because OpenCode needs its configuration and login. A proposer or check that runs code as your user can still read the keys by absolute path; only an OS boundary (container, separate user) would stop that, and local mode does not provide one.
- Proposers see the repository export. Treat model output and repository text as untrusted.

## Validation

`tests/test_local_mode.py` runs real git repositories and subprocess checks: publish and apply, scope and protected holds, unsafe patch forms, failing and hanging checks, tampered packets, replay and resume after a crash, stale and dirty apply, and distinct keys. A live run with the OpenCode proposer on a small repository is recorded in the [local setup guide](../local-setup.md).
