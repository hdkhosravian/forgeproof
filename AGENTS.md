# Working on Forgeproof

Forgeproof is an AI-assisted engineering system for producing independently verified software changes. Start with the requested task, [implementation backlog](docs/implementation-tasks.md), relevant [specification](docs/specification.md), and applicable [ADRs](docs/adr/README.md). The application is in early development.

## Working agreement

- Preserve the user's intent, existing behavior, and authorized scope. State assumptions when they matter.
- Implement the smallest cohesive change. Use domain language at boundaries, dependency inversion where it improves testing or isolation, and simple functions before patterns or frameworks. Apply SOLID and DRY to real duplication and responsibilities.
- Model important state and failures explicitly. Validate untrusted inputs at boundaries. Keep credentials, authorization, verifier authority, and candidate execution separate.
- Keep effects idempotent where possible. Record intent before effects and handle retries, concurrency, expiry, partial failure, and unknown outcomes according to the specification.
- Bind claims to exact source, artifact, environment, and independent evidence. A model or candidate cannot approve its own result.
- Add a focused regression test when behavior or a meaningful failure mode changes. Exercise normal entry points and negative cases. Run available checks and report what was not verified.
- Keep changes readable and reviewable. Avoid speculative features, hidden configuration, broad refactors, and unnecessary dependencies. Record consequential architectural decisions as proposed ADRs and retain superseded history.
- For experiments, freeze hypotheses, dataset splits, versions, metrics, and stopping rules before confirmatory results. Protect holdouts and report uncertainty, failures, and total cost. Treat generated material as untrusted.
- Use `.claude/skills/implement-task` for implementation, `review-boundaries` for security and recovery changes, and `research-experiment` for evaluation work when relevant. Any agent can read these workflow instructions. Claude discovers their `SKILL.md` files.
- Use context deliberately. Search narrowly, read the relevant section rather than entire documents, and retain task IDs, decisions, pending effects, test results, and file paths when compacting. Preserve requirements and unresolved risks.

Run `python3 scripts/check_docs.py` for repository documentation changes. As code lands, use its documented formatter, linter, type checker, and tests. Do not claim a planned tool or release gate has passed without evidence.

