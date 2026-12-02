# Synthetic reference fixture (T001)

This is a synthetic local fixture for development, not an authorization to access or change a real repository. No repository owner or independent reviewer has nominated a real target. Independent review of this contract is **pending**.

- Repository: `base.bundle` in this directory; branch `main`, commit `82f1f82aa01f327051c621e6bbb4ac0d36a72791`. The bundle carries the Git object so the base is portable.
- Target: a new candidate based on that exact commit; no remote publication or merge is authorized by this fixture.
- Solver read scope: the base tree (`next_integer.py`) and this public contract. Edit scope: `next_integer.py` only. Independent drivers, known fixes and incomplete fixes are outside the solver view and are not supplied by T001.
- Artifact/launch command from a checkout: `python3 next_integer.py INTEGER`. The artifact is the checked-out `next_integer.py`; the interpreter is Python 3.12. The intended target is Linux x86-64. Later build tasks must bind exact interpreter and artifact bytes.
- Criterion: for one valid base-10 integer argument, print its mathematical successor in decimal followed by a newline and exit zero. The reference defect is that negative values are printed unchanged: `-1` produces `-1` instead of `0`. A positive example is `4`, which produces `5`. Invalid input must exit nonzero without a numeric success result.
- Reviewer: an independent reviewer is not yet designated; no review or signature is asserted. This fixture is provisional until the appropriate independent reviewer accepts it.

Reconstruct and inspect with `git clone -b main fixtures/reference/base.bundle /tmp/forgeproof-reference` from the Forgeproof root, then `git -C /tmp/forgeproof-reference rev-parse HEAD`. Use a fresh destination. T002 owns the independently controlled driver and negative and positive controls.

`python fixtures/reference/export_solver.py DESTINATION` creates a fresh solver view containing exactly the base source and this public contract. It rejects an existing destination. The verifier fixture store is separately controlled and must not be made available to the solver. Export alone does not provide operating-system isolation; the later runtime must prevent access to the full repository, the verifier store and ambient network. Human review remains pending.

`fake-proposal.patch` is a public synthetic non-solving candidate used for the offline attempt. It changes only descriptive text and intentionally leaves the reference defect in place; it is not the verifier's known fix or an acceptance oracle.
