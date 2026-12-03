"""Child worker entry point for supervised fixture builds (T025)."""
from __future__ import annotations

import base64
import json
import sys
from dataclasses import asdict

from .fixture import FixtureEnvironment, run_fixture_build


def main() -> int:
    raw_line = sys.stdin.readline()
    if not raw_line:
        return 2
    job = json.loads(raw_line)
    env = FixtureEnvironment(**job["expected_environment"])
    result = run_fixture_build(
        job["repository"],
        job["commit"],
        base64.b64decode(job["patch"], validate=True),
        allowed_paths=set(job["allowed_paths"]),
        protected_paths=set(job.get("protected_paths", ())),
        expected_environment=env,
        output_parent=job["output_parent"],
        recipe=job.get("recipe", "fixture-copy-v1"),
    )
    if job.get("hold"):
        sys.stdout.write("BARRIER\n")
        sys.stdout.flush()
        release_line = sys.stdin.readline()
        if release_line.strip() != "RELEASE":
            return 3
    payload = {
        "root": str(result.root),
        "artifact": str(result.artifact),
        "artifact_sha256": result.artifact_sha256,
        "patch_digest": result.patch_digest,
        "tree": result.tree,
        "recipe": result.recipe,
        "environment": asdict(result.environment),
    }
    sys.stdout.write(json.dumps(payload, sort_keys=True) + "\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
