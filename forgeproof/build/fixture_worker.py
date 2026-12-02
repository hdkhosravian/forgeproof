"""Trusted subprocess entry point for the dependency-free fixture recipe."""
import base64
import json
import sys
from dataclasses import asdict

from .fixture import FixtureEnvironment, run_fixture_build


def main():
    job = json.loads(sys.stdin.readline())
    result = run_fixture_build(job["repository"], job["commit"], base64.b64decode(job["patch"], validate=True),
                               allowed_paths=job["allowed_paths"], protected_paths=job["protected_paths"],
                               expected_environment=FixtureEnvironment(**job["environment"]),
                               output_parent=job["output_parent"])
    if job["hold"]:
        print("READY", flush=True)
        if sys.stdin.read(1) != "\n":
            raise ValueError("builder barrier was not released")
    print(json.dumps({"root": str(result.root), "artifact": str(result.artifact),
                      "artifact_sha256": result.artifact_sha256, "patch_digest": result.patch_digest,
                      "tree": result.tree, "recipe": result.recipe,
                      "environment": asdict(result.environment)}, sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
