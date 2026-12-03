"""Isolated Python (-I -S) worker process for supervised fixture builds."""
from __future__ import annotations

import base64
import json
import os
import sys
import time
from dataclasses import asdict
from pathlib import Path

# Under `python -I -S`, the repository root is not automatically on sys.path.
_REPO_ROOT = str(Path(__file__).resolve().parents[2])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from forgeproof.build.fixture import FixtureEnvironment, run_fixture_build


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        sys.stderr.write("usage: fixture_worker.py <job.json> <result.json>\n")
        return 2
    job_path = Path(argv[1])
    result_path = Path(argv[2])
    try:
        job = json.loads(job_path.read_text(encoding="utf-8"))
        env_dict = job["expected_environment"]
        expected_env = FixtureEnvironment(**env_dict)
        patch = base64.b64decode(job["patch"].encode("ascii"), validate=True)

        result = run_fixture_build(
            repository=job["repository"],
            commit=job["commit"],
            patch=patch,
            allowed_paths=tuple(job["allowed_paths"]),
            protected_paths=tuple(job["protected_paths"]),
            expected_environment=expected_env,
            output_parent=job["output_parent"],
            recipe=job["recipe"],
            case_sensitive=bool(job["case_sensitive"]),
        )

        if job.get("hold"):
            ready_path = Path(job["barrier_ready"])
            release_path = Path(job["barrier_release"])
            ready_path.write_text("ready\n", encoding="utf-8")
            while not release_path.exists():
                time.sleep(0.01)

        payload = {
            "status": "OK",
            "root": str(result.root),
            "artifact": str(result.artifact),
            "artifact_sha256": result.artifact_sha256,
            "patch_digest": result.patch_digest,
            "tree": result.tree,
            "environment": asdict(result.environment),
            "recipe": result.recipe,
        }
        tmp_result = result_path.with_suffix(".tmp")
        tmp_result.write_text(json.dumps(payload, sort_keys=True), encoding="utf-8")
        os.replace(tmp_result, result_path)
        return 0
    except Exception as exc:
        err_payload = {"status": "ERROR", "error": f"{type(exc).__name__}: {exc}"}
        try:
            tmp_result = result_path.with_suffix(".tmp")
            tmp_result.write_text(json.dumps(err_payload, sort_keys=True), encoding="utf-8")
            os.replace(tmp_result, result_path)
        except OSError:
            pass
        sys.stderr.write(f"{type(exc).__name__}: {exc}\n")
        return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
