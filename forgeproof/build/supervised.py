"""Observe the controlled fixture builder process and its output."""
import base64
import json
import os
import select
import subprocess
import sys
from dataclasses import asdict
from pathlib import Path

from .fixture import BuildFailure, FixtureBuild, FixtureEnvironment
from .tree import _git_env


class FixtureBuildSession:
    """A session owns the subprocess it started; it does not supervise arbitrary writers."""

    def __init__(self, process, job, invocation, environment):
        self.process, self.job, self.invocation, self.environment = process, job, invocation, environment
        self._result = None

    def wait_for_barrier(self, timeout=30):
        if not self.job["hold"]:
            raise BuildFailure("no builder barrier configured")
        ready, _, _ = select.select([self.process.stdout], [], [], timeout)
        if not ready or self.process.stdout.readline().strip() != "READY":
            raise BuildFailure("builder did not reach barrier")

    def release(self):
        if not self.job["hold"] or self.process.poll() is not None:
            raise BuildFailure("builder barrier is not active")
        self.process.stdin.write("\n")
        self.process.stdin.flush()

    def wait(self, timeout=60):
        try:
            return self.process.wait(timeout=timeout)
        except subprocess.TimeoutExpired as exc:
            raise BuildFailure("builder did not finish") from exc

    def result(self):
        if self.process.poll() is None:
            raise BuildFailure("builder writer is still running")
        if self.process.returncode != 0:
            raise BuildFailure("fixture builder failed")
        if self._result is None:
            try:
                value = json.loads(self.process.stdout.read())
                self._result = FixtureBuild(Path(value["root"]), Path(value["artifact"]), value["artifact_sha256"],
                                            value["patch_digest"], value["tree"], value["recipe"],
                                            FixtureEnvironment(**value["environment"]))
            except (ValueError, KeyError, TypeError) as exc:
                raise BuildFailure("invalid builder result") from exc
        return self._result

    def close(self):
        if self.process.poll() is None:
            self.process.kill()
            self.process.wait()
        for stream in (self.process.stdin, self.process.stdout, self.process.stderr):
            if stream is not None and not stream.closed:
                stream.close()


def start_fixture_build(repository, commit, patch, *, allowed_paths, expected_environment,
                        output_parent, protected_paths=(), hold=False):
    """Start the fixed fixture worker with a sanitized environment and no provider credentials."""
    if (type(patch) is not bytes or type(expected_environment) is not FixtureEnvironment or
            type(hold) is not bool):
        raise ValueError("invalid build job")
    job = {"repository": str(Path(repository).resolve()), "commit": commit,
           "patch": base64.b64encode(patch).decode("ascii"), "allowed_paths": sorted(allowed_paths),
           "protected_paths": sorted(protected_paths), "environment": asdict(expected_environment),
           "output_parent": str(Path(output_parent).resolve()), "hold": hold}
    package_root = Path(__file__).resolve().parents[2]
    invocation = (str(Path(sys.executable).resolve()), "-m", "forgeproof.build.fixture_worker")
    env = _git_env()
    env["PYTHONPATH"] = str(package_root)
    process = subprocess.Popen(invocation, cwd=package_root, env=env, stdin=subprocess.PIPE,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        process.stdin.write(json.dumps(job, sort_keys=True) + "\n")
        process.stdin.flush()
    except BaseException:
        process.kill()
        process.wait()
        raise
    return FixtureBuildSession(process, job, invocation, expected_environment)
