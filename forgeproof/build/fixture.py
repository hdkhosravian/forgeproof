"""Controlled fixture build recipe with pinned environment and fresh output roots."""
from __future__ import annotations

import hashlib
import os
import platform
import shutil
import stat
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from .patch import capture_checked_tree

BASE = "82f1f82aa01f327051c621e6bbb4ac0d36a72791"


class BuildFailure(RuntimeError):
    """Raised when a controlled fixture build fails environment, recipe, or output checks."""


@dataclass(frozen=True)
class FixtureEnvironment:
    system: str
    machine: str
    python_version: str
    interpreter_sha256: str
    git_version: str


@dataclass(frozen=True)
class FixtureBuildResult:
    root: Path
    artifact: Path
    artifact_sha256: str
    patch_digest: str
    tree: str
    environment: FixtureEnvironment
    recipe: str


def observe_fixture_environment() -> FixtureEnvironment:
    """Observe the local fixture build/verify environment deterministically."""
    interpreter = Path(sys.executable).resolve()
    interpreter_sha256 = hashlib.sha256(interpreter.read_bytes()).hexdigest()
    git_version = subprocess.check_output(["git", "--version"], text=True).strip()
    return FixtureEnvironment(
        system=platform.system(),
        machine=platform.machine(),
        python_version=platform.python_version(),
        interpreter_sha256=interpreter_sha256,
        git_version=git_version,
    )


def run_fixture_build(
    repository: str | Path,
    commit: str,
    patch: bytes,
    *,
    allowed_paths: Iterable[str],
    protected_paths: Iterable[str] = (),
    expected_environment: FixtureEnvironment,
    output_parent: str | Path,
    recipe: str = "fixture-copy-v1",
    case_sensitive: bool = True,
) -> FixtureBuildResult:
    """Run the controlled fixture build recipe into a fresh output directory."""
    if type(expected_environment) is not FixtureEnvironment:
        raise BuildFailure("expected_environment must be a FixtureEnvironment")
    observed = observe_fixture_environment()
    if observed != expected_environment:
        raise BuildFailure("fixture build environment mismatch")
    if observed.system != "Linux" or observed.machine != "x86_64" or not observed.python_version.startswith("3.12."):
        raise BuildFailure("fixture build requires Linux x86-64 and Python 3.12")

    checked, contents = capture_checked_tree(
        repository,
        commit,
        patch,
        allowed_paths=allowed_paths,
        protected_paths=protected_paths,
        case_sensitive=case_sensitive,
    )

    if recipe not in ("fixture-copy-v1", "fixture-empty-control-v1"):
        raise BuildFailure(f"unsupported fixture build recipe: {recipe}")

    parent = Path(output_parent)
    parent.mkdir(parents=True, exist_ok=True)
    build_root = Path(tempfile.mkdtemp(prefix="fixture-build-", dir=str(parent)))
    try:
        artifact = build_root / "next_integer.py"
        payload = b""
        if recipe == "fixture-copy-v1":
            if "next_integer.py" not in contents:
                raise BuildFailure("expected next_integer.py in checked tree")
            mode, payload = contents["next_integer.py"]
            if mode != "100644":
                raise BuildFailure(f"unexpected artifact mode in tree: {mode}")
            fd = os.open(str(artifact), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
            with os.fdopen(fd, "wb") as handle:
                handle.write(payload)
            os.chmod(artifact, 0o644)
        # fixture-empty-control-v1 emits nothing; only the fresh root is examined, never a sibling.
        try:
            produced = stat.S_ISREG(os.lstat(artifact).st_mode)
        except FileNotFoundError:
            produced = False
        if not produced:
            raise BuildFailure(f"{recipe} produced no declared build artifact")

        return FixtureBuildResult(
            root=build_root,
            artifact=artifact,
            artifact_sha256=hashlib.sha256(payload).hexdigest(),
            patch_digest=checked.patch_digest,
            tree=checked.final_tree,
            environment=observed,
            recipe=recipe,
        )
    except BaseException:
        shutil.rmtree(build_root, ignore_errors=True)
        raise
