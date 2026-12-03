"""Controlled synthetic fixture build recipe without candidate code execution (T024)."""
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

from .patch import capture_checked_tree
from .tree import _git_env

BASE = "82f1f82aa01f327051c621e6bbb4ac0d36a72791"


class BuildFailure(ValueError):
    """The controlled fixture build did not produce its declared output."""


@dataclass(frozen=True)
class FixtureEnvironment:
    python_version: str
    interpreter_sha256: str
    system: str
    machine: str
    kernel: str
    git_version: str


@dataclass(frozen=True)
class FixtureBuild:
    root: Path
    artifact: Path
    artifact_sha256: str
    patch_digest: str
    tree: str
    recipe: str
    environment: FixtureEnvironment


def observe_fixture_environment() -> FixtureEnvironment:
    """Capture the narrow environment inputs for the synthetic copy recipe."""
    exe = Path(sys.executable).resolve()
    h = hashlib.sha256()
    with exe.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            h.update(chunk)
    git_ver = subprocess.run(
        ["git", "--version"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=_git_env(),
        text=True,
        check=True,
    ).stdout.strip()
    return FixtureEnvironment(
        python_version=platform.python_version(),
        interpreter_sha256=h.hexdigest(),
        system=platform.system(),
        machine=platform.machine(),
        kernel=platform.release(),
        git_version=git_ver,
    )


def run_fixture_build(
    repository: str | Path,
    commit: str,
    patch: bytes,
    *,
    allowed_paths,
    expected_environment: FixtureEnvironment,
    output_parent: str | Path,
    protected_paths=(),
    recipe: str = "fixture-copy-v1",
) -> FixtureBuild:
    """Build a fresh synthetic artifact without executing any candidate code."""
    if not isinstance(expected_environment, FixtureEnvironment):
        raise BuildFailure("expected_environment must be FixtureEnvironment")
    observed = observe_fixture_environment()
    if (
        observed != expected_environment
        or observed.system != "Linux"
        or observed.machine != "x86_64"
        or sys.version_info[:2] < (3, 11)
    ):
        raise BuildFailure("fixture environment does not match pin")

    if commit != BASE or recipe not in ("fixture-copy-v1", "fixture-empty-control-v1"):
        raise BuildFailure("unsupported fixture base or recipe")

    parent = Path(output_parent)
    if parent.is_symlink() or not parent.is_dir():
        raise BuildFailure("invalid output parent")

    checked, contents = capture_checked_tree(
        repository,
        commit,
        patch,
        allowed_paths=allowed_paths,
        protected_paths=protected_paths,
    )

    if set(contents) != {"next_integer.py"}:
        raise BuildFailure("unexpected fixture source tree")
    mode, source_bytes = contents["next_integer.py"]
    if mode != "100644":
        raise BuildFailure("unexpected fixture source tree")

    build_root = Path(tempfile.mkdtemp(prefix="forgeproof-build-", dir=parent))
    try:
        source_dir = build_root / "source"
        output_dir = build_root / "output"
        source_dir.mkdir(mode=0o700)
        output_dir.mkdir(mode=0o700)

        source_file = source_dir / "next_integer.py"
        with source_file.open("xb") as handle:
            handle.write(source_bytes)
        os.chmod(source_file, 0o600)

        artifact_path = output_dir / "next_integer.py"
        if recipe == "fixture-copy-v1":
            with artifact_path.open("xb") as handle:
                handle.write(source_bytes)
            os.chmod(artifact_path, 0o644)

        try:
            st = artifact_path.lstat()
        except OSError as exc:
            raise BuildFailure("declared output missing or invalid") from exc
        if not stat.S_ISREG(st.st_mode) or stat.S_IMODE(st.st_mode) != 0o644 or st.st_nlink != 1:
            raise BuildFailure("declared output missing or invalid")

        with artifact_path.open("rb") as handle:
            produced = handle.read()
        if produced != source_bytes:
            raise BuildFailure("artifact differs from verified fixture source")

        return FixtureBuild(
            root=build_root,
            artifact=artifact_path,
            artifact_sha256=hashlib.sha256(produced).hexdigest(),
            patch_digest=checked.patch_digest,
            tree=checked.final_tree,
            recipe=recipe,
            environment=observed,
        )
    except BaseException:
        shutil.rmtree(build_root, ignore_errors=True)
        raise
