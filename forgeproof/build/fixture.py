"""Dependency-free local build recipe for the synthetic Python fixture."""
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


def observe_fixture_environment():
    """Capture the narrow environment inputs for the synthetic copy recipe."""
    digest = hashlib.sha256()
    with Path(sys.executable).resolve().open("rb") as handle:
        for block in iter(lambda: handle.read(65536), b""):
            digest.update(block)
    git_version = subprocess.check_output(["git", "--version"], env=_git_env(), text=True).strip()
    return FixtureEnvironment(platform.python_version(), digest.hexdigest(), platform.system(),
                              platform.machine(), platform.release(), git_version)


def run_fixture_build(repository, commit, patch, *, allowed_paths, expected_environment,
                      output_parent, protected_paths=(), recipe="fixture-copy-v1"):
    """Build a fresh synthetic artifact without executing any candidate code."""
    observed = observe_fixture_environment()
    if (type(expected_environment) is not FixtureEnvironment or expected_environment != observed or
            observed.system != "Linux" or observed.machine != "x86_64" or
            sys.version_info[:2] != (3, 12)):
        raise BuildFailure("fixture environment does not match pin")
    if commit != BASE or recipe not in ("fixture-copy-v1", "fixture-empty-control-v1"):
        raise BuildFailure("unsupported fixture base or recipe")
    parent = Path(output_parent)
    if parent.is_symlink() or not parent.is_dir():
        raise BuildFailure("invalid output parent")
    checked, contents = capture_checked_tree(repository, commit, patch, allowed_paths=allowed_paths,
                                              protected_paths=protected_paths)
    if set(contents) != {"next_integer.py"} or contents["next_integer.py"][0] != "100644":
        raise BuildFailure("unexpected fixture source tree")
    root = Path(tempfile.mkdtemp(prefix="forgeproof-build-", dir=parent))
    try:
        source = root / "source"
        output = root / "output"
        source.mkdir(mode=0o700)
        output.mkdir(mode=0o700)
        source_file = source / "next_integer.py"
        with source_file.open("xb") as handle:
            handle.write(contents["next_integer.py"][1])
        source_file.chmod(0o644)
        artifact = output / "next_integer.py"
        if recipe == "fixture-copy-v1":
            with source_file.open("rb") as source_handle, artifact.open("xb") as output_handle:
                shutil.copyfileobj(source_handle, output_handle)
            artifact.chmod(0o644)
        if (set(output.iterdir()) != {artifact} or artifact.is_symlink() or
                not stat.S_ISREG(artifact.stat().st_mode) or stat.S_IMODE(artifact.stat().st_mode) != 0o644):
            raise BuildFailure("declared output missing or invalid")
        data = artifact.read_bytes()
        if data != contents["next_integer.py"][1]:
            raise BuildFailure("artifact differs from verified fixture source")
        return FixtureBuild(root, artifact, hashlib.sha256(data).hexdigest(), checked.patch_digest,
                            checked.final_tree, recipe, observed)
    except BaseException:
        shutil.rmtree(root)
        raise
