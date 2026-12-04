"""Supervised fixture build worker lifecycle and exact sealed output capture."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable

from forgeproof.core.canonical import canonical_json
from forgeproof.storage.blobs import BlobStore
from .fixture import BuildFailure, FixtureBuildResult, FixtureEnvironment

_WORKER_CODE_FILES = (
    "forgeproof/__init__.py",
    "forgeproof/build/__init__.py",
    "forgeproof/build/fixture_worker.py",
    "forgeproof/build/fixture.py",
    "forgeproof/build/patch.py",
    "forgeproof/build/tree.py",
)


@dataclass(frozen=True)
class FixtureBuildObservation:
    base: str
    patch_digest: str
    product_tree: str
    sealed_blob: str
    artifact_path: str
    artifact_mode: str
    artifact_length: int
    artifact_sha256: str
    source_sha256: str
    recipe: str
    environment: FixtureEnvironment
    environment_digest: str
    invocation: tuple[str, ...]
    code_digests: tuple[tuple[str, str], ...]
    job_digest: str
    materials_digest: str


def _validate_path_collection(paths: Iterable[str], name: str) -> list[str]:
    if isinstance(paths, (str, bytes)):
        raise ValueError(f"{name} must be a collection of path strings")
    items = list(paths)
    if any(type(p) is not str or not p for p in items):
        raise ValueError(f"{name} must contain non-empty strings")
    return sorted(set(items))


def _compute_code_digests() -> tuple[tuple[str, str], ...]:
    repo_root = Path(__file__).resolve().parents[2]
    pairs: list[tuple[str, str]] = []
    for rel in _WORKER_CODE_FILES:
        data = (repo_root / rel).read_bytes()
        pairs.append((rel, hashlib.sha256(data).hexdigest()))
    return tuple(sorted(pairs))


class FixtureBuildSession:
    """Handle for a supervised fixture build subprocess."""

    def __init__(
        self,
        *,
        process: subprocess.Popen[bytes],
        control_dir: Path,
        job: dict,
        job_digest: str,
        result_path: Path,
        barrier_ready: Path,
        barrier_release: Path,
        invocation: tuple[str, ...],
        code_digests: tuple[tuple[str, str], ...],
    ) -> None:
        self._process = process
        self._control_dir = control_dir
        self.job = job
        self._committed_job_digest = job_digest
        self._result_path = result_path
        self._barrier_ready = barrier_ready
        self._barrier_release = barrier_release
        self._invocation = invocation
        self._code_digests = code_digests
        self._closed = False

    def is_running(self) -> bool:
        return self._process.poll() is None

    def wait_for_barrier(self, timeout: float = 10.0) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self._barrier_ready.exists():
                return
            if self._process.poll() is not None:
                raise BuildFailure("fixture build worker exited before reaching barrier")
            time.sleep(0.01)
        raise BuildFailure("timed out waiting for fixture build barrier")

    def release(self) -> None:
        self._barrier_release.write_text("release\n", encoding="utf-8")

    def wait(self, timeout: float = 30.0) -> int:
        return self._process.wait(timeout=timeout)

    def result(self) -> FixtureBuildResult:
        if self._process.poll() is None:
            raise BuildFailure("fixture build worker is still running")
        if self._process.returncode != 0 or not self._result_path.is_file():
            raise BuildFailure(f"fixture build worker failed with exit code {self._process.returncode}")
        data = json.loads(self._result_path.read_text(encoding="utf-8"))
        if data.get("status") != "OK":
            raise BuildFailure(data.get("error", "fixture build worker failed"))
        root = Path(data["root"])
        if root.parent != Path(self.job["output_parent"]):
            raise BuildFailure("fixture build output is outside its fresh output parent")
        return FixtureBuildResult(
            root=root,
            artifact=Path(data["artifact"]),
            artifact_sha256=data["artifact_sha256"],
            patch_digest=data["patch_digest"],
            tree=data["tree"],
            environment=FixtureEnvironment(**data["environment"]),
            recipe=data["recipe"],
        )

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            if self._process.poll() is None:
                try:
                    self._barrier_release.write_text("release\n", encoding="utf-8")
                except OSError:
                    pass
                self._process.kill()
                self._process.wait(timeout=5)
        finally:
            if self._process.stdout is not None:
                self._process.stdout.close()
            if self._process.stderr is not None:
                self._process.stderr.close()
            shutil.rmtree(self._control_dir, ignore_errors=True)


def start_fixture_build(
    repository: str | Path,
    commit: str,
    patch: bytes,
    *,
    allowed_paths: Iterable[str],
    protected_paths: Iterable[str] = (),
    expected_environment: FixtureEnvironment,
    output_parent: str | Path,
    recipe: str = "fixture-copy-v1",
    hold: bool = False,
    case_sensitive: bool = True,
) -> FixtureBuildSession:
    """Start an isolated fixture build worker subprocess."""
    allowed = _validate_path_collection(allowed_paths, "allowed_paths")
    protected = _validate_path_collection(protected_paths, "protected_paths")
    if type(patch) is not bytes or not patch:
        raise ValueError("patch must be non-empty bytes")
    if type(expected_environment) is not FixtureEnvironment:
        raise ValueError("expected_environment must be a FixtureEnvironment")

    control_dir = Path(tempfile.mkdtemp(prefix="forgeproof-sup-"))
    job_path = control_dir / "job.json"
    result_path = control_dir / "result.json"
    barrier_ready = control_dir / "barrier.ready"
    barrier_release = control_dir / "barrier.release"

    job = {
        "repository": str(Path(repository).resolve()),
        "commit": commit,
        "patch": base64.b64encode(patch).decode("ascii"),
        "allowed_paths": allowed,
        "protected_paths": protected,
        "expected_environment": asdict(expected_environment),
        "output_parent": str(Path(output_parent).resolve()),
        "recipe": recipe,
        "hold": bool(hold),
        "case_sensitive": bool(case_sensitive),
        "barrier_ready": str(barrier_ready),
        "barrier_release": str(barrier_release),
    }
    job_canonical = canonical_json(job)
    job_digest = hashlib.sha256(job_canonical).hexdigest()
    job_path.write_bytes(job_canonical)

    worker_path = str(Path(__file__).resolve().parent / "fixture_worker.py")
    invocation = (sys.executable, "-I", "-S", worker_path, str(job_path), str(result_path))
    code_digests = _compute_code_digests()

    env = {"PATH": os.environ.get("PATH", os.defpath), "LC_ALL": "C"}
    process = subprocess.Popen(
        list(invocation),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
    )
    return FixtureBuildSession(
        process=process,
        control_dir=control_dir,
        job=job,
        job_digest=job_digest,
        result_path=result_path,
        barrier_ready=barrier_ready,
        barrier_release=barrier_release,
        invocation=invocation,
        code_digests=code_digests,
    )


def _read_verified_artifact(result: FixtureBuildResult) -> bytes:
    """Verify the build output directory contains only the exact regular artifact file.

    Traversal is root-relative from an opened directory handle and never follows links.
    """
    root = result.root
    if result.artifact != root / "next_integer.py":
        raise BuildFailure("unexpected artifact location")
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    try:
        directory = os.open(str(root), os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | nofollow)
    except OSError as exc:
        raise BuildFailure("build output root is missing or unsafe") from exc
    fd = -1
    try:
        if os.listdir(directory) != ["next_integer.py"]:
            raise BuildFailure("unexpected files in build output directory")
        try:
            fd = os.open("next_integer.py", os.O_RDONLY | nofollow, dir_fd=directory)
        except OSError as exc:
            raise BuildFailure(f"artifact cannot be opened safely: {exc}") from exc
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise BuildFailure("artifact is not a regular file")
        if st.st_nlink != 1 or st.st_uid != os.geteuid():
            raise BuildFailure("artifact has unexpected hard links or owner")
        if (st.st_mode & 0o777) != 0o644:
            raise BuildFailure(f"artifact mode tampered: {oct(st.st_mode & 0o777)}")
        with os.fdopen(fd, "rb") as handle:
            fd = -1
            data = handle.read()
    finally:
        if fd >= 0:
            os.close(fd)
        os.close(directory)

    if hashlib.sha256(data).hexdigest() != result.artifact_sha256:
        raise BuildFailure("artifact bytes differ from observed build sha256")
    return data


def capture_fixture_build(session: FixtureBuildSession, store: BlobStore) -> FixtureBuildObservation:
    """Verify a stopped fixture build worker's output and seal exact bytes into BlobStore."""
    if not isinstance(session, FixtureBuildSession) or not isinstance(store, BlobStore):
        raise ValueError("invalid session or blob store")
    if session.is_running():
        raise BuildFailure("fixture build worker is still running")

    current_job_digest = hashlib.sha256(canonical_json(session.job)).hexdigest()
    if current_job_digest != session._committed_job_digest:
        raise BuildFailure("fixture build job was mutated after launch")

    result = session.result()
    data = _read_verified_artifact(result)
    sealed = store.seal(store.stage(data))
    if sealed != result.artifact_sha256:
        raise BuildFailure("sealed blob digest mismatch")

    env_digest = hashlib.sha256(canonical_json(asdict(result.environment))).hexdigest()
    materials_payload = {
        "base": session.job["commit"],
        "patch_digest": result.patch_digest,
        "tree": result.tree,
        "recipe": result.recipe,
        "environment_digest": env_digest,
        "job_digest": current_job_digest,
        "code_digests": [[name, dig] for name, dig in session._code_digests],
    }
    materials_digest = hashlib.sha256(
        b"forgeproof.fixture-materials.v1\0" + canonical_json(materials_payload)
    ).hexdigest()

    return FixtureBuildObservation(
        base=session.job["commit"],
        patch_digest=result.patch_digest,
        product_tree=result.tree,
        sealed_blob=sealed,
        artifact_path="next_integer.py",
        artifact_mode="100644",
        artifact_length=len(data),
        artifact_sha256=result.artifact_sha256,
        source_sha256=result.artifact_sha256,
        recipe=result.recipe,
        environment=result.environment,
        environment_digest=env_digest,
        invocation=session._invocation,
        code_digests=session._code_digests,
        job_digest=current_job_digest,
        materials_digest=materials_digest,
    )
