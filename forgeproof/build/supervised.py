"""Supervised child-process fixture builder and sealed output capture (T025)."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import select
import stat
import subprocess
import sys
import time
from dataclasses import asdict, dataclass
from pathlib import Path

from forgeproof.core.canonical import canonical_json
from forgeproof.storage.blobs import BlobStore

from .fixture import BuildFailure, FixtureBuild, FixtureEnvironment, observe_fixture_environment
from .patch import capture_checked_tree
from .tree import _git_env

_MAX_ARTIFACT_BYTES = 16 * 1024 * 1024
_CODE_FILES = (
    "forgeproof/__init__.py",
    "forgeproof/build/__init__.py",
    "forgeproof/build/fixture_worker.py",
    "forgeproof/build/fixture.py",
    "forgeproof/build/patch.py",
    "forgeproof/build/tree.py",
)


@dataclass(frozen=True)
class FixtureBuildObservation:
    invocation: tuple[str, ...]
    environment: FixtureEnvironment
    code_digests: tuple[tuple[str, str], ...]
    environment_digest: str
    job_digest: str
    materials_digest: str
    recipe: str
    base: str
    base_tree: str
    product_tree: str
    patch_digest: str
    source_sha256: str
    artifact_path: str
    artifact_mode: str
    artifact_length: int
    artifact_sha256: str
    sealed_blob: str


class FixtureBuildSession:
    """A session owns the subprocess it started; it does not supervise arbitrary writers."""

    def __init__(
        self,
        process: subprocess.Popen[str],
        job: dict,
        invocation: tuple[str, ...],
        environment: FixtureEnvironment,
        code_digests: tuple[tuple[str, str], ...],
    ) -> None:
        self._process = process
        self.job = job
        self.invocation = invocation
        self.environment = environment
        self.code_digests = code_digests
        self._barrier_reached = False
        self._released = False
        self._stdout_payload: str | None = None
        self._stderr_text: str = ""
        self._result: FixtureBuild | None = None

    def wait_for_barrier(self, timeout: float = 30.0) -> None:
        if self._barrier_reached:
            return
        if not self.job.get("hold"):
            raise BuildFailure("session was not started with hold=True")
        assert self._process.stdout is not None
        fd = self._process.stdout.fileno()
        ready, _, _ = select.select([fd], [], [], timeout)
        if not ready:
            raise BuildFailure("timed out waiting for builder barrier")
        line = self._process.stdout.readline()
        if line.strip() != "BARRIER":
            raise BuildFailure("builder did not reach barrier")
        self._barrier_reached = True

    def release(self) -> None:
        if self._released:
            return
        if self._process.stdin is None or self._process.stdin.closed:
            raise BuildFailure("builder stdin closed")
        self._process.stdin.write("RELEASE\n")
        self._process.stdin.flush()
        self._process.stdin.close()
        self._released = True

    def wait(self, timeout: float = 60.0) -> int:
        if self._process.poll() is not None and self._stdout_payload is not None:
            return int(self._process.returncode)
        if self.job.get("hold") and not self._released:
            raise BuildFailure("builder still held at barrier")
        if self._process.stdin is not None and not self._process.stdin.closed:
            try:
                self._process.stdin.close()
            except OSError:
                pass
        deadline = time.monotonic() + timeout
        out_chunks: list[str] = []
        assert self._process.stdout is not None
        while self._process.poll() is None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                self._process.kill()
                self._process.wait(timeout=5)
                raise BuildFailure("builder timed out")
            ready, _, _ = select.select([self._process.stdout.fileno()], [], [], min(0.2, remaining))
            if ready:
                line = self._process.stdout.readline()
                if line:
                    out_chunks.append(line)
        rest_out = self._process.stdout.read()
        if rest_out:
            out_chunks.append(rest_out)
        if self._process.stderr is not None:
            self._stderr_text = self._process.stderr.read()
        self._stdout_payload = "".join(out_chunks).strip()
        return int(self._process.returncode)

    def result(self) -> FixtureBuild:
        if self._process.poll() is None:
            raise BuildFailure("builder process is still running")
        if self._stdout_payload is None:
            self.wait()
        if self._process.returncode != 0:
            raise BuildFailure("builder exited with non-zero status")
        if self._result is None:
            try:
                data = json.loads(self._stdout_payload or "")
                env = FixtureEnvironment(**data["environment"])
                self._result = FixtureBuild(
                    root=Path(data["root"]),
                    artifact=Path(data["artifact"]),
                    artifact_sha256=data["artifact_sha256"],
                    patch_digest=data["patch_digest"],
                    tree=data["tree"],
                    recipe=data["recipe"],
                    environment=env,
                )
            except (KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
                raise BuildFailure("invalid builder output payload") from exc
        return self._result

    def close(self) -> None:
        if self._process.poll() is None:
            try:
                self._process.kill()
                self._process.wait(timeout=5)
            except OSError:
                pass
        for stream in (self._process.stdin, self._process.stdout, self._process.stderr):
            if stream is not None and not stream.closed:
                try:
                    stream.close()
                except OSError:
                    pass


def _builder_code_digests() -> tuple[tuple[str, str], ...]:
    repo_root = Path(__file__).resolve().parents[2]
    digests: list[tuple[str, str]] = []
    for rel in sorted(_CODE_FILES):
        path = repo_root / rel
        if path.is_symlink() or not path.is_file():
            raise BuildFailure(f"missing builder source file: {rel}")
        digests.append((rel, hashlib.sha256(path.read_bytes()).hexdigest()))
    return tuple(digests)


def start_fixture_build(
    repository: str | Path,
    commit: str,
    patch: bytes,
    *,
    allowed_paths,
    expected_environment: FixtureEnvironment,
    output_parent: str | Path,
    protected_paths=(),
    hold: bool = False,
) -> FixtureBuildSession:
    """Start the controlled fixture build worker in an isolated Python child process."""
    if isinstance(allowed_paths, (str, bytes)) or not isinstance(allowed_paths, (set, frozenset, list, tuple)):
        raise ValueError("allowed_paths must be a non-string collection")
    if isinstance(protected_paths, (str, bytes)) or not isinstance(protected_paths, (set, frozenset, list, tuple)):
        raise ValueError("protected_paths must be a non-string collection")
    if not isinstance(expected_environment, FixtureEnvironment):
        raise ValueError("expected_environment must be FixtureEnvironment")
    if type(patch) is not bytes or not patch:
        raise ValueError("patch must be non-empty bytes")
    if type(hold) is not bool:
        raise ValueError("hold must be bool")

    repo_root = str(Path(__file__).resolve().parents[2])
    code_digests = _builder_code_digests()
    observed_env = observe_fixture_environment()

    job = {
        "repository": str(Path(repository).resolve()),
        "commit": commit,
        "patch": base64.b64encode(patch).decode("ascii"),
        "allowed_paths": sorted(allowed_paths),
        "protected_paths": sorted(protected_paths),
        "expected_environment": asdict(expected_environment),
        "output_parent": str(Path(output_parent).resolve()),
        "recipe": "fixture-copy-v1",
        "hold": hold,
    }
    snippet = "import sys; sys.path.insert(0, sys.argv[1]); from forgeproof.build.fixture_worker import main; raise SystemExit(main())"
    invocation = (sys.executable, "-I", "-S", "-c", snippet, repo_root)

    env = _git_env()
    env["PYTHONNOUSERSITE"] = "1"
    env["PYTHONDONTWRITEBYTECODE"] = "1"

    proc = subprocess.Popen(
        list(invocation),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        text=True,
        close_fds=True,
    )
    assert proc.stdin is not None
    proc.stdin.write(json.dumps(job, sort_keys=True) + "\n")
    proc.stdin.flush()
    if not hold:
        proc.stdin.close()
    return FixtureBuildSession(proc, job, invocation, observed_env, code_digests)


def capture_fixture_build(session: FixtureBuildSession, store: BlobStore) -> FixtureBuildObservation:
    """Verify the finished controlled worker's one declared output and seal it."""
    if not isinstance(session, FixtureBuildSession) or not isinstance(store, BlobStore):
        raise ValueError("invalid capture inputs")
    result = session.result()
    if result.recipe != "fixture-copy-v1":
        raise BuildFailure("unexpected recipe")

    current_env = observe_fixture_environment()
    current_code = _builder_code_digests()
    if (
        current_env != session.environment
        or result.environment != session.environment
        or current_code != session.code_digests
        or session.invocation[1:4] != ("-I", "-S", "-c")
    ):
        raise BuildFailure("builder invocation, code or environment changed")

    expected_parent = Path(session.job["output_parent"]).resolve()
    root_path = result.root
    if (
        root_path.is_symlink()
        or not root_path.is_dir()
        or not root_path.name.startswith("forgeproof-build-")
        or root_path.parent.resolve() != expected_parent
    ):
        raise BuildFailure("invalid output root")

    output_dir = root_path / "output"
    if output_dir.is_symlink() or not output_dir.is_dir():
        raise BuildFailure("invalid output root")

    inventory = sorted(p.name for p in output_dir.iterdir())
    if inventory != ["next_integer.py"]:
        raise BuildFailure("unexpected output inventory")

    artifact = output_dir / "next_integer.py"
    if artifact != result.artifact:
        raise BuildFailure("unexpected output inventory")

    try:
        fd = os.open(artifact, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError as exc:
        raise BuildFailure("cannot read declared artifact") from exc

    try:
        st_before = os.fstat(fd)
        if (
            not stat.S_ISREG(st_before.st_mode)
            or stat.S_IMODE(st_before.st_mode) != 0o644
            or st_before.st_nlink != 1
        ):
            raise BuildFailure("invalid artifact type or mode")
        if st_before.st_size > _MAX_ARTIFACT_BYTES:
            raise BuildFailure("artifact exceeds fixture limit")
        with os.fdopen(fd, "rb", closefd=False) as handle:
            raw = handle.read(_MAX_ARTIFACT_BYTES + 1)
        if len(raw) > _MAX_ARTIFACT_BYTES:
            raise BuildFailure("artifact exceeds fixture limit")
        st_after = os.fstat(fd)
        if (
            st_after.st_ino != st_before.st_ino
            or st_after.st_dev != st_before.st_dev
            or st_after.st_size != st_before.st_size
            or st_after.st_mtime_ns != st_before.st_mtime_ns
            or st_after.st_nlink != 1
        ):
            raise BuildFailure("artifact changed while reading")
    finally:
        os.close(fd)

    try:
        patch_bytes = base64.b64decode(session.job["patch"], validate=True)
        checked, contents = capture_checked_tree(
            session.job["repository"],
            session.job["commit"],
            patch_bytes,
            allowed_paths=set(session.job["allowed_paths"]),
            protected_paths=set(session.job["protected_paths"]),
        )
    except Exception as exc:
        raise BuildFailure(f"cannot reconstruct checked tree: {exc}") from exc

    if set(contents) != {"next_integer.py"}:
        raise BuildFailure("artifact or observed materials do not match")
    expected_mode, expected_bytes = contents["next_integer.py"]
    artifact_sha = hashlib.sha256(raw).hexdigest()
    source_sha = hashlib.sha256(expected_bytes).hexdigest()

    if (
        expected_mode != "100644"
        or raw != expected_bytes
        or artifact_sha != result.artifact_sha256
        or checked.final_tree != result.tree
        or checked.patch_digest != result.patch_digest
    ):
        raise BuildFailure("artifact or observed materials do not match")

    sealed_blob = store.seal(store.stage(raw))
    if sealed_blob != artifact_sha or store.read(sealed_blob) != raw:
        raise BuildFailure("sealed product mismatch")

    environment_digest = hashlib.sha256(canonical_json(asdict(session.environment))).hexdigest()
    job_digest = hashlib.sha256(canonical_json(session.job)).hexdigest()
    materials_obj = {
        "base": session.job["commit"],
        "base_tree": checked.base_tree,
        "tree": checked.final_tree,
        "patch": checked.patch_digest,
        "source": source_sha,
        "builder_code": [[name, digest] for name, digest in session.code_digests],
    }
    materials_digest = hashlib.sha256(canonical_json(materials_obj)).hexdigest()

    return FixtureBuildObservation(
        invocation=session.invocation,
        environment=session.environment,
        code_digests=session.code_digests,
        environment_digest=environment_digest,
        job_digest=job_digest,
        materials_digest=materials_digest,
        recipe=result.recipe,
        base=session.job["commit"],
        base_tree=checked.base_tree,
        product_tree=checked.final_tree,
        patch_digest=checked.patch_digest,
        source_sha256=source_sha,
        artifact_path="next_integer.py",
        artifact_mode="100644",
        artifact_length=len(raw),
        artifact_sha256=artifact_sha,
        sealed_blob=sealed_blob,
    )
