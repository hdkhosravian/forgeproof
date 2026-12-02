"""Observe the controlled fixture builder process and its output."""
import base64
import hashlib
import json
import os
import select
import subprocess
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

from .fixture import BuildFailure, FixtureBuild, FixtureEnvironment
from .tree import _git_env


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

    def __init__(self, process, job, invocation, environment, code_digests):
        self.process, self.job, self.invocation, self.environment = process, job, invocation, environment
        from forgeproof.core.canonical import canonical_json
        self.code_digests = code_digests
        self.job_digest = hashlib.sha256(canonical_json(job)).hexdigest()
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
            type(hold) is not bool or isinstance(allowed_paths, (str, bytes)) or
            isinstance(protected_paths, (str, bytes))):
        raise ValueError("invalid build job")
    job = {"repository": str(Path(repository).resolve()), "commit": commit,
           "patch": base64.b64encode(patch).decode("ascii"), "allowed_paths": sorted(allowed_paths),
           "protected_paths": sorted(protected_paths), "environment": asdict(expected_environment),
           "output_parent": str(Path(output_parent).resolve()), "hold": hold}
    package_root = Path(__file__).resolve().parents[2]
    bootstrap = "import sys; sys.path.insert(0, sys.argv[1]); from forgeproof.build.fixture_worker import main; main()"
    invocation = (str(Path(sys.executable).resolve()), "-I", "-S", "-c", bootstrap, str(package_root))
    env = _git_env()
    code_digests = _builder_code_digests()
    process = subprocess.Popen(invocation, cwd=package_root, env=env, stdin=subprocess.PIPE,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        process.stdin.write(json.dumps(job, sort_keys=True) + "\n")
        process.stdin.flush()
    except BaseException:
        process.kill()
        process.wait()
        for stream in (process.stdin, process.stdout, process.stderr):
            if stream is not None and not stream.closed:
                stream.close()
        raise
    return FixtureBuildSession(process, job, invocation, expected_environment, code_digests)


def _builder_code_digests():
    root = Path(__file__).resolve().parent
    files = (("forgeproof/__init__.py", root.parent / "__init__.py"),
             *(("forgeproof/build/" + name, root / name) for name in
               ("__init__.py", "fixture_worker.py", "fixture.py", "patch.py", "tree.py")))
    return tuple((name, hashlib.sha256(path.read_bytes()).hexdigest()) for name, path in files)


def capture_fixture_build(session, store):
    """Verify the finished controlled worker's one declared output and seal it."""
    import stat
    from .fixture import observe_fixture_environment
    from forgeproof.core.canonical import canonical_json
    from .patch import capture_checked_tree
    from forgeproof.storage.blobs import BlobStore

    if not isinstance(session, FixtureBuildSession) or not isinstance(store, BlobStore):
        raise ValueError("invalid capture inputs")
    result = session.result()  # Refuses to inspect output while the tracked writer is alive.
    if (session.process.args != session.invocation or result.environment != session.environment or
            observe_fixture_environment() != session.environment or result.recipe != "fixture-copy-v1" or
            _builder_code_digests() != session.code_digests or
            hashlib.sha256(canonical_json(session.job)).hexdigest() != session.job_digest):
        raise BuildFailure("builder invocation, code or environment changed")
    job = session.job
    parent = Path(job["output_parent"])
    root = result.root
    artifact = root / "output" / "next_integer.py"
    if (not root.is_absolute() or root.parent != parent or not root.name.startswith("forgeproof-build-") or
            root.is_symlink() or not root.is_dir() or result.artifact != artifact):
        raise BuildFailure("invalid output root")
    output = root / "output"
    if output.is_symlink() or not output.is_dir() or set(output.iterdir()) != {artifact}:
        raise BuildFailure("unexpected output inventory")
    try:
        fd = os.open(artifact, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            before = os.fstat(fd)
            if not stat.S_ISREG(before.st_mode) or stat.S_IMODE(before.st_mode) != 0o644 or before.st_nlink != 1:
                raise BuildFailure("invalid artifact type or mode")
            if before.st_size > 16 * 1024 * 1024:
                raise BuildFailure("artifact exceeds fixture limit")
            with os.fdopen(fd, "rb", closefd=False) as handle:
                data = handle.read()
            after = os.fstat(fd)
            if ((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) !=
                    (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)):
                raise BuildFailure("artifact changed while reading")
        finally:
            os.close(fd)
    except OSError as exc:
        raise BuildFailure("cannot read declared artifact") from exc
    patch = base64.b64decode(job["patch"], validate=True)
    checked, contents = capture_checked_tree(job["repository"], job["commit"], patch,
                                              allowed_paths=job["allowed_paths"],
                                              protected_paths=job["protected_paths"])
    expected = contents.get("next_integer.py")
    digest = hashlib.sha256(data).hexdigest()
    if (set(contents) != {"next_integer.py"} or expected != ("100644", data) or
            digest != result.artifact_sha256 or checked.final_tree != result.tree or
            checked.patch_digest != result.patch_digest or set(output.iterdir()) != {artifact}):
        raise BuildFailure("artifact or observed materials do not match")
    sealed = store.seal(store.stage(data))
    if sealed != digest or store.read(sealed) != data:
        raise BuildFailure("sealed product mismatch")
    source_digest = hashlib.sha256(expected[1]).hexdigest()
    environment_digest = hashlib.sha256(canonical_json(asdict(session.environment))).hexdigest()
    job_digest = session.job_digest
    materials = {"base": job["commit"], "base_tree": checked.base_tree, "tree": checked.final_tree,
                 "patch": checked.patch_digest, "source": source_digest,
                 "builder_code": [list(item) for item in session.code_digests]}
    materials_digest = hashlib.sha256(canonical_json(materials)).hexdigest()
    return FixtureBuildObservation(session.invocation, session.environment, session.code_digests,
                                   environment_digest, job_digest, materials_digest, result.recipe,
                                   job["commit"], checked.base_tree, checked.final_tree,
                                   checked.patch_digest, source_digest,
                                   "next_integer.py", "100644", len(data), digest, sealed)
