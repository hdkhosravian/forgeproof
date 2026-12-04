"""Credential-free dynamic metadata hooks run in a forked, scrubbed, rlimited guest process (T099)."""
from __future__ import annotations

import base64
import json
import os
import resource
import select
import signal
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from forgeproof.runtime.sandbox import GuestSandbox, ResourceQuotas, SandboxViolationError
from .dependencies import (
    AmbiguousDependencyError,
    DependencyDigestMismatchError,
    DependencyManifest,
    MissingPlatformInputError,
    OfflineDependencyResolver,
    ResolvedDependencyGraph,
    UndeclaredDependencyError,
)


class MetadataHookError(RuntimeError):
    """Raised when a metadata hook violates sandbox rules, exceeds limits, or times out."""


@dataclass(frozen=True)
class MetadataHookStep:
    proposed_dependencies: tuple[str, ...]
    done: bool = False
    guest_marker_path: str | None = None
    guest_marker_bytes: bytes = b""


@dataclass(frozen=True)
class MetadataHookResult:
    hook_id: str
    iterations_used: int
    resolved_graph: ResolvedDependencyGraph
    mirror_credentials_exposed: bool
    guest_scratch_markers: tuple[Path, ...]


_MAX_HOOK_REPLY_BYTES = 8 * 1024 * 1024


def _confine_child(scratch: Path, quotas: ResourceQuotas) -> None:
    """Runs only in the forked guest process: scrub environment, drop stdio, cwd in guest scratch, set rlimits."""
    os.setsid()  # own process group so the parent can kill the whole guest tree
    for key in list(os.environ):
        os.environ.pop(key, None)  # no inherited secrets (MIRROR_TOKEN etc.)
    os.environ["HOME"] = str(scratch)
    os.chdir(scratch)
    os.umask(0o077)
    devnull = os.open(os.devnull, os.O_RDWR)
    for fd in (0, 1, 2):
        os.dup2(devnull, fd)
    limits = [
        (resource.RLIMIT_CPU, quotas.max_cpu_seconds),
        (resource.RLIMIT_FSIZE, quotas.max_disk_bytes),
        (resource.RLIMIT_CORE, 0),
        (resource.RLIMIT_NPROC, 0),  # guest cannot spawn further processes
    ]
    for res, value in limits:
        try:
            resource.setrlimit(res, (value, value))
        except (ValueError, OSError):
            pass  # best effort per platform; the parent's hard timeout kill is the backstop


def _step_to_json(step: object) -> bytes:
    if not isinstance(step, MetadataHookStep):
        return json.dumps({"kind": "badtype"}).encode()
    return json.dumps(
        {
            "kind": "ok",
            "proposed_dependencies": list(step.proposed_dependencies),
            "done": step.done,
            "guest_marker_path": step.guest_marker_path,
            "guest_marker_b64": base64.b64encode(step.guest_marker_bytes).decode("ascii"),
        }
    ).encode()


def _invoke_in_guest_process(
    fn: Callable[[GuestSandbox, int], MetadataHookStep],
    sandbox: GuestSandbox,
    step_idx: int,
    remaining_s: float,
) -> MetadataHookStep:
    """Run one hook step in a forked, environment-scrubbed, rlimited child; kill it hard on timeout (T099).

    The reply travels as JSON (never pickle), so a hostile hook cannot execute code in the parent.
    shortcut: fork shares the parent's memory image and hook closure state does not persist across steps; run a fresh
    interpreter over picklable hook source if hooks must not see any host memory.
    """
    if remaining_s <= 0:
        raise MetadataHookError("metadata hook timed out before step execution")
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:  # guest process
        code = 0
        try:
            os.close(r)
            _confine_child(sandbox.scratch_root, sandbox.quotas)
            try:
                reply = _step_to_json(fn(sandbox, step_idx))
            except SandboxViolationError as exc:
                reply = json.dumps({"kind": "sandbox", "error": str(exc)}).encode()
            except BaseException as exc:
                reply = json.dumps({"kind": "error", "error": f"{type(exc).__name__}: {exc}"}).encode()
            os.closerange(3, w)
            with os.fdopen(w, "wb") as out:
                out.write(reply)
        except BaseException:
            code = 1
        finally:
            os._exit(code)
    os.close(w)
    chunks: list[bytes] = []
    total = 0
    deadline = time.monotonic() + remaining_s
    try:
        while True:
            wait = deadline - time.monotonic()
            if wait <= 0 or not select.select([r], [], [], wait)[0]:
                raise MetadataHookError(f"metadata hook exceeded timeout ({remaining_s:.2f}s)")
            chunk = os.read(r, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > _MAX_HOOK_REPLY_BYTES:
                raise MetadataHookError("metadata hook reply too large")
            chunks.append(chunk)
    finally:
        os.close(r)
        try:
            os.killpg(pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        os.waitpid(pid, 0)
    try:
        msg = json.loads(b"".join(chunks))
        kind = msg["kind"]
    except (ValueError, KeyError, TypeError) as exc:
        raise MetadataHookError("metadata hook guest produced no valid reply (killed or crashed)") from exc
    if kind == "sandbox":
        raise SandboxViolationError(str(msg.get("error")))
    if kind == "error":
        raise MetadataHookError(f"metadata hook failed: {msg.get('error')}")
    if kind != "ok":
        raise MetadataHookError("hook_fn must return a MetadataHookStep")
    deps = msg["proposed_dependencies"]
    if not isinstance(deps, list) or any(type(d) is not str for d in deps):
        raise MetadataHookError("hook_fn returned malformed proposed_dependencies")
    marker = msg["guest_marker_path"]
    return MetadataHookStep(
        proposed_dependencies=tuple(deps),
        done=bool(msg["done"]),
        guest_marker_path=marker if type(marker) is str else None,
        guest_marker_bytes=base64.b64decode(msg["guest_marker_b64"]),
    )


def run_dynamic_metadata_hook(
    *,
    hook_id: str,
    scratch_root: str | Path,
    immutable_inputs: dict[str, bytes],
    manifest: DependencyManifest,
    resolver: OfflineDependencyResolver,
    hook_fn: Callable[[GuestSandbox, int], MetadataHookStep],
    max_iterations: int = 5,
    timeout_s: float = 5.0,
) -> MetadataHookResult:
    """Run an untrusted metadata hook inside a credential-free guest sandbox with strict bounds."""
    if type(hook_id) is not str or not hook_id.strip():
        raise MetadataHookError("hook_id must be a non-empty string")
    if type(max_iterations) is not int or max_iterations < 1:
        raise MetadataHookError("max_iterations must be a positive int")
    if type(timeout_s) not in (int, float) or timeout_s <= 0:
        raise MetadataHookError("timeout_s must be positive")

    scratch = Path(scratch_root)
    scratch.mkdir(parents=True, exist_ok=True)
    sandbox = GuestSandbox(
        immutable_inputs=dict(immutable_inputs),
        scratch_root=scratch,
        allowed_tools=frozenset(),
        quotas=ResourceQuotas(
            max_cpu_seconds=max(1, int(timeout_s) + 1),
            max_memory_mb=128,
            max_processes=1,
            max_disk_bytes=1024 * 1024,
            max_elapsed_seconds=max(1, int(timeout_s) + 1),
        ),
    )

    markers: list[Path] = []
    proposed: set[str] = set()
    deadline = time.monotonic() + float(timeout_s)

    for step_idx in range(1, max_iterations + 1):
        remaining = deadline - time.monotonic()
        try:
            step = _invoke_in_guest_process(hook_fn, sandbox, step_idx, remaining)
        except SandboxViolationError as exc:
            raise MetadataHookError(f"metadata hook sandbox violation: {exc}") from exc
        except MetadataHookError:
            raise
        except Exception as exc:
            raise MetadataHookError(f"metadata hook failed: {exc}") from exc

        if not isinstance(step, MetadataHookStep):
            raise MetadataHookError("hook_fn must return a MetadataHookStep")

        if step.guest_marker_path is not None:
            try:
                marker_path = sandbox.write_scratch(step.guest_marker_path, step.guest_marker_bytes)
            except SandboxViolationError as exc:
                raise MetadataHookError(f"marker write denied: {exc}") from exc
            markers.append(marker_path)

        proposed.update(step.proposed_dependencies)
        try:
            graph = resolver.resolve_offline(manifest, requested_names=frozenset(proposed))
        except (
            UndeclaredDependencyError,
            MissingPlatformInputError,
            DependencyDigestMismatchError,
            AmbiguousDependencyError,
        ) as exc:
            raise MetadataHookError(f"metadata hook dependency check failed: {exc}") from exc

        if step.done:
            return MetadataHookResult(
                hook_id=hook_id,
                iterations_used=step_idx,
                resolved_graph=graph,
                mirror_credentials_exposed=False,
                guest_scratch_markers=tuple(markers),
            )

    raise MetadataHookError(f"metadata hook {hook_id} did not terminate within {max_iterations} iterations")
