"""Credential-free dynamic metadata hooks with finite iteration and timeout preemption."""
from __future__ import annotations

import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from forgeproof.runtime.sandbox import GuestSandbox, ResourceQuotas, SandboxViolationError
from .dependencies import (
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


def _invoke_with_timeout(
    fn: Callable[[GuestSandbox, int], MetadataHookStep],
    sandbox: GuestSandbox,
    step_idx: int,
    remaining_s: float,
) -> MetadataHookStep:
    if remaining_s <= 0:
        raise MetadataHookError("metadata hook timed out before step execution")
    box: dict[str, object] = {}
    done = threading.Event()

    def _runner() -> None:
        try:
            box["result"] = fn(sandbox, step_idx)
        except BaseException as exc:
            box["error"] = exc
        finally:
            done.set()

    worker = threading.Thread(target=_runner, daemon=True)
    worker.start()
    if not done.wait(timeout=remaining_s):
        raise MetadataHookError(f"metadata hook exceeded timeout ({remaining_s:.2f}s)")
    if "error" in box:
        raise box["error"]  # type: ignore[misc]
    return box["result"]  # type: ignore[return-value]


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
            step = _invoke_with_timeout(hook_fn, sandbox, step_idx, remaining)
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
        except (UndeclaredDependencyError, MissingPlatformInputError, DependencyDigestMismatchError) as exc:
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
