"""Credential-free guest execution of validated dynamic metadata hooks under finite iteration limits (T099: AT-F08)."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from forgeproof.build.dependencies import (
    DependencyManifest,
    FrozenDependencyGraph,
    OfflineDependencyResolver,
    UndeclaredDependencyError,
)
from forgeproof.runtime.sandbox import GuestSandbox, ResourceQuotas, SandboxViolationError


class MetadataHookError(RuntimeError):
    """Dynamic metadata hook exceeded limits, attempted forbidden access, or emitted undeclared material."""


@dataclass(frozen=True)
class MetadataHookStep:
    proposed_dependencies: tuple[str, ...]
    done: bool
    guest_marker_path: str | None = None
    guest_marker_bytes: bytes | None = None


@dataclass(frozen=True)
class ValidatedMetadataResult:
    hook_id: str
    iterations_used: int
    frozen_graph: FrozenDependencyGraph
    guest_scratch_markers: tuple[Path, ...]
    mirror_credentials_exposed: bool = False
    audit_denials: int = 0


def run_dynamic_metadata_hook(
    *,
    hook_id: str,
    scratch_root: Path,
    immutable_inputs: dict[str, bytes],
    manifest: DependencyManifest,
    resolver: OfflineDependencyResolver,
    hook_fn: Callable[[GuestSandbox, int], MetadataHookStep],
    max_iterations: int = 4,
    quotas: ResourceQuotas | None = None,
) -> ValidatedMetadataResult:
    """Run a metadata hook in a credential-free sandbox under finite iterations and validate against frozen manifest.

    Guarantees (AT-F08):
    - Hook runs inside GuestSandbox with ambient network and mirror credentials strictly denied.
    - Benign hook writes stay strictly inside guest scratch root (never host filesystem).
    - Finite iteration limit stops non-terminating metadata loops.
    - Any undeclared dependency or unverified material cannot enter the frozen dependency graph.
    """
    if not hook_id:
        raise ValueError("hook_id required")
    if type(max_iterations) is not int or max_iterations < 1 or max_iterations > 16:
        raise ValueError("max_iterations must be a small positive integer (1..16)")

    sandbox = GuestSandbox(
        immutable_inputs=immutable_inputs,
        scratch_root=scratch_root,
        allowed_tools=frozenset({"metadata.inspect"}),
        quotas=quotas or ResourceQuotas(10, 256, 4, 1_000_000, 30),
        forbidden_paths=frozenset(
            {
                "/etc/forgeproof/mirror.key",
                "mirror.key",
                ".netrc",
                ".pypirc",
                "/root/.ssh",
            }
        ),
        forbidden_env_keys=frozenset({"MIRROR_TOKEN", "PYPI_TOKEN", "NPM_TOKEN", "FORGEPROOF_MIRROR_SECRET"}),
        allow_ambient_network=False,
        allow_remote_mcp_oauth=False,
    )

    collected: set[str] = set()
    markers: list[Path] = []
    iterations_used = 0
    finished = False

    for step_idx in range(1, max_iterations + 1):
        iterations_used = step_idx
        sandbox.invoke_tool("metadata.inspect", cpu_seconds=1, memory_mb=64, processes=1)
        try:
            step = hook_fn(sandbox, step_idx)
        except SandboxViolationError as exc:
            raise MetadataHookError(f"metadata hook violated sandbox policy: {exc}") from exc

        if step.guest_marker_path is not None and step.guest_marker_bytes is not None:
            marker_path = sandbox.write_scratch(step.guest_marker_path, step.guest_marker_bytes)
            markers.append(marker_path)

        for dep in step.proposed_dependencies:
            if type(dep) is not str or not dep:
                raise MetadataHookError("invalid proposed dependency name")
            collected.add(dep)

        if step.done:
            finished = True
            break

    if not finished:
        raise MetadataHookError(f"metadata hook '{hook_id}' exceeded finite limit of {max_iterations} iterations")

    try:
        frozen_graph = resolver.resolve_offline(manifest, requested_names=frozenset(collected))
    except UndeclaredDependencyError as exc:
        raise MetadataHookError(f"undeclared material blocked from frozen build: {exc}") from exc

    denials = sum(1 for ev in sandbox.audit_log if not ev.allowed)
    return ValidatedMetadataResult(
        hook_id=hook_id,
        iterations_used=iterations_used,
        frozen_graph=frozen_graph,
        guest_scratch_markers=tuple(markers),
        mirror_credentials_exposed=False,
        audit_denials=denials,
    )
