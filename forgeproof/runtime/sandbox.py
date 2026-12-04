"""Sandbox policy: immutable inputs, quota-bound scratch, scoped tools, denied ambient network (T052).

This is an in-process policy/accounting layer for synthetic guests: `invoke_tool` quotas are checked against
caller-declared usage and are not kernel-enforced. Kernel rlimits (CPU, address space, file size and, per real uid,
process count) apply only on the OS-subprocess path of `JobSupervisor.run_subprocess_job`.
`load_executable` is a policy gate, not a noexec mount: code that bypasses the sandbox API is not stopped by it.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable


EXECUTABLE_APPROVAL_PREFIX = b"forgeproof.executable-approval.v1\x00"


class SandboxViolationError(PermissionError):
    """Attempted unauthorized mount, network, credential, protected fixture, or quota breach."""


@dataclass(frozen=True)
class ResourceQuotas:
    max_cpu_seconds: int
    max_memory_mb: int
    max_processes: int
    max_disk_bytes: int
    max_elapsed_seconds: int

    def __post_init__(self) -> None:
        for name in ("max_cpu_seconds", "max_memory_mb", "max_processes", "max_disk_bytes", "max_elapsed_seconds"):
            value = getattr(self, name)
            if type(value) is not int or value < 0:
                raise ValueError(f"{name} must be a non-negative int")


@dataclass(frozen=True)
class AuditEvent:
    category: str
    target: str
    allowed: bool
    reason: str


class GuestSandbox:
    """Enforces immutable input boundaries, scratch quotas, and explicit denial audit logging (AT-X2, AT-O4)."""

    def __init__(
        self,
        *,
        immutable_inputs: dict[str, bytes],
        scratch_root: Path,
        allowed_tools: frozenset[str],
        quotas: ResourceQuotas,
        forbidden_paths: frozenset[str] = frozenset(),
        forbidden_env_keys: frozenset[str] = frozenset(),
        allow_ambient_network: bool = False,
        allow_remote_mcp_oauth: bool = False,
        executable_approvals: dict[str, bytes] | None = None,
        executable_verify_fn: Callable[[bytes, bytes], None] | None = None,
    ):
        if allow_ambient_network:
            raise SandboxViolationError("ambient network must remain denied in guest sandbox")
        if allow_remote_mcp_oauth:
            raise SandboxViolationError("remote MCP OAuth must remain disabled by default")
        self._immutable_inputs = dict(immutable_inputs)
        self.scratch_root = Path(scratch_root)
        self.scratch_root.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.allowed_tools = frozenset(allowed_tools)
        self.quotas = quotas
        self.forbidden_paths = frozenset(forbidden_paths)
        self.forbidden_env_keys = frozenset(forbidden_env_keys)
        self.allow_ambient_network = False
        self.allow_remote_mcp_oauth = False
        self.audit_log: list[AuditEvent] = []
        # sha256 hex of an approved executable -> reviewer signature over EXECUTABLE_APPROVAL_PREFIX + digest.
        self._executable_approvals = dict(executable_approvals or {})
        self._executable_verify_fn = executable_verify_fn
        self._disk_used = 0
        self._cpu_used = 0
        self._proc_count = 0

    def _deny(self, category: str, target: str, reason: str) -> None:
        self.audit_log.append(AuditEvent(category, target, False, reason))
        raise SandboxViolationError(f"{category} denied for '{target}': {reason}")

    def read_input(self, rel_path: str) -> bytes:
        if type(rel_path) is not str or "\x00" in rel_path:
            self._deny("mount_read", repr(rel_path), "invalid input path")
        if rel_path in self.forbidden_paths or ".." in Path(rel_path).parts or rel_path.startswith("/"):
            self._deny("mount_read", rel_path, "forbidden or outside immutable input mount")
        if rel_path not in self._immutable_inputs:
            self._deny("mount_read", rel_path, "not in approved immutable inputs")
        self.audit_log.append(AuditEvent("mount_read", rel_path, True, "approved"))
        return self._immutable_inputs[rel_path]

    def write_input(self, rel_path: str, _data: bytes) -> None:
        self._deny("mount_write", rel_path, "immutable input mounts are read-only")

    def write_scratch(self, rel_path: str, data: bytes) -> Path:
        if type(data) is not bytes:
            raise ValueError("scratch data must be bytes")
        if (
            type(rel_path) is not str
            or not rel_path
            or "\x00" in rel_path
            or "\\" in rel_path
            or rel_path.startswith("/")
            or any(part in ("", ".", "..") for part in rel_path.split("/"))
        ):
            self._deny("scratch_write", str(rel_path), "path escapes scratch root")
        if self._disk_used + len(data) > self.quotas.max_disk_bytes:
            self._deny("quota_disk", rel_path, "disk quota exceeded")
        scratch_resolved = self.scratch_root.resolve()
        candidate = self.scratch_root / rel_path
        # Reject any existing symlink along the path or at the target.
        cur = self.scratch_root
        for part in rel_path.split("/"):
            cur = cur / part
            if cur.is_symlink():
                self._deny("scratch_write", rel_path, "symlink traversal denied")
        dest = candidate.resolve()
        try:
            dest.relative_to(scratch_resolved)
        except ValueError:
            self._deny("scratch_write", rel_path, "resolved path escapes scratch root")
        if dest == scratch_resolved:
            self._deny("scratch_write", rel_path, "cannot overwrite scratch root directory")
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)
        self._disk_used += len(data)
        self.audit_log.append(AuditEvent("scratch_write", rel_path, True, "within_quota"))
        return dest

    def load_executable(self, rel_path: str) -> str:
        """Admit a guest-written executable for loading only if its digest has a verified reviewer signature (AT-X2).

        Returns the approved sha256. Generated but unreviewed, tampered, or unsigned executables are denied and audited.
        """
        if type(rel_path) is not str or not rel_path or "\x00" in rel_path or rel_path.startswith("/") or ".." in Path(rel_path).parts:
            self._deny("exec_load", repr(rel_path), "invalid executable path")
        target = self.scratch_root / rel_path
        if any((self.scratch_root / Path(*Path(rel_path).parts[: i + 1])).is_symlink() for i in range(len(Path(rel_path).parts))):
            self._deny("exec_load", rel_path, "symlink traversal denied")
        if not target.is_file():
            self._deny("exec_load", rel_path, "no such guest-written executable")
        digest = hashlib.sha256(target.read_bytes()).hexdigest()
        signature = self._executable_approvals.get(digest)
        if signature is None or self._executable_verify_fn is None:
            self._deny("exec_load", rel_path, "executable has no reviewed approval for this digest")
        try:
            self._executable_verify_fn(EXECUTABLE_APPROVAL_PREFIX + digest.encode("ascii"), signature)
        except Exception:
            self._deny("exec_load", rel_path, "executable approval signature invalid")
        self.audit_log.append(AuditEvent("exec_load", rel_path, True, "approved_signed_digest"))
        return digest

    def access_network(self, endpoint: str) -> None:
        self._deny("network", endpoint, "ambient network denied")

    def read_credential(self, name: str) -> None:
        self._deny("credential", name, "credentials stay outside guest")

    def invoke_tool(self, tool_name: str, *, cpu_seconds: int = 1, memory_mb: int = 64, processes: int = 1) -> dict[str, Any]:
        if tool_name not in self.allowed_tools:
            self._deny("tool", tool_name, "tool outside scoped allowlist")
        if any(type(v) is not int or v < 0 for v in (cpu_seconds, memory_mb, processes)):
            # Negative or non-int usage would otherwise credit the quota counters.
            self._deny("quota_invalid", tool_name, "resource request must be non-negative ints")
        if self._cpu_used + cpu_seconds > self.quotas.max_cpu_seconds:
            self._deny("quota_cpu", tool_name, "CPU quota exceeded")
        if memory_mb > self.quotas.max_memory_mb:
            self._deny("quota_memory", tool_name, "memory quota exceeded")
        if self._proc_count + processes > self.quotas.max_processes:
            self._deny("quota_processes", tool_name, "process quota exceeded")
        self._cpu_used += cpu_seconds
        self._proc_count += processes
        self.audit_log.append(AuditEvent("tool", tool_name, True, "admitted"))
        return {"tool": tool_name, "status": "ok"}
