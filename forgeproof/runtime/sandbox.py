"""Sandbox policy: immutable inputs, quota-bound scratch, scoped tools, denied ambient network (T052)."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any


class SandboxViolationError(PermissionError):
    """Attempted unauthorized mount, network, credential, protected fixture, or quota breach."""


@dataclass(frozen=True)
class ResourceQuotas:
    max_cpu_seconds: int
    max_memory_mb: int
    max_processes: int
    max_disk_bytes: int
    max_elapsed_seconds: int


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
        self._disk_used = 0
        self._cpu_used = 0
        self._proc_count = 0

    def _deny(self, category: str, target: str, reason: str) -> None:
        self.audit_log.append(AuditEvent(category, target, False, reason))
        raise SandboxViolationError(f"{category} denied for '{target}': {reason}")

    def read_input(self, rel_path: str) -> bytes:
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

    def access_network(self, endpoint: str) -> None:
        self._deny("network", endpoint, "ambient network denied")

    def read_credential(self, name: str) -> None:
        self._deny("credential", name, "credentials stay outside guest")

    def invoke_tool(self, tool_name: str, *, cpu_seconds: int = 1, memory_mb: int = 64, processes: int = 1) -> dict[str, Any]:
        if tool_name not in self.allowed_tools:
            self._deny("tool", tool_name, "tool outside scoped allowlist")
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
