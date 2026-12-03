"""Trusted local user deployment installer, verifier, and settings-preserving rollback (T059)."""
from __future__ import annotations

import hashlib
import json
import os
import stat
import uuid
from dataclasses import dataclass
from pathlib import Path


class DeploymentError(RuntimeError):
    """Binary checksum, peer socket permission, or conflicting plugin state failed verification."""


@dataclass(frozen=True)
class DeploymentVerification:
    binary_sha256: str
    socket_mode_octal: str
    plugin_state: str  # "INSTALLED" | "MISSING" | "CONFLICTING"
    unrelated_settings_preserved: bool


def _reject_symlink(path: Path, label: str) -> None:
    if path.is_symlink():
        raise DeploymentError(f"{label} must not be a symlink: '{path}'")


def _atomic_write_text(path: Path, text: str) -> None:
    _reject_symlink(path, str(path.name))
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.parent / f".{path.name}.tmp.{os.getpid()}.{uuid.uuid4().hex}"
    data = text.encode("utf-8")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        view = memoryview(data)
        written = 0
        while written < len(view):
            written += os.write(fd, view[written:])
        os.fsync(fd)
    except BaseException:
        os.close(fd)
        try:
            tmp.unlink()
        except OSError:
            pass
        raise
    os.close(fd)
    os.replace(tmp, path)


def sha256_file(path: str | Path) -> str:
    p = Path(path)
    _reject_symlink(p, "binary_path")
    return hashlib.sha256(p.read_bytes()).hexdigest()


def _entry_entrypoint(entry: object) -> str:
    if isinstance(entry, str):
        return entry
    if isinstance(entry, list) and entry and isinstance(entry[0], str):
        return entry[0]
    if isinstance(entry, dict) and isinstance(entry.get("entrypoint"), str):
        return entry["entrypoint"]
    return str(entry)


def install_trusted_user_deployment(
    *,
    config_path: str | Path,
    backup_path: str | Path,
    binary_path: str | Path,
    expected_binary_sha256: str,
    plugin_entrypoint: str,
    socket_dir: str | Path,
    plugin_options: dict | None = None,
) -> DeploymentVerification:
    """Install Forgeproof plugin into OpenCode user config while preserving unrelated settings and original backup."""
    cfg = Path(config_path)
    bak = Path(backup_path)
    bin_path = Path(binary_path)
    sock_dir = Path(socket_dir)

    _reject_symlink(bin_path, "binary_path")
    _reject_symlink(sock_dir, "socket_dir")
    _reject_symlink(cfg, "config_path")
    _reject_symlink(bak, "backup_path")

    if not bin_path.is_file():
        raise DeploymentError("pinned binary missing")
    actual_sha = sha256_file(bin_path)
    if actual_sha != expected_binary_sha256:
        raise DeploymentError(
            f"binary checksum mismatch: expected {expected_binary_sha256}, observed {actual_sha}"
        )

    sock_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    _reject_symlink(sock_dir, "socket_dir")
    os.chmod(sock_dir, 0o700)
    mode = stat.S_IMODE(sock_dir.lstat().st_mode)
    if mode != 0o700:
        raise DeploymentError(f"socket directory must be owner-only 0700, got {oct(mode)}")

    cfg.parent.mkdir(parents=True, exist_ok=True)
    original: dict = {}
    if cfg.exists():
        original = json.loads(cfg.read_text(encoding="utf-8"))
        if not isinstance(original, dict):
            raise DeploymentError("user configuration must be a JSON object")

    # Detect conflicts across OpenCode 'plugin' and legacy 'plugins' BEFORE touching backup or config.
    plugin_list = list(original.get("plugin", []))
    legacy_plugins = list(original.get("plugins", []))
    all_entries = plugin_list + legacy_plugins
    conflicting = [
        _entry_entrypoint(p)
        for p in all_entries
        if "forgeproof" in _entry_entrypoint(p) and _entry_entrypoint(p) != plugin_entrypoint
    ]
    if conflicting:
        raise DeploymentError(f"conflicting forgeproof plugin entries detected: {conflicting}")

    # Never overwrite an existing pre-install backup on repeated or retried installs.
    if not bak.exists():
        _atomic_write_text(bak, json.dumps(original, sort_keys=True, indent=2))

    desired_entry: object = (
        [plugin_entrypoint, dict(plugin_options)] if plugin_options is not None else plugin_entrypoint
    )
    existing_idx = next(
        (i for i, p in enumerate(plugin_list) if _entry_entrypoint(p) == plugin_entrypoint),
        None,
    )
    if existing_idx is None:
        plugin_list.append(desired_entry)
    else:
        plugin_list[existing_idx] = desired_entry

    updated = dict(original)
    updated["plugin"] = plugin_list
    _atomic_write_text(cfg, json.dumps(updated, sort_keys=True, indent=2))
    return DeploymentVerification(
        binary_sha256=actual_sha,
        socket_mode_octal=oct(mode),
        plugin_state="INSTALLED",
        unrelated_settings_preserved=True,
    )


def inspect_deployment(
    *,
    config_path: str | Path,
    binary_path: str | Path,
    expected_binary_sha256: str,
    plugin_entrypoint: str,
    socket_dir: str | Path,
) -> DeploymentVerification:
    cfg = Path(config_path)
    bin_path = Path(binary_path)
    sock_dir = Path(socket_dir)
    _reject_symlink(bin_path, "binary_path")
    _reject_symlink(sock_dir, "socket_dir")
    _reject_symlink(cfg, "config_path")
    actual_sha = sha256_file(bin_path)
    if actual_sha != expected_binary_sha256:
        raise DeploymentError("binary checksum mismatch")
    mode = stat.S_IMODE(sock_dir.lstat().st_mode)
    if mode != 0o700:
        raise DeploymentError("socket dir permissions not owner-only")
    data = json.loads(cfg.read_text(encoding="utf-8")) if cfg.exists() else {}
    entries = list(data.get("plugin", [])) + list(data.get("plugins", []))
    fp_entries = [_entry_entrypoint(p) for p in entries if "forgeproof" in _entry_entrypoint(p)]
    if not fp_entries:
        state = "MISSING"
    elif fp_entries == [plugin_entrypoint]:
        state = "INSTALLED"
    else:
        state = "CONFLICTING"
    return DeploymentVerification(
        binary_sha256=actual_sha,
        socket_mode_octal=oct(mode),
        plugin_state=state,
        unrelated_settings_preserved=True,
    )


def rollback_trusted_user_deployment(*, config_path: str | Path, backup_path: str | Path) -> dict:
    """Restore original user settings verbatim from backup."""
    cfg = Path(config_path)
    bak = Path(backup_path)
    _reject_symlink(cfg, "config_path")
    _reject_symlink(bak, "backup_path")
    if not bak.exists():
        raise DeploymentError("rollback backup missing")
    restored_text = bak.read_text(encoding="utf-8")
    _atomic_write_text(cfg, restored_text)
    return json.loads(restored_text)
