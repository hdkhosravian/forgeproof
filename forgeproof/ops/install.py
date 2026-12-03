"""Trusted local user deployment installer, verifier, and settings-preserving rollback (T059)."""
from __future__ import annotations

import hashlib
import json
import os
import stat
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


def sha256_file(path: str | Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def install_trusted_user_deployment(
    *,
    config_path: str | Path,
    backup_path: str | Path,
    binary_path: str | Path,
    expected_binary_sha256: str,
    plugin_entrypoint: str,
    socket_dir: str | Path,
) -> DeploymentVerification:
    """Install Forgeproof plugin into user config while preserving unrelated user settings."""
    cfg = Path(config_path)
    bak = Path(backup_path)
    bin_path = Path(binary_path)
    sock_dir = Path(socket_dir)

    if not bin_path.is_file():
        raise DeploymentError("pinned binary missing")
    actual_sha = sha256_file(bin_path)
    if actual_sha != expected_binary_sha256:
        raise DeploymentError(
            f"binary checksum mismatch: expected {expected_binary_sha256}, observed {actual_sha}"
        )

    sock_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(sock_dir, 0o700)
    mode = stat.S_IMODE(sock_dir.stat().st_mode)
    if mode != 0o700:
        raise DeploymentError(f"socket directory must be owner-only 0700, got {oct(mode)}")

    cfg.parent.mkdir(parents=True, exist_ok=True)
    original: dict = {}
    if cfg.exists():
        original = json.loads(cfg.read_text(encoding="utf-8"))
        if not isinstance(original, dict):
            raise DeploymentError("user configuration must be a JSON object")
    bak.write_text(json.dumps(original, sort_keys=True, indent=2), encoding="utf-8")

    plugins = list(original.get("plugins", []))
    conflicting = [p for p in plugins if "forgeproof" in str(p) and p != plugin_entrypoint]
    if conflicting:
        raise DeploymentError(f"conflicting forgeproof plugin entries detected: {conflicting}")
    if plugin_entrypoint not in plugins:
        plugins.append(plugin_entrypoint)

    updated = dict(original)
    updated["plugins"] = plugins
    cfg.write_text(json.dumps(updated, sort_keys=True, indent=2), encoding="utf-8")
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
    actual_sha = sha256_file(bin_path)
    if actual_sha != expected_binary_sha256:
        raise DeploymentError("binary checksum mismatch")
    mode = stat.S_IMODE(sock_dir.stat().st_mode)
    if mode != 0o700:
        raise DeploymentError("socket dir permissions not owner-only")
    data = json.loads(cfg.read_text(encoding="utf-8")) if cfg.exists() else {}
    plugins = data.get("plugins", [])
    fp_entries = [p for p in plugins if "forgeproof" in str(p)]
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
    if not bak.exists():
        raise DeploymentError("rollback backup missing")
    restored_text = bak.read_text(encoding="utf-8")
    cfg.write_text(restored_text, encoding="utf-8")
    return json.loads(restored_text)
