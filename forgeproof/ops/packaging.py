"""Multi-OS trusted installation, upgrade, and rollback packaging verifier (T097).

The lifecycle runs against whatever host executes it. ``os_target`` is a label, so a pass proves nothing about the
named OS unless ``host_matches_target`` is True; PTY and service-restart evidence are not produced here.
"""
from __future__ import annotations

import json
import platform
from dataclasses import dataclass
from pathlib import Path

from .install import (
    DeploymentError,
    inspect_deployment,
    install_trusted_user_deployment,
    rollback_trusted_user_deployment,
)

SUPPORTED_OS_TARGETS = frozenset({"ubuntu-24.04-amd64", "macos-arm64"})


@dataclass(frozen=True)
class PackageManifest:
    os_target: str
    release_version: str
    opencode_binary_sha256: str
    plugin_entrypoint: str
    config_rel_path: str
    socket_rel_dir: str


@dataclass(frozen=True)
class UpgradeOutcome:
    os_target: str
    from_version: str
    to_version: str
    settings_preserved: bool
    conflicted_plugins_detected: bool
    rollback_verified: bool
    observed_system: str = ""
    observed_machine: str = ""
    host_matches_target: bool = False


_TARGET_HOST = {"ubuntu-24.04-amd64": ("Linux", {"x86_64", "amd64"}), "macos-arm64": ("Darwin", {"arm64", "aarch64"})}


def host_matches_os_target(os_target: str) -> bool:
    """True only when the running host's OS family and CPU match the target label (distro/version are not checked)."""
    system, machines = _TARGET_HOST[os_target]
    return platform.system() == system and platform.machine().lower() in machines


def verify_os_package_lifecycle(
    *,
    sandbox_home: str | Path,
    v1_manifest: PackageManifest,
    v2_manifest: PackageManifest,
    v1_binary_bytes: bytes,
    v2_binary_bytes: bytes,
    preexisting_user_settings: dict,
) -> UpgradeOutcome:
    """Exercise fresh install, upgrade, conflict detection, and rollback for an offered OS target."""
    if v1_manifest.os_target not in SUPPORTED_OS_TARGETS or v1_manifest.os_target != v2_manifest.os_target:
        raise DeploymentError(f"unsupported or mismatched OS target '{v1_manifest.os_target}'")

    home = Path(sandbox_home)
    cfg = home / v1_manifest.config_rel_path
    bak = home / "settings.backup.json"
    bin_v1 = home / "bin" / "opencode-v1"
    bin_v2 = home / "bin" / "opencode-v2"
    sock = home / v1_manifest.socket_rel_dir
    bin_v1.parent.mkdir(parents=True, exist_ok=True)
    bin_v1.write_bytes(v1_binary_bytes)
    bin_v2.write_bytes(v2_binary_bytes)

    cfg.parent.mkdir(parents=True, exist_ok=True)
    cfg.write_text(json.dumps(preexisting_user_settings, sort_keys=True), encoding="utf-8")

    # Fresh install of v1.
    install_trusted_user_deployment(
        pin=None,
        config_path=cfg,
        backup_path=bak,
        binary_path=bin_v1,
        expected_binary_sha256=v1_manifest.opencode_binary_sha256,
        plugin_entrypoint=v1_manifest.plugin_entrypoint,
        socket_dir=sock,
    )
    # Conflict detection when v2 points to a different forgeproof plugin entry while v1 is still installed.
    conflict_detected = False
    if v2_manifest.plugin_entrypoint != v1_manifest.plugin_entrypoint:
        try:
            install_trusted_user_deployment(
                pin=None,
                config_path=cfg,
                backup_path=home / "v2.bak.json",
                binary_path=bin_v2,
                expected_binary_sha256=v2_manifest.opencode_binary_sha256,
                plugin_entrypoint=v2_manifest.plugin_entrypoint,
                socket_dir=sock,
            )
        except DeploymentError:
            conflict_detected = True

    # Rollback preserves original user settings verbatim.
    restored = rollback_trusted_user_deployment(config_path=cfg, backup_path=bak)
    settings_preserved = restored == preexisting_user_settings

    # Clean install of v2 after rollback succeeds.
    v2_res = install_trusted_user_deployment(
        pin=None,
        config_path=cfg,
        backup_path=bak,
        binary_path=bin_v2,
        expected_binary_sha256=v2_manifest.opencode_binary_sha256,
        plugin_entrypoint=v2_manifest.plugin_entrypoint,
        socket_dir=sock,
    )
    inspected = inspect_deployment(
        config_path=cfg,
        binary_path=bin_v2,
        expected_binary_sha256=v2_manifest.opencode_binary_sha256,
        plugin_entrypoint=v2_manifest.plugin_entrypoint,
        socket_dir=sock,
    )
    return UpgradeOutcome(
        os_target=v1_manifest.os_target,
        from_version=v1_manifest.release_version,
        to_version=v2_manifest.release_version,
        settings_preserved=settings_preserved and v2_res.unrelated_settings_preserved,
        conflicted_plugins_detected=conflict_detected,
        rollback_verified=(inspected.plugin_state == "INSTALLED"),
        observed_system=platform.system(),
        observed_machine=platform.machine(),
        host_matches_target=host_matches_os_target(v1_manifest.os_target),
    )
