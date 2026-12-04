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


_DEFAULT_PIN: dict = {"default": "load pinned OpenCode checksums"}  # sentinel; compared by identity


def load_opencode_pin(path: str | Path | None = None) -> dict:
    """Read the plugin's OpenCode pin file (version, source commit, per-platform binary checksums)."""
    pin_path = Path(path) if path else Path(__file__).resolve().parents[2] / "plugin" / "forgeproof" / "opencode-pin.json"
    pin = json.loads(pin_path.read_text(encoding="utf-8"))
    if not isinstance(pin, dict) or not isinstance(pin.get("version"), str):
        raise DeploymentError("invalid OpenCode pin file")
    return pin


def check_against_pin(expected_sha256: str, pin: dict, system: str | None = None, machine: str | None = None) -> None:
    """Require the checksum to equal the pinned binary checksum for this platform; unpinned platforms fail closed."""
    import platform

    key = f"{(system or platform.system()).lower()}_{ {'x86_64': 'x64', 'amd64': 'x64'}.get((machine or platform.machine()).lower(), (machine or platform.machine()).lower()) }_binary_sha256"
    pinned = pin.get(key)
    if not isinstance(pinned, str):
        raise DeploymentError(f"no pinned OpenCode checksum for this platform ({key}); platform is not qualified")
    if expected_sha256 != pinned:
        raise DeploymentError("binary checksum is not the pinned OpenCode checksum")


def sha256_file(path: str | Path) -> str:
    p = Path(path)
    _reject_symlink(p, "binary_path")
    if not p.is_file():
        raise DeploymentError("pinned binary missing")
    return hashlib.sha256(p.read_bytes()).hexdigest()


def _check_socket_dir(sock_dir: Path) -> int:
    """Peer identity: the socket directory must be a real directory owned by this user and owner-only."""
    _reject_symlink(sock_dir, "socket_dir")
    try:
        st = sock_dir.lstat()
    except FileNotFoundError as exc:
        raise DeploymentError("socket directory missing") from exc
    if not stat.S_ISDIR(st.st_mode):
        raise DeploymentError("socket_dir is not a directory")
    if st.st_uid != os.geteuid():
        raise DeploymentError(f"socket directory owned by uid {st.st_uid}, expected {os.geteuid()}")
    mode = stat.S_IMODE(st.st_mode)
    if mode != 0o700:
        raise DeploymentError(f"socket directory must be owner-only 0700, got {oct(mode)}")
    return mode


def _plugin_lists(data: dict) -> tuple[list, list]:
    plugin, legacy = data.get("plugin", []), data.get("plugins", [])
    if not isinstance(plugin, list) or not isinstance(legacy, list):
        raise DeploymentError("'plugin'/'plugins' settings must be lists")
    return list(plugin), list(legacy)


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
    pin: dict | None = _DEFAULT_PIN,
) -> DeploymentVerification:
    """Install Forgeproof plugin into OpenCode user config while preserving unrelated settings and original backup.

    By default the caller's checksum must equal the pinned OpenCode checksum for this platform
    (``plugin/forgeproof/opencode-pin.json``); an unpinned platform fails closed. Fixtures that install a stand-in
    binary pass ``pin=None`` explicitly and are then only compared with the caller's checksum.
    """
    if pin is _DEFAULT_PIN:
        pin = load_opencode_pin()
    if pin is not None:
        check_against_pin(expected_binary_sha256, pin)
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
    if sock_dir.lstat().st_uid == os.geteuid():
        os.chmod(sock_dir, 0o700)
    mode = _check_socket_dir(sock_dir)

    cfg.parent.mkdir(parents=True, exist_ok=True)
    original: dict = {}
    if cfg.exists():
        original = json.loads(cfg.read_text(encoding="utf-8"))
        if not isinstance(original, dict):
            raise DeploymentError("user configuration must be a JSON object")

    # Detect conflicts across OpenCode 'plugin' and legacy 'plugins' BEFORE touching backup or config.
    plugin_list, legacy_plugins = _plugin_lists(original)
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
    mode = _check_socket_dir(sock_dir)
    data = json.loads(cfg.read_text(encoding="utf-8")) if cfg.exists() else {}
    if not isinstance(data, dict):
        raise DeploymentError("user configuration must be a JSON object")
    entries = [e for lst in _plugin_lists(data) for e in lst]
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


def rollback_trusted_user_deployment(
    *, config_path: str | Path, backup_path: str | Path, plugin_entrypoint: str | None = None
) -> dict:
    """Remove only Forgeproof plugin entries from the CURRENT config, keeping unrelated settings made since install.

    The pre-install backup is consulted only to decide whether the `plugin` key existed originally.
    """
    cfg = Path(config_path)
    bak = Path(backup_path)
    _reject_symlink(cfg, "config_path")
    _reject_symlink(bak, "backup_path")
    if not bak.exists():
        raise DeploymentError("rollback backup missing")
    original = json.loads(bak.read_text(encoding="utf-8"))
    current = json.loads(cfg.read_text(encoding="utf-8")) if cfg.exists() else dict(original)
    if not isinstance(original, dict) or not isinstance(current, dict):
        raise DeploymentError("user configuration must be a JSON object")

    def ours(entry: object) -> bool:
        ep = _entry_entrypoint(entry)
        return ep == plugin_entrypoint if plugin_entrypoint is not None else "forgeproof" in ep

    restored = dict(current)
    for key in ("plugin", "plugins"):
        if key not in restored:
            continue
        if not isinstance(restored[key], list):
            raise DeploymentError(f"'{key}' setting must be a list")
        kept = [e for e in restored[key] if not ours(e)]
        if kept or key in original:
            restored[key] = kept
        else:
            del restored[key]
    _atomic_write_text(cfg, json.dumps(restored, sort_keys=True, indent=2))
    return restored
