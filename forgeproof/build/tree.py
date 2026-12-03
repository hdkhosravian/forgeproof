"""Pre-checkout Git tree inspection without materializing candidate files (T022)."""
from __future__ import annotations

import hashlib
import os
import re
import subprocess
import unicodedata
from dataclasses import dataclass
from pathlib import Path

_MAX_COMMIT_BYTES = 1 * 1024 * 1024
_MAX_TREE_BYTES = 16 * 1024 * 1024
_MAX_BLOB_BYTES = 64 * 1024 * 1024
_MAX_DEPTH = 128
_MAX_ENTRIES = 100_000

_SHA1_RE = re.compile(r"[0-9a-f]{40}\Z", re.ASCII)
_LFS_PREFIXES = (
    b"version https://git-lfs.github.com/spec/v1\n",
    b"version https://git-lfs.github.com/spec/v1\r\n",
    b"version https://hawser.github.com/spec/v1\n",
    b"version https://hawser.github.com/spec/v1\r\n",
)


class TreeRejected(ValueError):
    """The object tree is unsafe or cannot be inspected."""


@dataclass(frozen=True)
class TreeEntry:
    path: str
    mode: str
    oid: str


def _git_env() -> dict[str, str]:
    return {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "LC_ALL": "C",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_NO_REPLACE_OBJECTS": "1",
        "GIT_NO_LAZY_FETCH": "1",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_AUTHOR_NAME": "Forgeproof",
        "GIT_AUTHOR_EMAIL": "forgeproof@local",
        "GIT_COMMITTER_NAME": "Forgeproof",
        "GIT_COMMITTER_EMAIL": "forgeproof@local",
        "GIT_AUTHOR_DATE": "1970-01-01T00:00:00Z",
        "GIT_COMMITTER_DATE": "1970-01-01T00:00:00Z",
    }


def _git(repository: Path, *args: str, data: bytes | None = None) -> bytes:
    try:
        proc = subprocess.run(
            ["git", "--git-dir", str(repository), *args],
            input=data,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=_git_env(),
            check=False,
        )
    except OSError as exc:
        raise TreeRejected("git unavailable") from exc
    if proc.returncode != 0:
        raise TreeRejected(f"git command failed: {' '.join(args)}")
    return proc.stdout


def _check_object(algorithm: str, kind: str, oid: str, data: bytes) -> None:
    if algorithm != "sha1":
        raise TreeRejected("unsupported object format")
    header = f"{kind} {len(data)}\0".encode("ascii")
    if hashlib.sha1(header + data).hexdigest() != oid:
        raise TreeRejected(f"corrupt {kind} object {oid}")


def _bounded_object(repository: Path, algorithm: str, kind: str, oid: str, maximum: int) -> bytes:
    if not _SHA1_RE.fullmatch(oid):
        raise TreeRejected("invalid object id")
    actual_kind = _git(repository, "cat-file", "-t", oid).decode("ascii", errors="strict").strip()
    if actual_kind != kind:
        raise TreeRejected(f"expected {kind} object, got {actual_kind}")
    size_text = _git(repository, "cat-file", "-s", oid).decode("ascii", errors="strict").strip()
    try:
        size = int(size_text)
    except ValueError as exc:
        raise TreeRejected("invalid object size") from exc
    if size < 0 or size > maximum:
        raise TreeRejected(f"{kind} object exceeds size bound")
    raw = _git(repository, "cat-file", kind, oid)
    if len(raw) != size:
        raise TreeRejected("object size mismatch")
    _check_object(algorithm, kind, oid, raw)
    return raw


def _check_blob(repository: Path, algorithm: str, oid: str) -> None:
    raw = _bounded_object(repository, algorithm, "blob", oid, _MAX_BLOB_BYTES)
    for prefix in _LFS_PREFIXES:
        if raw.startswith(prefix):
            raise TreeRejected("Git LFS pointer rejected")


def _path(raw: bytes) -> str:
    if not raw or b"\x00" in raw or b"/" in raw or b"\\" in raw:
        raise TreeRejected("unsafe tree component")
    try:
        name = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise TreeRejected("non-utf8 path component") from exc
    if name in (".", "..") or name.lower() == ".git":
        raise TreeRejected("forbidden path component")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in name):
        raise TreeRejected("control character in path component")
    return name


def _resolve_git_dir(repository: str | Path) -> Path:
    repo = Path(repository)
    if not repo.exists():
        raise TreeRejected("repository missing")
    try:
        proc = subprocess.run(
            ["git", "-C", str(repo), "rev-parse", "--absolute-git-dir"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=_git_env(),
            check=False,
        )
    except OSError as exc:
        raise TreeRejected("git unavailable") from exc
    if proc.returncode != 0:
        raise TreeRejected("not a git repository")
    return Path(proc.stdout.decode("utf-8", errors="strict").strip())


def inspect_tree(
    repository: str | Path,
    commit: str,
    *,
    case_sensitive: bool = True,
) -> tuple[TreeEntry, ...]:
    """Inspect a pinned Git commit tree without checking out files."""
    if type(commit) is not str or not _SHA1_RE.fullmatch(commit):
        raise TreeRejected("full 40-hex commit object id required")
    if type(case_sensitive) is not bool:
        raise TreeRejected("case_sensitive must be bool")

    git_dir = _resolve_git_dir(repository)
    fmt = _git(git_dir, "rev-parse", "--show-object-format").decode("ascii").strip()
    if fmt != "sha1":
        raise TreeRejected("unsupported git object format")

    commit_bytes = _bounded_object(git_dir, fmt, "commit", commit, _MAX_COMMIT_BYTES)
    tree_oid: str | None = None
    for line in commit_bytes.splitlines():
        if not line:
            break
        if line.startswith(b"tree "):
            tree_oid = line[5:].decode("ascii", errors="strict")
            break
    if tree_oid is None or not _SHA1_RE.fullmatch(tree_oid):
        raise TreeRejected("commit missing valid tree header")

    entries: list[TreeEntry] = []

    def walk(current_tree_oid: str, prefix: str, depth: int) -> None:
        if depth > _MAX_DEPTH:
            raise TreeRejected("tree nesting exceeds maximum depth")
        raw = _bounded_object(git_dir, fmt, "tree", current_tree_oid, _MAX_TREE_BYTES)
        idx = 0
        total = len(raw)
        seen_raw: set[str] = set()
        seen_nfc: set[str] = set()
        seen_case: set[str] = set()

        while idx < total:
            sp = raw.find(b" ", idx)
            if sp < 0:
                raise TreeRejected("malformed tree entry")
            mode_bytes = raw[idx:sp]
            nul = raw.find(b"\x00", sp + 1)
            if nul < 0 or nul + 1 + 20 > total:
                raise TreeRejected("truncated tree entry")
            name_bytes = raw[sp + 1 : nul]
            oid_bytes = raw[nul + 1 : nul + 21]
            idx = nul + 21

            try:
                mode_str = mode_bytes.decode("ascii", errors="strict")
            except UnicodeDecodeError as exc:
                raise TreeRejected("invalid mode encoding") from exc
            if mode_str not in ("100644", "100755", "40000"):
                raise TreeRejected(f"disallowed or noncanonical mode {mode_str}")

            name = _path(name_bytes)
            if name in seen_raw:
                raise TreeRejected("duplicate tree entry name")
            seen_raw.add(name)

            nfc = unicodedata.normalize("NFC", name)
            if nfc in seen_nfc:
                raise TreeRejected("unicode normalization collision")
            seen_nfc.add(nfc)

            if not case_sensitive:
                folded = nfc.casefold()
                if folded in seen_case:
                    raise TreeRejected("case-insensitive path collision")
                seen_case.add(folded)

            oid = oid_bytes.hex()
            rel_path = f"{prefix}/{name}" if prefix else name

            if mode_str == "40000":
                walk(oid, rel_path, depth + 1)
            else:
                if len(entries) >= _MAX_ENTRIES:
                    raise TreeRejected("tree entry count exceeds bound")
                _check_blob(git_dir, fmt, oid)
                entries.append(TreeEntry(path=rel_path, mode=mode_str, oid=oid))

    walk(tree_oid, "", 0)
    entries.sort(key=lambda entry: entry.path)
    return tuple(entries)
