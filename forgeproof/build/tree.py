"""Pre-checkout Git tree inspection rejecting unsafe paths, links, submodules, and LFS pointers."""
from __future__ import annotations

import hashlib
import os
import re
import subprocess
import unicodedata
from dataclasses import dataclass
from pathlib import Path

_OID_RE = re.compile(r"[0-9a-f]{40}\Z", re.ASCII)
_ALLOWED_MODES = frozenset({"100644", "100755", "40000"})
_LFS_PREFIXES = (
    b"version https://git-lfs.github.com/spec/v1",
    b"version https://hawser.github.com/spec/v1",
)


# Documented bounds: commit 1 MiB, tree 16 MiB, blob 64 MiB, depth 128, 100,000 entries.
_MAX_BYTES = {"commit": 1 << 20, "tree": 16 << 20, "blob": 64 << 20}
_MAX_DEPTH = 128
_MAX_ENTRIES = 100_000

def git_env() -> dict[str, str]:
    """Environment that disables replacement objects, lazy fetches and ambient Git configuration."""
    return {
        **os.environ,
        "GIT_NO_REPLACE_OBJECTS": "1",
        "GIT_NO_LAZY_FETCH": "1",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_OPTIONAL_LOCKS": "0",
    }

class TreeRejected(ValueError):
    """Raised when a Git commit or tree violates pre-checkout safety invariants."""


@dataclass(frozen=True)
class TreeEntry:
    path: str
    mode: str
    oid: str


def _run_git(repo: Path, *args: str, data: bytes | None = None) -> bytes:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        input=data,
        env=git_env(),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if proc.returncode != 0:
        detail = proc.stderr.decode("utf-8", errors="replace").strip()
        raise TreeRejected(f"git {' '.join(args)} failed: {detail}")
    return proc.stdout


def _object_header(repo: Path, oid: str) -> tuple[str, int]:
    if not isinstance(oid, str) or not _OID_RE.fullmatch(oid):
        raise TreeRejected("invalid git object id")
    fields = _run_git(repo, "cat-file", "--batch-check", data=oid.encode("ascii") + b"\n").decode("ascii", errors="strict").split()
    if len(fields) != 3 or fields[0] != oid or not fields[2].isdigit():
        raise TreeRejected("missing git object")
    return fields[1], int(fields[2])


def _read_verified_object(repo: Path, kind: str, oid: str) -> bytes:
    actual_kind, size = _object_header(repo, oid)
    if actual_kind != kind:
        raise TreeRejected(f"expected {kind} object, got {actual_kind}")
    if size > _MAX_BYTES[kind]:
        raise TreeRejected(f"git {kind} object exceeds size bound")
    data = _run_git(repo, "cat-file", kind, oid)
    header = f"{kind} {len(data)}\0".encode("ascii")
    if hashlib.sha1(header + data).hexdigest() != oid:
        raise TreeRejected(f"corrupt git {kind} object {oid}")
    return data


def _is_lfs_pointer(blob: bytes) -> bool:
    if not blob or len(blob) > 4096:
        return False
    lines = blob.splitlines()
    if not lines:
        return False
    first = lines[0].strip()
    if first not in _LFS_PREFIXES:
        return False
    has_oid = any(line.startswith(b"oid sha256:") for line in lines[1:])
    has_size = any(line.startswith(b"size ") for line in lines[1:])
    return has_oid and has_size


def _validate_component(raw_name: bytes) -> str:
    if not raw_name:
        raise TreeRejected("empty path component")
    try:
        name = raw_name.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise TreeRejected("non-utf8 path component") from exc
    if name in (".", "..") or "/" in name or "\\" in name or any(ord(ch) < 32 or ord(ch) == 127 for ch in name):
        raise TreeRejected(f"unsafe path component: {name!r}")
    if name.casefold() == ".git":
        raise TreeRejected("reserved .git path component")
    return name


def _parse_raw_tree(raw: bytes) -> list[tuple[str, bytes, str]]:
    entries: list[tuple[str, bytes, str]] = []
    pos = 0
    total = len(raw)
    while pos < total:
        space = raw.find(b" ", pos)
        if space < 0:
            raise TreeRejected("malformed raw tree entry")
        nul = raw.find(b"\0", space + 1)
        if nul < 0 or nul + 21 > total:
            raise TreeRejected("truncated raw tree entry")
        try:
            mode = raw[pos:space].decode("ascii", errors="strict")
        except UnicodeDecodeError as exc:
            raise TreeRejected("non-ascii tree mode") from exc
        raw_name = raw[space + 1 : nul]
        oid = raw[nul + 1 : nul + 21].hex()
        entries.append((mode, raw_name, oid))
        pos = nul + 21
    return entries


def inspect_tree_object(
    repo: str | Path,
    tree_oid: str,
    *,
    case_sensitive: bool = True,
) -> tuple[TreeEntry, ...]:
    """Inspect a Git tree object recursively without creating a working tree checkout."""
    repo_path = Path(repo)
    if not isinstance(tree_oid, str) or not _OID_RE.fullmatch(tree_oid):
        raise TreeRejected("tree oid must be a full 40-char lowercase hex sha1")
    if type(case_sensitive) is not bool:
        raise TreeRejected("case_sensitive must be a bool")

    collected: list[TreeEntry] = []
    seen_full_nfc: set[str] = set()
    seen_full_folded: set[str] = set()
    total_entries = 0

    def _walk(current_oid: str, prefix: str, depth: int) -> None:
        nonlocal total_entries
        if depth > _MAX_DEPTH:
            raise TreeRejected("tree nesting exceeds bound")
        raw_tree = _read_verified_object(repo_path, "tree", current_oid)
        raw_entries = _parse_raw_tree(raw_tree)
        seen_raw: set[bytes] = set()
        seen_nfc: set[str] = set()
        seen_folded: set[str] = set()

        for mode, raw_name, child_oid in raw_entries:
            total_entries += 1
            if total_entries > _MAX_ENTRIES:
                raise TreeRejected("tree entry count exceeds bound")
            if mode not in _ALLOWED_MODES:
                raise TreeRejected(f"disallowed git mode: {mode}")
            if raw_name in seen_raw:
                raise TreeRejected("duplicate raw tree entry name")
            seen_raw.add(raw_name)

            name = _validate_component(raw_name)
            nfc = unicodedata.normalize("NFC", name)
            if nfc in seen_nfc:
                raise TreeRejected(f"unicode normalization collision: {name!r}")
            seen_nfc.add(nfc)

            folded = nfc.casefold()
            if not case_sensitive and folded in seen_folded:
                raise TreeRejected(f"case-insensitive name collision: {name!r}")
            seen_folded.add(folded)

            rel_path = f"{prefix}/{name}" if prefix else name
            rel_nfc = unicodedata.normalize("NFC", rel_path)
            if rel_nfc in seen_full_nfc:
                raise TreeRejected(f"duplicate normalized path: {rel_path!r}")
            seen_full_nfc.add(rel_nfc)
            if not case_sensitive:
                rel_fold = rel_nfc.casefold()
                if rel_fold in seen_full_folded:
                    raise TreeRejected(f"case-insensitive path collision: {rel_path!r}")
                seen_full_folded.add(rel_fold)

            if mode == "40000":
                _walk(child_oid, rel_path, depth + 1)
            else:
                blob = _read_verified_object(repo_path, "blob", child_oid)
                if _is_lfs_pointer(blob):
                    raise TreeRejected(f"git lfs pointer rejected: {rel_path}")
                collected.append(TreeEntry(path=rel_path, mode=mode, oid=child_oid))

    _walk(tree_oid, "", 1)
    collected.sort(key=lambda e: e.path)
    return tuple(collected)


def commit_tree_oid(repo: str | Path, commit: str) -> str:
    """Resolve and validate the root tree OID of an exact 40-char commit OID."""
    repo_path = Path(repo)
    if not isinstance(commit, str) or not _OID_RE.fullmatch(commit):
        raise TreeRejected("commit must be a full 40-char lowercase hex sha1")
    raw_commit = _read_verified_object(repo_path, "commit", commit)
    first_line = raw_commit.split(b"\n", 1)[0]
    if not first_line.startswith(b"tree "):
        raise TreeRejected("commit missing tree header")
    tree_oid = first_line[5:].decode("ascii", errors="strict").strip()
    if not _OID_RE.fullmatch(tree_oid):
        raise TreeRejected("invalid tree oid in commit")
    return tree_oid


def inspect_tree(
    repo: str | Path,
    commit: str,
    *,
    case_sensitive: bool = True,
) -> tuple[TreeEntry, ...]:
    """Inspect all regular files in a Git commit without checking out a working tree."""
    tree_oid = commit_tree_oid(repo, commit)
    return inspect_tree_object(repo, tree_oid, case_sensitive=case_sensitive)
