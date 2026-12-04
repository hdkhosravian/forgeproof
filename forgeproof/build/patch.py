"""Apply candidate patches in an isolated Git index and enforce path/mode scope."""
from __future__ import annotations

import hashlib
import re
import subprocess
import tempfile
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from .tree import TreeEntry, TreeRejected, _read_verified_object, commit_tree_oid, git_env, inspect_tree_object

_MODE_HEADER_RE = re.compile(rb"^(?:old mode|new mode) ([0-9]{6})\r?$", re.MULTILINE)


class PatchRejected(ValueError):
    """Raised when a patch cannot be cleanly applied or violates scope/mode rules."""


@dataclass(frozen=True)
class CheckedPatch:
    base_tree: str
    final_tree: str
    patch_digest: str
    changed_paths: tuple[str, ...]
    final_entries: tuple[TreeEntry, ...]


def _normalize_path_collection(paths: Iterable[str], name: str) -> frozenset[str]:
    if isinstance(paths, (str, bytes)):
        raise ValueError(f"{name} must be a collection of path strings, not {type(paths).__name__}")
    items = list(paths)
    if any(type(p) is not str or not p for p in items):
        raise ValueError(f"{name} must contain non-empty strings")
    return frozenset(items)


def _path_key(path: str, case_sensitive: bool) -> str:
    # Unicode-normalizing targets treat NFC/NFD spellings as one path.
    normalized = unicodedata.normalize("NFC", path)
    return normalized if case_sensitive else normalized.casefold()

def _match_path(path: str, path_set: frozenset[str], *, case_sensitive: bool, prefix: bool = False) -> bool:
    key = _path_key(path, case_sensitive)
    for item in path_set:
        base = _path_key(item, case_sensitive).rstrip("/")
        if key == base or (prefix and key.startswith(base + "/")):
            return True
    return False


def _git(repo: Path, *args: str, data: bytes | None = None, env: dict[str, str] | None = None) -> bytes:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        input=data,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env if env is not None else git_env(),
        check=False,
    )
    if proc.returncode != 0:
        detail = proc.stderr.decode("utf-8", errors="replace").strip()
        raise PatchRejected(f"git {' '.join(args)} failed: {detail}")
    return proc.stdout


def _apply_patch_in_isolated_repo(
    repo: str | Path,
    commit: str,
    patch: bytes,
    *,
    case_sensitive: bool = True,
    capture_blobs: bool = False,
) -> tuple[str, str, tuple[TreeEntry, ...], tuple[TreeEntry, ...], list[tuple[str, str, str, str, str | None]], dict[str, tuple[str, bytes]]]:
    if type(patch) is not bytes or not patch:
        raise PatchRejected("patch must be non-empty bytes")
    if type(case_sensitive) is not bool:
        raise PatchRejected("case_sensitive must be a bool")

    repo_path = Path(repo)
    try:
        base_tree = commit_tree_oid(repo_path, commit)
        base_entries = inspect_tree_object(repo_path, base_tree, case_sensitive=case_sensitive)
    except TreeRejected as exc:
        raise PatchRejected(str(exc)) from exc

    with tempfile.TemporaryDirectory(prefix="forgeproof-patch-") as tmp:
        tmp_root = Path(tmp)
        scratch_bare = tmp_root / "scratch.git"
        # Fresh empty-template object database holding only blobs re-verified against their pinned IDs.
        _git(tmp_root, "init", "-q", "--bare", "--template=", str(scratch_bare), env=git_env())
        index_file = tmp_root / "index"
        env = {**git_env(), "GIT_INDEX_FILE": str(index_file)}
        records = bytearray()
        try:
            for entry in base_entries:
                blob = _read_verified_object(repo_path, "blob", entry.oid)
                if _git(scratch_bare, "hash-object", "-w", "--stdin", data=blob).decode("ascii").strip() != entry.oid:
                    raise PatchRejected("copied base blob changed identity")
                records += f"{entry.mode} {entry.oid}\t{entry.path}".encode("utf-8") + b"\0"
        except TreeRejected as exc:
            raise PatchRejected(str(exc)) from exc
        _git(scratch_bare, "update-index", "--add", "-z", "--index-info", data=bytes(records), env=env)
        if _git(scratch_bare, "write-tree", env=env).decode("ascii").strip() != base_tree:
            raise PatchRejected("reconstructed base tree differs from the pinned base")
        _git(scratch_bare, "apply", "--cached", "--binary", "-", data=patch, env=env)
        final_tree = _git(scratch_bare, "write-tree", env=env).decode("ascii", errors="strict").strip()

        try:
            final_entries = inspect_tree_object(scratch_bare, final_tree, case_sensitive=case_sensitive)
        except TreeRejected as exc:
            raise PatchRejected(str(exc)) from exc

        # Inspect diff-tree with rename detection (-M) to catch mode changes hidden across renames.
        diff_raw = _git(scratch_bare, "diff-tree", "-r", "-M", "-z", base_tree, final_tree)
        diff_records: list[tuple[str, str, str, str, str | None]] = []
        if diff_raw:
            parts = diff_raw.split(b"\0")
            idx = 0
            while idx < len(parts):
                meta = parts[idx]
                if not meta:
                    idx += 1
                    continue
                # Format: :<old_mode> <new_mode> <old_oid> <new_oid> <status>
                meta_str = meta.decode("utf-8", errors="strict")
                if not meta_str.startswith(":"):
                    raise PatchRejected(f"unexpected diff-tree output: {meta_str!r}")
                fields = meta_str[1:].split()
                old_mode, new_mode, _old_oid, _new_oid, status = fields[:5]
                src_path = parts[idx + 1].decode("utf-8", errors="strict")
                if status.startswith("R") or status.startswith("C"):
                    dst_path = parts[idx + 2].decode("utf-8", errors="strict")
                    diff_records.append((status, old_mode, new_mode, src_path, dst_path))
                    idx += 3
                else:
                    diff_records.append((status, old_mode, new_mode, src_path, None))
                    idx += 2

        blobs: dict[str, tuple[str, bytes]] = {}
        if capture_blobs:
            for entry in final_entries:
                blob_bytes = _git(scratch_bare, "cat-file", "blob", entry.oid)
                blobs[entry.path] = (entry.mode, blob_bytes)

        return base_tree, final_tree, base_entries, final_entries, diff_records, blobs


def _apply_patch(
    repo: str | Path,
    commit: str,
    patch: bytes,
    *,
    case_sensitive: bool = True,
) -> CheckedPatch:
    """Apply patch bytes to an isolated Git index and return the reconstructed tree summary."""
    base_tree, final_tree, base_entries, final_entries, _diff_records, _ = _apply_patch_in_isolated_repo(
        repo, commit, patch, case_sensitive=case_sensitive, capture_blobs=False
    )
    base_map = {e.path: (e.mode, e.oid) for e in base_entries}
    final_map = {e.path: (e.mode, e.oid) for e in final_entries}
    changed = sorted(p for p in set(base_map) | set(final_map) if base_map.get(p) != final_map.get(p))
    return CheckedPatch(
        base_tree=base_tree,
        final_tree=final_tree,
        patch_digest=hashlib.sha256(patch).hexdigest(),
        changed_paths=tuple(changed),
        final_entries=final_entries,
    )


def _check_scope_and_modes(
    patch: bytes,
    base_entries: tuple[TreeEntry, ...],
    final_entries: tuple[TreeEntry, ...],
    diff_records: list[tuple[str, str, str, str, str | None]],
    *,
    allowed_paths: frozenset[str],
    protected_paths: frozenset[str],
    case_sensitive: bool,
) -> tuple[str, ...]:
    # Reject explicit mode changes declared in raw git patch headers.
    if _MODE_HEADER_RE.search(patch):
        raise PatchRejected("mode changes are not permitted")

    base_map = {e.path: (e.mode, e.oid) for e in base_entries}
    final_map = {e.path: (e.mode, e.oid) for e in final_entries}
    changed_paths = sorted(p for p in set(base_map) | set(final_map) if base_map.get(p) != final_map.get(p))

    for status, old_mode, new_mode, src_path, dst_path in diff_records:
        touched = [src_path] + ([dst_path] if dst_path is not None else [])
        for path in touched:
            if _match_path(path, protected_paths, case_sensitive=case_sensitive, prefix=True):
                raise PatchRejected(f"patch touches protected path: {path}")
            if not _match_path(path, allowed_paths, case_sensitive=case_sensitive):
                raise PatchRejected(f"patch modifies out-of-scope path: {path}")
        if status.startswith(("M", "R", "C")) and old_mode != new_mode:
            raise PatchRejected(f"mode change rejected for {src_path}: {old_mode} -> {new_mode}")
        # Adding, removing or moving an executable file is a mode change of the tree.
        if (status.startswith("D") and old_mode == "100755") or (not status.startswith(("M", "D")) and new_mode == "100755"):
            raise PatchRejected(f"executable file addition or removal rejected: {src_path}")

    for path in changed_paths:
        if _match_path(path, protected_paths, case_sensitive=case_sensitive, prefix=True):
            raise PatchRejected(f"patch touches protected path: {path}")
        if not _match_path(path, allowed_paths, case_sensitive=case_sensitive):
            raise PatchRejected(f"patch modifies out-of-scope path: {path}")
        if path in base_map and path in final_map and base_map[path][0] != final_map[path][0]:
            raise PatchRejected(f"mode change rejected for {path}")

    return tuple(changed_paths)


def apply_and_check(
    repo: str | Path,
    commit: str,
    patch: bytes,
    *,
    allowed_paths: Iterable[str],
    protected_paths: Iterable[str] = (),
    case_sensitive: bool = True,
) -> CheckedPatch:
    """Apply patch in isolation and verify path scope, protected paths, and mode invariants."""
    allowed = _normalize_path_collection(allowed_paths, "allowed_paths")
    protected = _normalize_path_collection(protected_paths, "protected_paths")
    base_tree, final_tree, base_entries, final_entries, diff_records, _ = _apply_patch_in_isolated_repo(
        repo, commit, patch, case_sensitive=case_sensitive, capture_blobs=False
    )
    changed_paths = _check_scope_and_modes(
        patch,
        base_entries,
        final_entries,
        diff_records,
        allowed_paths=allowed,
        protected_paths=protected,
        case_sensitive=case_sensitive,
    )
    return CheckedPatch(
        base_tree=base_tree,
        final_tree=final_tree,
        patch_digest=hashlib.sha256(patch).hexdigest(),
        changed_paths=changed_paths,
        final_entries=final_entries,
    )


def capture_checked_tree(
    repo: str | Path,
    commit: str,
    patch: bytes,
    *,
    allowed_paths: Iterable[str],
    protected_paths: Iterable[str] = (),
    case_sensitive: bool = True,
) -> tuple[CheckedPatch, dict[str, tuple[str, bytes]]]:
    """Apply and check patch, returning both CheckedPatch and exact final file bytes."""
    allowed = _normalize_path_collection(allowed_paths, "allowed_paths")
    protected = _normalize_path_collection(protected_paths, "protected_paths")
    base_tree, final_tree, base_entries, final_entries, diff_records, blobs = _apply_patch_in_isolated_repo(
        repo, commit, patch, case_sensitive=case_sensitive, capture_blobs=True
    )
    changed_paths = _check_scope_and_modes(
        patch,
        base_entries,
        final_entries,
        diff_records,
        allowed_paths=allowed,
        protected_paths=protected,
        case_sensitive=case_sensitive,
    )
    checked = CheckedPatch(
        base_tree=base_tree,
        final_tree=final_tree,
        patch_digest=hashlib.sha256(patch).hexdigest(),
        changed_paths=changed_paths,
        final_entries=final_entries,
    )
    return checked, blobs
