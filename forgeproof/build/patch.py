"""Isolated index-only patch application and path/mode scope checking (T023)."""
from __future__ import annotations

import hashlib
import os
import subprocess
import tempfile
import unicodedata
from dataclasses import dataclass
from pathlib import Path

from .tree import (
    TreeEntry,
    TreeRejected,
    _bounded_object,
    _git,
    _git_env,
    _resolve_git_dir,
    inspect_tree,
)

_MAX_BLOB_BYTES = 64 * 1024 * 1024


class PatchRejected(ValueError):
    """The patch could not be safely reconstructed or authorized."""


@dataclass(frozen=True)
class AppliedPatch:
    base_tree: str
    final_tree: str
    patch_digest: str
    base_entries: tuple[TreeEntry, ...]
    final_entries: tuple[TreeEntry, ...]
    changed_paths: tuple[str, ...]


def _run(
    repository: Path,
    arguments: list[str],
    *,
    data: bytes | None = None,
    extra_env: dict[str, str] | None = None,
) -> bytes:
    env = _git_env()
    if extra_env:
        env.update(extra_env)
    try:
        proc = subprocess.run(
            ["git", "--git-dir", str(repository), *arguments],
            input=data,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            check=False,
        )
    except OSError as exc:
        raise PatchRejected("git unavailable") from exc
    if proc.returncode != 0:
        raise PatchRejected(f"git operation failed: {' '.join(arguments)}")
    return proc.stdout


def _apply_patch(
    repository: str | Path,
    commit: str,
    patch: bytes,
    *,
    case_sensitive: bool = True,
    capture: bool = False,
) -> tuple[AppliedPatch, dict[str, tuple[str, bytes]] | None]:
    if type(patch) is not bytes or not patch:
        raise PatchRejected("patch bytes required")
    try:
        base_entries = inspect_tree(repository, commit, case_sensitive=case_sensitive)
        source_git_dir = _resolve_git_dir(repository)
        base_tree = _git(source_git_dir, "rev-parse", f"{commit}^{{tree}}").decode("ascii").strip()
    except TreeRejected as exc:
        raise PatchRejected(str(exc)) from exc

    patch_digest = hashlib.sha256(patch).hexdigest()

    with tempfile.TemporaryDirectory(prefix="forgeproof-patch-") as tmp:
        tmp_root = Path(tmp)
        empty_template = tmp_root / "template"
        empty_template.mkdir(mode=0o700)
        isolated = tmp_root / "isolated.git"
        env = _git_env()
        init = subprocess.run(
            [
                "git",
                "init",
                "-q",
                "--bare",
                "--object-format=sha1",
                f"--template={empty_template}",
                str(isolated),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            check=False,
        )
        if init.returncode != 0:
            raise PatchRejected("failed to initialize isolated git database")

        index_file = tmp_root / "index"
        index_env = {"GIT_INDEX_FILE": str(index_file)}
        index_lines = bytearray()

        for entry in base_entries:
            try:
                blob_data = _bounded_object(source_git_dir, "sha1", "blob", entry.oid, _MAX_BLOB_BYTES)
            except TreeRejected as exc:
                raise PatchRejected(str(exc)) from exc
            written_oid = _run(
                isolated,
                ["hash-object", "-w", "--stdin"],
                data=blob_data,
                extra_env=index_env,
            ).decode("ascii").strip()
            if written_oid != entry.oid:
                raise PatchRejected("reconstructed blob oid mismatch")
            index_lines.extend(f"{entry.mode} {entry.oid} 0\t{entry.path}\0".encode("utf-8"))

        if index_lines:
            _run(
                isolated,
                ["update-index", "-z", "--index-info"],
                data=bytes(index_lines),
                extra_env=index_env,
            )

        reconstructed_base_tree = _run(
            isolated,
            ["write-tree"],
            extra_env=index_env,
        ).decode("ascii").strip()
        if reconstructed_base_tree != base_tree:
            raise PatchRejected("reconstructed base tree does not match pinned commit")

        _run(
            isolated,
            ["apply", "--cached", "--binary"],
            data=patch,
            extra_env=index_env,
        )
        final_tree = _run(
            isolated,
            ["write-tree"],
            extra_env=index_env,
        ).decode("ascii").strip()

        commit_env = {
            **index_env,
            "GIT_AUTHOR_NAME": "Forgeproof",
            "GIT_AUTHOR_EMAIL": "forgeproof@invalid",
            "GIT_AUTHOR_DATE": "2024-01-01T00:00:00Z",
            "GIT_COMMITTER_NAME": "Forgeproof",
            "GIT_COMMITTER_EMAIL": "forgeproof@invalid",
            "GIT_COMMITTER_DATE": "2024-01-01T00:00:00Z",
        }
        final_commit = _run(
            isolated,
            ["commit-tree", final_tree, "-m", "reconstructed"],
            extra_env=commit_env,
        ).decode("ascii").strip()

        try:
            final_entries = inspect_tree(isolated, final_commit, case_sensitive=case_sensitive)
        except TreeRejected as exc:
            raise PatchRejected(str(exc)) from exc

        base_map = {e.path: (e.mode, e.oid) for e in base_entries}
        final_map = {e.path: (e.mode, e.oid) for e in final_entries}
        changed = tuple(
            sorted(
                path
                for path in (set(base_map) | set(final_map))
                if base_map.get(path) != final_map.get(path)
            )
        )

        contents: dict[str, tuple[str, bytes]] | None = None
        if capture:
            contents = {}
            for entry in final_entries:
                try:
                    raw = _bounded_object(isolated, "sha1", "blob", entry.oid, _MAX_BLOB_BYTES)
                except TreeRejected as exc:
                    raise PatchRejected(str(exc)) from exc
                contents[entry.path] = (entry.mode, raw)

        return (
            AppliedPatch(
                base_tree=base_tree,
                final_tree=final_tree,
                patch_digest=patch_digest,
                base_entries=base_entries,
                final_entries=final_entries,
                changed_paths=changed,
            ),
            contents,
        )


def _check_scope_and_modes(
    applied: AppliedPatch,
    *,
    allowed_paths,
    protected_paths=(),
    case_sensitive: bool = True,
) -> AppliedPatch:
    def validate(paths) -> set[str]:
        if isinstance(paths, (str, bytes)) or not isinstance(paths, (set, frozenset, list, tuple)):
            raise ValueError("path collections must be non-string iterables")
        cleaned: set[str] = set()
        for p in paths:
            if type(p) is not str or not p or p.startswith("/") or "\\" in p or "\x00" in p:
                raise ValueError("invalid path specification")
            parts = p.split("/")
            if any(part in ("", ".", "..") or part.lower() == ".git" for part in parts):
                raise ValueError("unsafe path specification")
            cleaned.add(p)
        return cleaned

    allowed = validate(allowed_paths)
    protected = validate(protected_paths)
    if not applied.changed_paths:
        raise PatchRejected("patch produced no tree changes")

    base_map = {e.path: (e.mode, e.oid) for e in applied.base_entries}
    final_map = {e.path: (e.mode, e.oid) for e in applied.final_entries}

    def target_key(path: str) -> str:
        norm = unicodedata.normalize("NFC", path)
        return norm if case_sensitive else norm.casefold()

    protected_keys = {target_key(p) for p in protected}

    def is_protected(path: str) -> bool:
        key = target_key(path)
        for prot in protected_keys:
            if key == prot or key.startswith(prot + "/"):
                return True
        return False

    for path in applied.changed_paths:
        if path not in allowed:
            raise PatchRejected(f"path outside write scope: {path}")
        if is_protected(path):
            raise PatchRejected(f"protected path touched: {path}")
        old = base_map.get(path)
        new = final_map.get(path)
        if old is not None and new is not None:
            if old[0] != new[0]:
                raise PatchRejected(f"file mode change rejected: {path}")
        elif old is None and new is not None:
            if new[0] == "100755":
                raise PatchRejected(f"executable addition rejected: {path}")
        elif old is not None and new is None:
            if old[0] == "100755":
                raise PatchRejected(f"executable removal rejected: {path}")

    return applied


def apply_and_check(
    repository: str | Path,
    commit: str,
    patch: bytes,
    *,
    allowed_paths,
    protected_paths=(),
    case_sensitive: bool = True,
) -> AppliedPatch:
    """Apply patch bytes to an isolated clean index and enforce path/mode scope."""
    # Validate path collections up front before running git.
    if isinstance(allowed_paths, (str, bytes)) or isinstance(protected_paths, (str, bytes)):
        raise ValueError("path collections must not be strings")
    applied, _ = _apply_patch(repository, commit, patch, case_sensitive=case_sensitive, capture=False)
    return _check_scope_and_modes(
        applied,
        allowed_paths=allowed_paths,
        protected_paths=protected_paths,
        case_sensitive=case_sensitive,
    )


def capture_checked_tree(
    repository: str | Path,
    commit: str,
    patch: bytes,
    *,
    allowed_paths,
    protected_paths=(),
    case_sensitive: bool = True,
) -> tuple[AppliedPatch, dict[str, tuple[str, bytes]]]:
    """Reconstruct and capture exact verified bytes of the patched tree."""
    if isinstance(allowed_paths, (str, bytes)) or isinstance(protected_paths, (str, bytes)):
        raise ValueError("path collections must not be strings")
    applied, contents = _apply_patch(repository, commit, patch, case_sensitive=case_sensitive, capture=True)
    checked = _check_scope_and_modes(
        applied,
        allowed_paths=allowed_paths,
        protected_paths=protected_paths,
        case_sensitive=case_sensitive,
    )
    assert contents is not None
    return checked, contents
