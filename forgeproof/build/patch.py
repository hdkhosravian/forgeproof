"""Apply a delivered Git patch to a reconstructed, isolated index."""
import hashlib
import os
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

from .tree import TreeRejected, _bounded_object, _git, _git_env, inspect_tree


class PatchRejected(ValueError):
    """The patch could not be safely reconstructed or authorized."""


@dataclass(frozen=True)
class AppliedPatch:
    base_tree: str
    final_tree: str
    patch_digest: str
    base_entries: tuple
    final_entries: tuple
    changed_paths: tuple[str, ...]


def _run(repository, arguments, *, data=None, extra_env=None):
    env = _git_env()
    if extra_env:
        env.update(extra_env)
    try:
        return subprocess.run(["git", "-C", str(repository), *arguments], input=data, env=env,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True).stdout
    except (OSError, subprocess.CalledProcessError) as exc:
        raise PatchRejected("isolated Git operation failed") from exc


def _apply_patch(repository, commit, patch, *, case_sensitive=True, capture=False):
    if type(patch) is not bytes or not patch or len(patch) > 64 * 1024 * 1024:
        raise PatchRejected("invalid patch bytes")
    base_entries = inspect_tree(repository, commit, case_sensitive=case_sensitive)
    algorithm = _git(repository, "rev-parse", "--show-object-format").strip().decode("ascii")
    base_tree = _git(repository, "rev-parse", "--verify", commit + "^{tree}").strip().decode("ascii")
    with tempfile.TemporaryDirectory(prefix="forgeproof-patch-") as temp:
        work = Path(temp)
        _run(work, ["init", "-q", "--template=", "--object-format=" + algorithm])
        rows = []
        for entry in base_entries:
            if entry.mode == "040000":
                continue
            data = _bounded_object(repository, algorithm, "blob", entry.oid, 64 * 1024 * 1024)
            actual = _run(work, ["hash-object", "-w", "--stdin", "--no-filters"], data=data).strip().decode("ascii")
            if actual != entry.oid:
                raise PatchRejected("base object identity mismatch")
            rows.append(entry.mode.encode() + b" " + entry.oid.encode() + b"\t" + entry.path.encode("utf-8") + b"\0")
        if rows:
            _run(work, ["update-index", "-z", "--index-info"], data=b"".join(rows))
        reconstructed = _run(work, ["write-tree"]).strip().decode("ascii")
        if reconstructed != base_tree:
            raise PatchRejected("reconstructed base tree differs")
        _run(work, ["apply", "--cached", "--binary", "--whitespace=nowarn", "-"], data=patch)
        final_tree = _run(work, ["write-tree"]).strip().decode("ascii")
        env = {"GIT_AUTHOR_NAME": "Fixture", "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
               "GIT_COMMITTER_NAME": "Fixture", "GIT_COMMITTER_EMAIL": "fixture@example.invalid",
               "GIT_AUTHOR_DATE": "2000-01-01T00:00:00+0000", "GIT_COMMITTER_DATE": "2000-01-01T00:00:00+0000"}
        final_commit = _run(work, ["commit-tree", final_tree], data=b"isolated tree inspection\n", extra_env=env).strip().decode("ascii")
        try:
            final_entries = inspect_tree(work, final_commit, case_sensitive=case_sensitive)
        except TreeRejected as exc:
            raise PatchRejected("unsafe final tree") from exc
        captured = {}
        total = 0
        if capture:
            for entry in final_entries:
                if entry.mode == "040000":
                    continue
                data = _bounded_object(work, algorithm, "blob", entry.oid, 16 * 1024 * 1024)
                total += len(data)
                if total > 16 * 1024 * 1024:
                    raise PatchRejected("fixture materialization size exceeded")
                captured[entry.path] = (entry.mode, data)
    before = {entry.path: (entry.mode, entry.oid) for entry in base_entries if entry.mode != "040000"}
    after = {entry.path: (entry.mode, entry.oid) for entry in final_entries if entry.mode != "040000"}
    changed = tuple(sorted(path for path in before.keys() | after.keys() if before.get(path) != after.get(path)))
    result = AppliedPatch(base_tree, final_tree, hashlib.sha256(patch).hexdigest(), base_entries, final_entries, changed)
    return (result, captured) if capture else result


def apply_and_check(repository, commit, patch, *, allowed_paths, protected_paths=(), case_sensitive=True):
    """Apply the exact patch and enforce every changed endpoint against scope."""
    import unicodedata
    from .tree import _path

    def validate(paths):
        if isinstance(paths, (str, bytes)):
            raise PatchRejected("path policy must be a collection")
        try:
            result = set(paths)
            if any(type(path) is not str or _path(path.encode("utf-8")) != path for path in result):
                raise PatchRejected("invalid scope path")
            return result
        except (TypeError, UnicodeError, TreeRejected) as exc:
            raise PatchRejected("invalid scope path") from exc

    allowed = validate(allowed_paths)
    protected = validate(protected_paths)
    if not allowed:
        raise PatchRejected("empty write scope")
    result = _apply_patch(repository, commit, patch, case_sensitive=case_sensitive)
    before = {entry.path: entry for entry in result.base_entries if entry.mode != "040000"}
    after = {entry.path: entry for entry in result.final_entries if entry.mode != "040000"}

    def target_key(path):
        normalized = unicodedata.normalize("NFC", path)
        return normalized if case_sensitive else normalized.casefold()

    protected_keys = {target_key(path) for path in protected}
    for path in result.changed_paths:
        key = target_key(path)
        if path not in allowed or any(key == item or key.startswith(item + "/") or item.startswith(key + "/") for item in protected_keys):
            raise PatchRejected("changed path is outside write scope or protected")
        old, new = before.get(path), after.get(path)
        if old is not None and new is not None and old.mode != new.mode:
            raise PatchRejected("file mode change is not authorized")
        if old is None and new is not None and new.mode != "100644":
            raise PatchRejected("new executable is not authorized")
        if old is not None and new is None and old.mode == "100755":
            raise PatchRejected("removing an executable is not authorized")
    if not result.changed_paths:
        raise PatchRejected("patch has no effective change")
    return result


def capture_checked_tree(repository, commit, patch, *, allowed_paths, protected_paths=(), case_sensitive=True):
    """Reapply an authorized patch and capture only bytes of the exact checked tree."""
    checked = apply_and_check(repository, commit, patch, allowed_paths=allowed_paths,
                              protected_paths=protected_paths, case_sensitive=case_sensitive)
    reconstructed, contents = _apply_patch(repository, commit, patch, case_sensitive=case_sensitive, capture=True)
    if reconstructed != checked:
        raise PatchRejected("reconstructed tree differs from authorized tree")
    return checked, contents
