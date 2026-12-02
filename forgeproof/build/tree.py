"""Inspect Git objects without checkout or candidate execution."""
import hashlib
import os
import re
import subprocess
import unicodedata
from dataclasses import dataclass
from pathlib import Path


class TreeRejected(ValueError):
    """The object tree is unsafe or cannot be inspected."""


@dataclass(frozen=True)
class TreeEntry:
    path: str
    mode: str
    oid: str


def _git_env():
    return {"PATH": os.defpath, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
                   "GIT_NO_REPLACE_OBJECTS": "1", "GIT_NO_LAZY_FETCH": "1",
                   "GIT_TERMINAL_PROMPT": "0", "GIT_OPTIONAL_LOCKS": "0", "LC_ALL": "C"}


def _git(repository, *arguments):
    try:
        return subprocess.run(["git", "-C", str(repository), *arguments], env=_git_env(),
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True).stdout
    except (OSError, subprocess.CalledProcessError) as exc:
        raise TreeRejected("Git object inspection failed") from exc


def _check_object(algorithm, kind, oid, data):
    digest = hashlib.new(algorithm)
    digest.update(kind.encode("ascii") + b" " + str(len(data)).encode("ascii") + b"\0")
    digest.update(data)
    if digest.hexdigest() != oid:
        raise TreeRejected("Git object identity mismatch")


def _bounded_object(repository, algorithm, kind, oid, maximum):
    size_bytes = _git(repository, "cat-file", "-s", oid).strip()
    if not re.fullmatch(rb"0|[1-9][0-9]*", size_bytes) or int(size_bytes) > maximum:
        raise TreeRejected("Git object size limit exceeded")
    data = _git(repository, "cat-file", kind, oid)
    if len(data) != int(size_bytes):
        raise TreeRejected("Git object length mismatch")
    _check_object(algorithm, kind, oid, data)
    return data


def _check_blob(repository, algorithm, oid):
    size_bytes = _git(repository, "cat-file", "-s", oid).strip()
    if not re.fullmatch(rb"0|[1-9][0-9]*", size_bytes):
        raise TreeRejected("invalid blob length")
    size = int(size_bytes)
    if size > 64 * 1024 * 1024:
        raise TreeRejected("blob size limit exceeded")
    digest = hashlib.new(algorithm)
    digest.update(b"blob " + size_bytes + b"\0")
    try:
        process = subprocess.Popen(["git", "-C", str(repository), "cat-file", "blob", oid],
                                   env=_git_env(), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    except OSError as exc:
        raise TreeRejected("blob inspection failed") from exc
    prefix = b""
    total = 0
    try:
        while True:
            block = process.stdout.read(65536)
            if not block:
                break
            total += len(block)
            if total > size:
                raise TreeRejected("blob length mismatch")
            digest.update(block)
            if len(prefix) < 1024:
                prefix += block[:1024 - len(prefix)]
        if process.wait() != 0 or total != size or digest.hexdigest() != oid:
            raise TreeRejected("blob identity mismatch")
    finally:
        process.stdout.close()
        if process.poll() is None:
            process.kill()
            process.wait()
    if prefix.startswith((b"version https://git-lfs.github.com/spec/v1",
                          b"version https://hawser.github.com/spec/v1")):
        raise TreeRejected("LFS pointers are not enabled")


def _path(raw):
    try:
        path = raw.decode("utf-8", "strict")
    except UnicodeError as exc:
        raise TreeRejected("non-UTF-8 Git path") from exc
    parts = path.split("/")
    if (not path or path.startswith("/") or "\\" in path or
            any(part in ("", ".", "..") or part.casefold() == ".git" for part in parts) or
            any(unicodedata.category(char) == "Cc" for char in path)):
        raise TreeRejected("unsafe Git path")
    return path


def inspect_tree(repository, commit, *, case_sensitive=True):
    """Return a stable manifest after validating object paths and file modes.

    This is inspection only. `case_sensitive=False` simulates a case-insensitive
    target; it is not a qualification of any specific non-Linux platform.
    """
    if type(case_sensitive) is not bool:
        raise ValueError("case_sensitive must be boolean")
    repository = Path(repository)
    object_format = _git(repository, "rev-parse", "--show-object-format").strip()
    length = {b"sha1": 40, b"sha256": 64}.get(object_format)
    if length is None or type(commit) is not str or not re.fullmatch(r"[0-9a-f]{" + str(length) + "}", commit, re.ASCII):
        raise TreeRejected("commit must be a full object ID")
    if _git(repository, "cat-file", "-t", commit).strip() != b"commit":
        raise TreeRejected("object is not a commit")
    algorithm = object_format.decode("ascii")
    _bounded_object(repository, algorithm, "commit", commit, 1024 * 1024)
    root = _git(repository, "rev-parse", "--verify", commit + "^{tree}").strip()
    if not re.fullmatch(rb"[0-9a-f]{" + str(length).encode() + rb"}", root):
        raise TreeRejected("invalid root tree ID")
    entries = []
    names = set()
    pending = [(root.decode(), b"", 0)]
    while pending:
        tree_id, prefix, depth = pending.pop()
        if depth > 128:
            raise TreeRejected("tree nesting too deep")
        if _git(repository, "cat-file", "-t", tree_id).strip() != b"tree":
            raise TreeRejected("missing or invalid tree")
        raw = _bounded_object(repository, algorithm, "tree", tree_id, 16 * 1024 * 1024)
        offset = 0
        while offset < len(raw):
            space = raw.find(b" ", offset)
            nul = raw.find(b"\0", space + 1) if space >= 0 else -1
            if space < 0 or nul < 0 or nul + 1 + length // 2 > len(raw):
                raise TreeRejected("malformed raw tree")
            mode = raw[offset:space]
            name = raw[space + 1:nul]
            oid = raw[nul + 1:nul + 1 + length // 2].hex()
            offset = nul + 1 + length // 2
            if not name or b"/" in name:
                raise TreeRejected("invalid raw tree name")
            if mode not in (b"40000", b"100644", b"100755"):
                raise TreeRejected("unsupported Git object mode")
            path_bytes = prefix + b"/" + name if prefix else name
            path = _path(path_bytes)
            normalized = unicodedata.normalize("NFC", path)
            key = normalized if case_sensitive else normalized.casefold()
            if key in names:
                raise TreeRejected("target path collision")
            names.add(key)
            if len(names) > 100000:
                raise TreeRejected("tree entry limit exceeded")
            if mode == b"40000":
                entries.append(TreeEntry(path, "040000", oid))
                pending.append((oid, path_bytes, depth + 1))
            else:
                if _git(repository, "cat-file", "-t", oid).strip() != b"blob":
                    raise TreeRejected("missing or invalid blob")
                _check_blob(repository, algorithm, oid)
                entries.append(TreeEntry(path, mode.decode(), oid))
    return tuple(sorted(entries, key=lambda entry: entry.path.encode("utf-8")))
