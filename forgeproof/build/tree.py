"""Inspect Git objects without checkout or candidate execution."""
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


def _git(repository, *arguments):
    environment = {"PATH": os.defpath, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
                   "GIT_NO_REPLACE_OBJECTS": "1", "GIT_NO_LAZY_FETCH": "1",
                   "GIT_TERMINAL_PROMPT": "0", "GIT_OPTIONAL_LOCKS": "0", "LC_ALL": "C"}
    try:
        return subprocess.run(["git", "-C", str(repository), *arguments], env=environment,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True).stdout
    except (OSError, subprocess.CalledProcessError) as exc:
        raise TreeRejected("Git object inspection failed") from exc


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
        raw = _git(repository, "cat-file", "tree", tree_id)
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
                entries.append(TreeEntry(path, mode.decode(), oid))
    return tuple(sorted(entries, key=lambda entry: entry.path.encode("utf-8")))
