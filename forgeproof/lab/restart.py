"""Synthetic cache identity guard around the pinned upstream scheduler."""
import hashlib
import json
import os
import re
import tempfile
from pathlib import Path

from harness2.core.schedule import Namespace, run_domain


def _hash(data):
    return hashlib.sha256(data).hexdigest()


def _input_hash(adapter, task):
    digest = hashlib.sha256()
    root = adapter.task_files(task)
    values = [adapter.task_prompt(task).encode()]
    for path in sorted(root.iterdir()):
        if path.is_symlink() or not path.is_file():
            raise ValueError("unsafe source view")
        values.extend((path.name.encode(), path.read_bytes()))
    for value in values:
        digest.update(len(value).to_bytes(8, "big"))
        digest.update(value)
    return digest.hexdigest()


def _summary(adapter, task, k):
    namespace = Namespace(adapter.spec.name, adapter.substrate.name, "agg", k)
    return namespace.task_dir(adapter.spec.runs_root, task) / "summary.json"


def _tree_hash(root):
    if root.is_symlink() or not root.is_dir():
        raise ValueError("missing adopted harness")
    digest = hashlib.sha256()
    for path in sorted(root.rglob("*")):
        if path.is_symlink():
            raise ValueError("symlink in adopted harness")
        if path.is_file():
            for value in (path.relative_to(root).as_posix().encode(), path.read_bytes()):
                digest.update(len(value).to_bytes(8, "big"))
                digest.update(value)
    return digest.hexdigest()


def _manifest(adapter, task, k):
    summary = _summary(adapter, task, k)
    if summary.is_symlink() or not summary.is_file():
        raise ValueError("missing or unsafe summary")
    raw = summary.read_bytes()
    data = json.loads(raw)
    if data.get("status") != "ok":
        raise ValueError("incomplete summary")
    artifacts = {}
    for mode in ("agg", "seq"):
        selection = data["selections"][mode]
        if not selection.get("ok") or not selection.get("chosen_run_dir"):
            raise ValueError("missing selection")
        label = selection.get("chosen_label")
        if type(label) is not str or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*", label, re.ASCII):
            raise ValueError("unsafe adopted label")
        namespace = Namespace(adapter.spec.name, adapter.substrate.name, mode, k)
        harness = namespace.task_dir(adapter.spec.runs_root, task) / "harnesses" / label
        run = Path(selection["chosen_run_dir"])
        expected_root = (adapter.root / "executions" / str(namespace) / task).resolve()
        if run.is_symlink() or not run.resolve().is_relative_to(expected_root):
            raise ValueError("adopted run outside task scope")
        artifacts[mode] = {"run": str(run), "digest": _hash(adapter.deliverable_text(run).encode()),
                           "harness": _tree_hash(harness)}
    return {"input": _input_hash(adapter, task), "base_harness": _tree_hash(adapter.base_harness()),
            "summary": _hash(raw), "artifacts": artifacts}


def _quarantine(adapter, task, k):
    root = adapter.root.resolve()
    archive = root / "quarantine"
    archive.mkdir(exist_ok=True)
    if archive.is_symlink() or not archive.resolve().is_relative_to(root):
        raise ValueError("unsafe quarantine")
    destination = Path(tempfile.mkdtemp(prefix=task + "-", dir=archive))
    for mode in ("agg", "seq"):
        namespace = Namespace(adapter.spec.name, adapter.substrate.name, mode, k)
        paths = ((namespace.task_dir(adapter.spec.runs_root, task), "work-" + mode),
                 (adapter.root / "executions" / str(namespace) / task, "runs-" + mode))
        for path, label in paths:
            if path.exists():
                if path.is_symlink() or not path.resolve().is_relative_to(root):
                    raise ValueError("unsafe cached path")
                path.rename(destination / label)


def _has_cached_state(adapter, task, k):
    for mode in ("agg", "seq"):
        namespace = Namespace(adapter.spec.name, adapter.substrate.name, mode, k)
        if (namespace.task_dir(adapter.spec.runs_root, task).exists() or
                (adapter.root / "executions" / str(namespace) / task).exists()):
            return True
    return False


def guarded_domain(adapter, proposer, library_root, identity_root, k=2):
    """Use a separate trusted identity directory for this offline fixture run."""
    identity_root = Path(identity_root)
    if identity_root.resolve().is_relative_to(adapter.root.resolve()):
        raise ValueError("identity store must be outside the lab root")
    identity_root.mkdir(parents=True, exist_ok=True)
    if identity_root.is_symlink() or not identity_root.is_dir():
        raise ValueError("unsafe identity store")
    tasks = adapter.tasks()
    invalidate_following = False
    for task in tasks:
        summary = _summary(adapter, task, k)
        has_state = _has_cached_state(adapter, task, k)
        identity_file = identity_root / (task + ".json")
        if invalidate_following:
            if has_state:
                _quarantine(adapter, task, k)
            identity_file.unlink(missing_ok=True)
            continue
        if not summary.exists():
            if has_state:
                _quarantine(adapter, task, k)
            identity_file.unlink(missing_ok=True)
            invalidate_following = True
            continue
        try:
            if identity_file.is_symlink() or not identity_file.is_file():
                raise ValueError("unsafe identity record")
            recorded = json.loads(identity_file.read_bytes())
            current = _manifest(adapter, task, k)
            valid = recorded == current
        except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError):
            valid = False
        if not valid:
            _quarantine(adapter, task, k)
            identity_file.unlink(missing_ok=True)
            invalidate_following = True
    result = run_domain("accounting", tasks, k, adapter=adapter, prop=proposer,
                        runs_root=adapter.spec.runs_root, library_root=library_root,
                        modes=("agg", "seq"))
    for row in result["tasks"]:
        if row["status"] not in ("ok", "skipped"):
            continue
        task = row["task"]
        manifest = _manifest(adapter, task, k)
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=identity_root, delete=False) as handle:
            temporary = Path(handle.name)
            json.dump(manifest, handle, sort_keys=True)
        try:
            os.replace(temporary, identity_root / (task + ".json"))
        finally:
            temporary.unlink(missing_ok=True)
    return result
