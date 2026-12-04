"""Map explicitly approved fixture bytes to Harness² task source views."""
from dataclasses import dataclass
from pathlib import Path
import re

_ID = re.compile(r"[a-z0-9][a-z0-9_-]*\Z", re.ASCII)
_FILE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*\Z", re.ASCII)


@dataclass(frozen=True)
class SourceViewSpec:
    leak_globs: tuple[str, ...] = ()


@dataclass(frozen=True)
class TaskInput:
    task_id: str
    domain: str
    prompt: str
    files: dict[str, bytes]


class TaskMapping:
    """The task/domain/source subset of Harness²'s BenchmarkAdapter protocol."""

    def __init__(self, root, tasks, *, reuse=False):
        tasks = tuple(tasks)
        seen = set()
        for task in tasks:
            if (not isinstance(task, TaskInput) or type(task.task_id) is not str or
                    type(task.domain) is not str or not _ID.fullmatch(task.task_id) or
                    not _ID.fullmatch(task.domain)):
                raise ValueError("unsafe task or domain")
            if task.task_id in seen:
                raise ValueError("duplicate task")
            seen.add(task.task_id)
            if type(task.prompt) is not str or not task.prompt:
                raise ValueError("invalid prompt")
            if type(task.files) is not dict or not task.files:
                raise ValueError("missing approved files")
            if any(type(name) is not str or not _FILE.fullmatch(name) or type(data) is not bytes
                   for name, data in task.files.items()):
                raise ValueError("unsafe file or invalid bytes")
            # Case-insensitive filesystems would silently merge these into one approved file.
            if len({name.casefold() for name in task.files}) != len(task.files) or any(len(n) > 128 for n in task.files):
                raise ValueError("colliding or overlong file names")
        if not tasks:
            raise ValueError("no tasks")
        self.spec = SourceViewSpec()
        self._tasks = {task.task_id: (task.domain, task.prompt) for task in tasks}
        self._root = Path(root)
        if reuse and self._root.exists():
            if self._root.is_symlink() or not self._root.is_dir() or {p.name for p in self._root.iterdir()} != seen:
                raise ValueError("invalid existing source views")
            for task in tasks:
                directory = self._root / task.task_id
                if (directory.is_symlink() or not directory.is_dir() or
                        {p.name for p in directory.iterdir()} != set(task.files)):
                    raise ValueError("invalid existing task view")
                for name, data in task.files.items():
                    path = directory / name
                    if path.is_symlink() or not path.is_file() or path.read_bytes() != data:
                        raise ValueError("changed source view")
        else:
            self._root.mkdir()
            for task in tasks:
                directory = self._root / task.task_id
                directory.mkdir()
                for name, data in sorted(task.files.items()):
                    (directory / name).write_bytes(data)

    def tasks(self, split="all"):
        if split != "all":
            raise ValueError("unknown split")
        return sorted(self._tasks)

    def domain_of(self, task_id):
        return self._tasks[task_id][0]

    def task_prompt(self, task_id):
        return self._tasks[task_id][1]

    def task_files(self, task_id):
        if task_id not in self._tasks:
            raise KeyError(task_id)
        return self._root / task_id
