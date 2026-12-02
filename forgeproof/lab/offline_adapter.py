"""Deterministic synthetic Harness² execution adapter; no solver subprocess."""
import csv
import os
import re
from decimal import Decimal
from pathlib import Path

from harness2.demo import DemoAdapter

from .mapping import TaskInput, TaskMapping

_COMPONENT = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]*\Z", re.ASCII)
_ANSWER = re.compile(r"Total: -?[0-9]+\.[0-9]{2}\n\Z", re.ASCII)


class OfflineAdapter(DemoAdapter):
    """Use the pinned demo harness while executing only a deterministic fake."""

    def __init__(self, root):
        super().__init__(Path(root))
        inputs = [TaskInput(task, "accounting", super(OfflineAdapter, self).task_prompt(task),
                            {"ledger.csv": super(OfflineAdapter, self).task_files(task).joinpath("ledger.csv").read_bytes()})
                  for task in super().tasks()]
        self.mapping = TaskMapping(self.root / "approved-views", inputs)

    def tasks(self, split="all"):
        if hasattr(self, "mapping"):
            return self.mapping.tasks(split)
        return super().tasks(split)

    def domain_of(self, task_id):
        return self.mapping.domain_of(task_id)

    def task_prompt(self, task_id):
        return self.mapping.task_prompt(task_id)

    def task_files(self, task_id):
        if hasattr(self, "mapping"):
            return self.mapping.task_files(task_id)
        return super().task_files(task_id)

    def execute(self, task_id, harness_dir, run_id, *, timeout=None):
        source = self.mapping.task_files(task_id) / "ledger.csv"
        if (type(run_id) is not str or not run_id or
                any(not _COMPONENT.fullmatch(part) for part in run_id.split("/"))):
            raise ValueError("unsafe run ID")
        with source.open(newline="", encoding="utf-8") as handle:
            total = sum((Decimal(row["amount"]) for row in csv.DictReader(handle)), Decimal(0))
        answer = f"Total: {total:.2f}\n"
        if not _ANSWER.fullmatch(answer):
            raise ValueError("invalid fake result")
        run_dir = self.root / "executions" / run_id
        run_dir.mkdir(parents=True, exist_ok=False)
        (run_dir / "answer.txt").write_text(answer, encoding="ascii")
        self.execution_count += 1
        return run_dir

    def _checked_answer(self, run_dir):
        root = (self.root / "executions").resolve()
        path = Path(run_dir).resolve()
        if not path.is_relative_to(root):
            raise ValueError("run outside execution root")
        descriptor = os.open(path / "answer.txt", os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(descriptor, "rb") as handle:
            answer = handle.read(128).decode("ascii")
            if handle.read(1):
                raise ValueError("artifact too long")
        if not _ANSWER.fullmatch(answer):
            raise ValueError("invalid exported artifact")
        return answer

    def delivered(self, run_dir):
        try:
            self._checked_answer(run_dir)
            return True
        except (OSError, UnicodeError, ValueError):
            return False

    def trajectory(self, run_dir, *, obs_trunc):
        self._checked_answer(run_dir)
        return "[ACTION] Execute deterministic accounting fixture\n[OBSERVATION] Artifact available\n"[:obs_trunc]

    def deliverable_text(self, run_dir):
        return self._checked_answer(run_dir)

    def deliverable_files(self, run_dir):
        return {"answer.txt": self._checked_answer(run_dir)}
