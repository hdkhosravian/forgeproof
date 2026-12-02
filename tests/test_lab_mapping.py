"""Approved source inventory and path-safety checks for the lab adapter."""
import tempfile
import unittest
from pathlib import Path

from forgeproof.lab.mapping import TaskInput, TaskMapping


class TaskMappingTest(unittest.TestCase):
    def test_two_tasks_stable_and_only_approved_files(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "views"
            tasks = [TaskInput("task-2", "fixture", "second", {"second.txt": b"two"}),
                     TaskInput("task-1", "fixture", "first", {"first.txt": b"one"})]
            adapter = TaskMapping(root, tasks)
            self.assertEqual(adapter.tasks(), ["task-1", "task-2"])
            self.assertEqual([adapter.domain_of(x) for x in adapter.tasks()], ["fixture", "fixture"])
            self.assertEqual(adapter.task_prompt("task-1"), "first")
            self.assertEqual({p.name for p in adapter.task_files("task-1").iterdir()}, {"first.txt"})
            self.assertEqual((adapter.task_files("task-2") / "second.txt").read_bytes(), b"two")
            with self.assertRaises(KeyError):
                adapter.task_files("../task-1")
            with self.assertRaises(FileExistsError):
                TaskMapping(root, tasks)

    def test_reject_unsafe_names_before_creating_root(self):
        with tempfile.TemporaryDirectory() as temp:
            for index, task in enumerate((TaskInput("../escape", "domain", "p", {"a": b"x"}),
                                          TaskInput("valid", "../domain", "p", {"a": b"x"}),
                                          TaskInput("valid", "domain", "p", {"../secret": b"x"}))):
                root = Path(temp) / str(index)
                with self.subTest(task=task), self.assertRaises(ValueError):
                    TaskMapping(root, [task])
                self.assertFalse(root.exists())

    def test_existing_view_must_match_exactly(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "views"
            tasks = [TaskInput("task-1", "fixture", "work", {"file.txt": b"safe"})]
            TaskMapping(root, tasks)
            self.assertEqual(TaskMapping(root, tasks, reuse=True).tasks(), ["task-1"])
            (root / "task-1" / "file.txt").write_bytes(b"changed")
            with self.assertRaises(ValueError):
                TaskMapping(root, tasks, reuse=True)
            regular = Path(temp) / "not-a-dir"
            regular.write_bytes(b"file")
            with self.assertRaises(ValueError):
                TaskMapping(regular, tasks, reuse=True)
