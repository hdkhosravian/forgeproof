import tempfile
from pathlib import Path
from harness2.core.context import copy_source
from forgeproof.lab.mapping import TaskInput, TaskMapping
with tempfile.TemporaryDirectory() as temp:
    root = Path(temp)
    mapping = TaskMapping(root / "views", [TaskInput("one", "fixture", "work", {"approved.txt": b"data"}), TaskInput("two", "fixture", "work", {"other.txt": b"more"})])
    for task in mapping.tasks():
        output = root / (task + "-context")
        output.mkdir()
        assert copy_source(mapping, task, output) == 1
        expected = "approved.txt" if task == "one" else "other.txt"
        assert [x.name for x in (output / "source").iterdir()] == [expected]
    print("pinned Harness² copy_source: 2 approved views, stable order")
