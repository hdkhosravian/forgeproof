"""The synthetic solver receives only the declared public view."""
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


class SolverExportTest(unittest.TestCase):
    def test_inventory_and_existing_destination(self):
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp) / "solver"
            command = [sys.executable, str(ROOT / "fixtures/reference/export_solver.py"), str(target)]
            subprocess.run(command, check=True)
            self.assertEqual({p.name for p in target.iterdir()}, {"README.md", "next_integer.py"})
            source = (target / "next_integer.py").read_bytes()
            result = subprocess.run(command, capture_output=True, check=False)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual((target / "next_integer.py").read_bytes(), source)
            self.assertEqual({p.name for p in target.iterdir()}, {"README.md", "next_integer.py"})
