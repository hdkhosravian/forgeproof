import sys, unittest
sys.path.insert(0, "src")
from interval_sched import schedule

class T(unittest.TestCase):
    def test_single(self): self.assertEqual(schedule([{"id": "a", "duration": 3}], 1), [{"id": "a", "worker": 0, "start": 0, "finish": 3, "late": False}])
    def test_two_workers(self): self.assertEqual([r["worker"] for r in schedule([{"id": "a", "duration": 1}, {"id": "b", "duration": 1}], 2)], [0, 1])
    def test_empty(self): self.assertEqual(schedule([], 1), [])

unittest.main()
