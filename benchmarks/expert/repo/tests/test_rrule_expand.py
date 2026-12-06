import sys, unittest
sys.path.insert(0, "src")
from datetime import datetime
from rrule_expand import expand

class T(unittest.TestCase):
    def test_daily_count(self): self.assertEqual(expand("FREQ=DAILY;COUNT=3", datetime(2024, 1, 1, 9)), [datetime(2024, 1, 1, 9), datetime(2024, 1, 2, 9), datetime(2024, 1, 3, 9)])
    def test_weekly_byday(self): self.assertEqual(expand("FREQ=WEEKLY;BYDAY=MO,WE;COUNT=3", datetime(2024, 1, 1)), [datetime(2024, 1, 1), datetime(2024, 1, 3), datetime(2024, 1, 8)])
    def test_monthly_until(self): self.assertEqual(expand("FREQ=MONTHLY;UNTIL=20240315", datetime(2024, 1, 15)), [datetime(2024, 1, 15), datetime(2024, 2, 15), datetime(2024, 3, 15)])

unittest.main()
