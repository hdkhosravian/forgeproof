import sys, unittest
sys.path.insert(0, "src")
from datetime import datetime
from cronnext import cron_next

class T(unittest.TestCase):
    def test_step_minutes(self): self.assertEqual(cron_next('*/15 * * * *', datetime(2024, 1, 1, 10, 46)), datetime(2024, 1, 1, 11, 0))
    def test_daily_strictly_after(self): self.assertEqual(cron_next('30 10 * * *', datetime(2024, 1, 1, 10, 30)), datetime(2024, 1, 2, 10, 30))
    def test_weekday_name(self): self.assertEqual(cron_next('0 9 * * MON', datetime(2024, 1, 1, 9, 0)), datetime(2024, 1, 8, 9, 0))

unittest.main()
