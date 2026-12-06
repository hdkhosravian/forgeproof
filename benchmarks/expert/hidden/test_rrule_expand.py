import os, sys, unittest
sys.path.insert(0, os.environ["SRC"])
from datetime import date, datetime as D, timedelta, timezone
from rrule_expand import expand


class H(unittest.TestCase):
    def bad(self, rule, start=D(2024, 1, 1)):
        with self.assertRaises(ValueError, msg=rule):
            expand(rule, start)

    def test_monthly_skips_short_months(self):
        self.assertEqual(expand("FREQ=MONTHLY;COUNT=4", D(2024, 1, 31, 9, 30)),
                         [D(2024, 1, 31, 9, 30), D(2024, 3, 31, 9, 30), D(2024, 5, 31, 9, 30), D(2024, 7, 31, 9, 30)])

    def test_negative_monthday(self):
        self.assertEqual(expand("FREQ=MONTHLY;BYMONTHDAY=-1;COUNT=3", D(2023, 1, 31)),
                         [D(2023, 1, 31), D(2023, 2, 28), D(2023, 3, 31)])
        self.assertEqual(expand("FREQ=MONTHLY;BYMONTHDAY=-31;COUNT=3", D(2024, 1, 1)),
                         [D(2024, 1, 1), D(2024, 3, 1), D(2024, 5, 1)])

    def test_yearly_leap_day(self):
        self.assertEqual(expand("FREQ=YEARLY;COUNT=3", D(2096, 2, 29)), [D(2096, 2, 29), D(2104, 2, 29), D(2108, 2, 29)])

    def test_weekly_interval_week_of_dtstart(self):
        self.assertEqual(expand("FREQ=WEEKLY;INTERVAL=2;BYDAY=TU,TH;UNTIL=20240215", D(2024, 1, 31, 9, 30)),
                         [D(2024, 2, 1, 9, 30), D(2024, 2, 13, 9, 30), D(2024, 2, 15, 9, 30)])
        self.assertEqual(expand("FREQ=WEEKLY;INTERVAL=2;BYDAY=MO,SU;COUNT=3", D(2024, 2, 3)),
                         [D(2024, 2, 4), D(2024, 2, 12), D(2024, 2, 18)])

    def test_weekly_default_weekday(self):
        self.assertEqual(expand("FREQ=WEEKLY;INTERVAL=3;COUNT=3", D(2024, 2, 29, 7)),
                         [D(2024, 2, 29, 7), D(2024, 3, 21, 7), D(2024, 4, 11, 7)])

    def test_last_friday(self):
        self.assertEqual(expand("FREQ=MONTHLY;BYDAY=-1FR;COUNT=3", D(2024, 1, 31, 9, 30)),
                         [D(2024, 2, 23, 9, 30), D(2024, 3, 29, 9, 30), D(2024, 4, 26, 9, 30)])

    def test_ordinal_in_year_vs_month(self):
        self.assertEqual(expand("FREQ=YEARLY;BYDAY=20MO;COUNT=2", D(2024, 1, 1)), [D(2024, 5, 13), D(2025, 5, 19)])
        self.assertEqual(expand("FREQ=YEARLY;BYMONTH=11;BYDAY=4TH;COUNT=2", D(2024, 1, 1)),
                         [D(2024, 11, 28), D(2025, 11, 27)])
        self.assertEqual(expand("FREQ=YEARLY;BYDAY=-1SU;COUNT=1", D(2024, 1, 1)), [D(2024, 12, 29)])
        self.assertEqual(expand("FREQ=YEARLY;BYMONTH=6;BYDAY=6MO;COUNT=1", D(2024, 1, 1)), [])

    def test_fifth_weekday_only_when_present(self):
        self.assertEqual(expand("FREQ=MONTHLY;BYDAY=5FR;COUNT=3", D(2024, 1, 1)), [D(2024, 3, 29), D(2024, 5, 31), D(2024, 8, 30)])

    def test_friday_13th(self):
        self.assertEqual(expand("FREQ=MONTHLY;BYDAY=FR;BYMONTHDAY=13;COUNT=3", D(2024, 1, 1)),
                         [D(2024, 9, 13), D(2024, 12, 13), D(2025, 6, 13)])

    def test_bysetpos_last_workday(self):
        self.assertEqual(expand("FREQ=MONTHLY;BYDAY=MO,TU,WE,TH,FR;BYSETPOS=-1;COUNT=3", D(2024, 1, 31, 9, 30)),
                         [D(2024, 1, 31, 9, 30), D(2024, 2, 29, 9, 30), D(2024, 3, 29, 9, 30)])

    def test_bysetpos_before_dtstart_filter(self):
        self.assertEqual(expand("FREQ=MONTHLY;BYDAY=MO,TU,WE,TH,FR;BYSETPOS=1;COUNT=2", D(2024, 1, 2)),
                         [D(2024, 2, 1), D(2024, 3, 1)])
        self.assertEqual(expand("FREQ=MONTHLY;BYMONTHDAY=1,2,3;BYSETPOS=2,-2,9;COUNT=2", D(2024, 1, 1)),
                         [D(2024, 1, 2), D(2024, 2, 2)])

    def test_dtstart_not_forced(self):
        self.assertEqual(expand("FREQ=WEEKLY;BYDAY=FR;COUNT=2", D(2024, 1, 31, 12)), [D(2024, 2, 2, 12), D(2024, 2, 9, 12)])
        self.assertEqual(expand("FREQ=YEARLY;BYMONTH=6;COUNT=1", D(2024, 7, 10)), [D(2025, 6, 10)])

    def test_until_forms(self):
        s = D(2024, 1, 1, 23, 59, 59, 999999)
        self.assertEqual(expand("FREQ=DAILY;UNTIL=20240102", s), [s, s + timedelta(1)])
        self.assertEqual(expand("FREQ=DAILY;UNTIL=20240102T235959", s), [s])
        self.assertEqual(expand("FREQ=DAILY;UNTIL=20240102T120000", D(2024, 1, 1, 12)), [D(2024, 1, 1, 12), D(2024, 1, 2, 12)])
        self.assertEqual(expand("FREQ=DAILY;UNTIL=20231231", D(2024, 1, 1)), [])

    def test_never_matching_terminates(self):
        self.assertEqual(expand("FREQ=DAILY;BYMONTH=2;BYMONTHDAY=30;COUNT=5", D(2024, 1, 31)), [])
        self.assertEqual(expand("FREQ=YEARLY;INTERVAL=100;COUNT=5", D(2000, 2, 29)), [D(2000, 2, 29)])

    def test_cap_1000_and_year_9999(self):
        got = expand("FREQ=DAILY;UNTIL=21001231", D(2024, 1, 1, 6))
        self.assertEqual((len(got), got[-1]), (1000, D(2024, 1, 1, 6) + timedelta(999)))
        got = expand("FREQ=MONTHLY;BYMONTHDAY=-1;COUNT=20", D(9999, 1, 5))
        self.assertEqual((len(got), got[-1]), (12, D(9999, 12, 31)))

    def test_syntax_variants(self):
        want = [D(2024, 1, 1), D(2024, 1, 3)]
        for rule in ["FREQ=DAILY;INTERVAL=2;COUNT=2", "COUNT=2;INTERVAL=02;FREQ=DAILY", "INTERVAL=2;FREQ=DAILY;COUNT=2;WKST=MO"]:
            self.assertEqual(expand(rule, D(2024, 1, 1)), want, rule)
        self.assertEqual(expand("FREQ=MONTHLY;BYDAY=+1MO,1MO;COUNT=2", D(2024, 1, 1)), [D(2024, 1, 1), D(2024, 2, 5)])

    def test_time_kept(self):
        s = D(2024, 3, 9, 23, 59, 58, 765432)
        self.assertEqual(expand("FREQ=DAILY;COUNT=2", s), [s, s + timedelta(1)])

    def test_invalid_structure(self):
        for rule in ["", "FREQ=DAILY", "FREQ=DAILY;COUNT=1;", "FREQ=DAILY;COUNT=1;UNTIL=20250101", "freq=DAILY;COUNT=1",
                     "FREQ=HOURLY;COUNT=1", "FREQ=DAILY;COUNT=1;COUNT=2", "FREQ=DAILY;COUNT=1;BYHOUR=3",
                     "RRULE:FREQ=DAILY;COUNT=1", "FREQ=DAILY; COUNT=1", "FREQ=DAILY;COUNT"]:
            self.bad(rule)

    def test_invalid_values(self):
        for rule in ["FREQ=DAILY;COUNT=0", "FREQ=DAILY;COUNT=1001", "FREQ=DAILY;COUNT=+2", "FREQ=DAILY;INTERVAL=0;COUNT=1",
                     "FREQ=DAILY;UNTIL=20230229", "FREQ=DAILY;UNTIL=20250101T000000Z", "FREQ=DAILY;COUNT=1;BYMONTH=13",
                     "FREQ=DAILY;COUNT=1;BYMONTH=1,,2", "FREQ=MONTHLY;COUNT=1;BYMONTHDAY=-0", "FREQ=MONTHLY;COUNT=1;BYMONTHDAY=32",
                     "FREQ=DAILY;COUNT=1;WKST=SU", "FREQ=DAILY;COUNT=１"]:
            self.bad(rule)

    def test_invalid_combinations(self):
        for rule in ["FREQ=WEEKLY;COUNT=1;BYDAY=1MO", "FREQ=DAILY;COUNT=1;BYDAY=-1FR", "FREQ=MONTHLY;COUNT=1;BYDAY=6MO",
                     "FREQ=YEARLY;COUNT=1;BYDAY=54MO", "FREQ=WEEKLY;COUNT=1;BYMONTHDAY=1", "FREQ=MONTHLY;COUNT=1;BYSETPOS=1"]:
            self.bad(rule)

    def test_bad_dtstart(self):
        for s in [D(2024, 1, 1, tzinfo=timezone.utc), date(2024, 1, 1)]:
            self.bad("FREQ=DAILY;COUNT=1", s)


unittest.main()
