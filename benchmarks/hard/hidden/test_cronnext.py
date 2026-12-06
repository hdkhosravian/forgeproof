import os, sys, unittest
sys.path.insert(0, os.environ["SRC"])
from datetime import datetime as D
from cronnext import cron_next


def n(e, *a):
    return cron_next(e, D(*a))


def seq(e, start, k):
    out, t = [], start
    for _ in range(k):
        t = cron_next(e, t)
        out.append(t)
    return out


class H(unittest.TestCase):
    def test_strictly_after_and_truncation(self):
        self.assertEqual(n('30 10 * * *', 2024, 1, 1, 10, 30), D(2024, 1, 2, 10, 30))
        self.assertEqual(n('30 10 * * *', 2024, 1, 1, 10, 29, 59, 999999), D(2024, 1, 1, 10, 30))
        self.assertEqual(n('30 10 * * *', 2024, 1, 1, 10, 30, 0, 1), D(2024, 1, 2, 10, 30))
        self.assertEqual(n('* * * * *', 2024, 1, 1, 12, 0), D(2024, 1, 1, 12, 1))
        self.assertEqual(n('* * * * *', 2024, 1, 1, 12, 0, 30), D(2024, 1, 1, 12, 1))
        self.assertEqual(n('0 0 * * *', 2024, 1, 1, 0, 0), D(2024, 1, 2))
        r = n('* * * * *', 2024, 1, 1, 12, 0, 30, 123)
        self.assertEqual((r.second, r.microsecond, r.tzinfo), (0, 0, None))

    def test_rollover(self):
        self.assertEqual(n('0 0 1 1 *', 2023, 12, 31, 23, 59), D(2024, 1, 1))
        self.assertEqual(n('59 23 31 12 *', 2023, 12, 31, 23, 59), D(2024, 12, 31, 23, 59))
        self.assertEqual(n('* * * * *', 2023, 12, 31, 23, 59, 30), D(2024, 1, 1))
        self.assertEqual(n('0 0 * * *', 2024, 1, 31, 12, 0), D(2024, 2, 1))
        self.assertEqual(n('15 4 * 6 *', 2024, 6, 30, 4, 15), D(2025, 6, 1, 4, 15))
        self.assertEqual(n('0 0 1 * *', 2024, 12, 15), D(2025, 1, 1))

    def test_leap_day(self):
        e = '0 0 29 2 *'
        self.assertEqual(n(e, 2023, 1, 1), D(2024, 2, 29))
        self.assertEqual(n(e, 2024, 2, 29, 0, 0), D(2028, 2, 29))
        self.assertEqual(n(e, 2024, 3, 1), D(2028, 2, 29))
        self.assertEqual(n('0 12 29 2 *', 2024, 2, 29, 11, 59), D(2024, 2, 29, 12, 0))
        self.assertEqual(n(e, 2096, 3, 1), D(2104, 2, 29))
        self.assertEqual(n(e, 2096, 2, 29, 12, 0), D(2104, 2, 29))
        self.assertEqual(n(e, 2099, 1, 1), D(2104, 2, 29))
        self.assertEqual(n(e, 1896, 3, 1), D(1904, 2, 29))
        self.assertEqual(n(e, 1996, 3, 1), D(2000, 2, 29))

    def test_february_lengths(self):
        self.assertEqual(n('0 0 * * *', 2023, 2, 28, 12, 0), D(2023, 3, 1))
        self.assertEqual(n('0 0 * * *', 2024, 2, 28, 12, 0), D(2024, 2, 29))
        self.assertEqual(n('0 0 * * *', 2100, 2, 28, 12, 0), D(2100, 3, 1))
        self.assertEqual(n('0 0 * * *', 2000, 2, 28, 12, 0), D(2000, 2, 29))
        self.assertEqual(n('0 0 * * *', 1900, 2, 28, 12, 0), D(1900, 3, 1))

    def test_short_months_skipped(self):
        self.assertEqual(n('0 0 31 * *', 2024, 1, 31, 0, 0), D(2024, 3, 31))
        self.assertEqual(n('0 0 31 * *', 2024, 4, 1), D(2024, 5, 31))
        self.assertEqual(n('0 0 31 * *', 2024, 8, 31, 0, 0), D(2024, 10, 31))
        self.assertEqual(n('0 0 30 * *', 2024, 1, 30, 0, 0), D(2024, 3, 30))
        self.assertEqual(n('0 0 29 * *', 2023, 1, 29, 0, 0), D(2023, 3, 29))

    def test_steps(self):
        self.assertEqual(n('*/7 * * * *', 2024, 1, 1, 10, 56), D(2024, 1, 1, 11, 0))
        self.assertEqual(n('*/7 * * * *', 2024, 1, 1, 10, 55), D(2024, 1, 1, 10, 56))
        self.assertEqual(n('10-30/5 * * * *', 2024, 1, 1, 10, 30), D(2024, 1, 1, 11, 10))
        self.assertEqual(n('10-30/5 * * * *', 2024, 1, 1, 10, 12), D(2024, 1, 1, 10, 15))
        self.assertEqual(n('10-30/5 * * * *', 2024, 1, 1, 10, 0), D(2024, 1, 1, 10, 10))
        self.assertEqual(n('*/100 * * * *', 2024, 1, 1, 10, 30), D(2024, 1, 1, 11, 0))
        self.assertEqual(n('5-10/100 * * * *', 2024, 1, 1, 10, 5), D(2024, 1, 1, 11, 5))
        self.assertEqual(n('0 */5 * * *', 2024, 1, 1, 20, 0), D(2024, 1, 2, 0, 0))
        self.assertEqual(n('0 */5 * * *', 2024, 1, 1, 11, 0), D(2024, 1, 1, 15, 0))
        self.assertEqual(n('0 0 */10 * *', 2024, 1, 1, 0, 0), D(2024, 1, 11))
        self.assertEqual(n('0 0 */10 * *', 2024, 1, 21, 0, 0), D(2024, 1, 31))
        self.assertEqual(n('0 0 */10 * *', 2024, 1, 31, 0, 0), D(2024, 2, 1))
        self.assertEqual(n('0 0 */10 * *', 2024, 2, 21, 0, 0), D(2024, 3, 1))
        self.assertEqual(seq('0 0 1 */5 *', D(2024, 1, 1), 3), [D(2024, 6, 1), D(2024, 11, 1), D(2025, 1, 1)])

    def test_lists_and_ranges(self):
        e = '5,10-12,30-40/5 * * * *'
        self.assertEqual(n(e, 2024, 1, 1, 10, 12), D(2024, 1, 1, 10, 30))
        self.assertEqual(n(e, 2024, 1, 1, 10, 40), D(2024, 1, 1, 11, 5))
        self.assertEqual(n(e, 2024, 1, 1, 10, 0), D(2024, 1, 1, 10, 5))
        self.assertEqual(n(e, 2024, 1, 1, 10, 5), D(2024, 1, 1, 10, 10))
        self.assertEqual(n('30,10,10,59 * * * *', 2024, 1, 1, 10, 10), D(2024, 1, 1, 10, 30))
        self.assertEqual(n('30,10,10,59 * * * *', 2024, 1, 1, 10, 59), D(2024, 1, 1, 11, 10))
        self.assertEqual(n('0 22,2,14 * * *', 2024, 1, 1, 3, 0), D(2024, 1, 1, 14, 0))
        self.assertEqual(n('0 22,2,14 * * *', 2024, 1, 1, 22, 0), D(2024, 1, 2, 2, 0))
        self.assertEqual(n('0 0 15,1 * *', 2024, 1, 1, 0, 0), D(2024, 1, 15))

    def test_weekday_numbering(self):
        wed = (2024, 1, 3)
        self.assertEqual(n('0 0 * * 0', *wed), D(2024, 1, 7))
        self.assertEqual(n('0 0 * * 7', *wed), D(2024, 1, 7))
        self.assertEqual(n('0 0 * * SUN', *wed), D(2024, 1, 7))
        self.assertEqual(n('0 0 * * 1', *wed), D(2024, 1, 8))
        self.assertEqual(n('0 0 * * 6', *wed), D(2024, 1, 6))
        self.assertEqual(n('0 0 * * SAT', *wed), D(2024, 1, 6))
        self.assertEqual(n('0 0 * * 3', 2024, 1, 3, 0, 0), D(2024, 1, 10))
        self.assertEqual(n('0 0 * * MON-FRI', 2024, 1, 5, 0, 0), D(2024, 1, 8))
        self.assertEqual(seq('0 0 * * 5-7', D(2024, 1, 3), 4), [D(2024, 1, 5), D(2024, 1, 6), D(2024, 1, 7), D(2024, 1, 12)])
        self.assertEqual(n('0 0 * * 6-7', 2024, 1, 7, 0, 0), D(2024, 1, 13))
        self.assertEqual(n('0 0 * * 0,7', *wed), D(2024, 1, 7))
        self.assertEqual(n('0 0 * * 0-7', 2024, 1, 3, 0, 0), D(2024, 1, 4))

    def test_weekday_steps(self):
        self.assertEqual(seq('0 0 * * 1-7/3', D(2024, 1, 6), 4),
                         [D(2024, 1, 7), D(2024, 1, 8), D(2024, 1, 11), D(2024, 1, 14)])
        self.assertEqual(seq('0 0 * * */2', D(2024, 1, 1), 6),
                         [D(2024, 1, 2), D(2024, 1, 4), D(2024, 1, 6), D(2024, 1, 7), D(2024, 1, 9), D(2024, 1, 11)])

    def test_names(self):
        self.assertEqual(n('0 0 1 mar *', 2024, 2, 1), D(2024, 3, 1))
        self.assertEqual(n('0 0 1 JAN,JUL *', 2024, 1, 1, 0, 0), D(2024, 7, 1))
        self.assertEqual(n('0 0 1 Jan-Mar *', 2024, 1, 1, 0, 0), D(2024, 2, 1))
        self.assertEqual(seq('0 0 1 JAN-DEC/3 *', D(2024, 1, 1), 2), [D(2024, 4, 1), D(2024, 7, 1)])
        self.assertEqual(n('0 0 1 JAN-DEC/3 *', 2024, 10, 1, 0, 0), D(2025, 1, 1))
        self.assertEqual(seq('0 0 * * MON-FRI/2', D(2024, 1, 7), 4),
                         [D(2024, 1, 8), D(2024, 1, 10), D(2024, 1, 12), D(2024, 1, 15)])
        self.assertEqual(n('0 0 * * MON-WED,fri', 2024, 1, 3, 0, 0), D(2024, 1, 5))
        self.assertEqual(n('0 0 * * MON-5', 2024, 1, 5, 0, 0), D(2024, 1, 8))

    def test_or_rule(self):
        got = seq('0 0 13 * FRI', D(2023, 12, 31, 23, 59), 6)
        self.assertEqual(got, [D(2024, 1, 5), D(2024, 1, 12), D(2024, 1, 13), D(2024, 1, 19), D(2024, 1, 26), D(2024, 2, 2)])
        self.assertEqual(n('0 6 1 * MON', 2023, 12, 31, 23, 59), D(2024, 1, 1, 6, 0))
        self.assertEqual(seq('0 0 1 2 MON', D(2024, 1, 15), 2), [D(2024, 2, 1), D(2024, 2, 5)])
        self.assertEqual(n('0 0 1 2 MON', 2024, 2, 26, 0, 0), D(2025, 2, 1))

    def test_or_rule_restricted_means_text_not_values(self):
        self.assertEqual(n('0 0 30 2 MON', 2024, 1, 31), D(2024, 2, 5))
        self.assertEqual(n('0 0 1-31 * MON', 2024, 1, 1, 0, 0), D(2024, 1, 2))
        self.assertEqual(n('0 0 15 * 0-6', 2024, 1, 1, 0, 0), D(2024, 1, 2))
        self.assertEqual(n('0 0 15 * 0-7', 2024, 1, 1, 0, 0), D(2024, 1, 2))

    def test_and_rule_when_star_prefixed(self):
        self.assertEqual(seq('0 0 */2 * MON', D(2024, 1, 1), 3), [D(2024, 1, 15), D(2024, 1, 29), D(2024, 2, 5)])
        self.assertEqual(n('0 0 13 * */1', 2024, 1, 13, 0, 0), D(2024, 2, 13))
        self.assertEqual(n('0 0 */3 * FRI', 2024, 1, 1, 0, 0), D(2024, 1, 19))
        self.assertEqual(n('0 0 *,5 * FRI', 2024, 1, 1, 0, 0), D(2024, 1, 5))
        self.assertEqual(n('0 0 * * FRI', 2024, 1, 1, 0, 0), D(2024, 1, 5))
        self.assertEqual(n('0 0 13 * *', 2024, 1, 1, 0, 0), D(2024, 1, 13))

    def test_never_matches_is_none(self):
        for e in ('0 0 30 2 *', '0 0 31 2 *', '0 0 31 4 *', '0 0 31 4,6,9,11 *', '0 0 30-31 2 *', '0 0 31 FEB *'):
            self.assertIsNone(n(e, 2024, 1, 1), e)

    def test_eight_year_window_is_by_year(self):
        e = '0 0 29 2 */7'  # Feb 29 AND Sunday: 2004, 2032, 2060, 2088
        self.assertEqual(n(e, 2024, 1, 1), D(2032, 2, 29))
        self.assertEqual(n(e, 2024, 3, 1), D(2032, 2, 29))
        self.assertEqual(n(e, 2025, 1, 1), D(2032, 2, 29))
        self.assertIsNone(n(e, 2023, 12, 31, 23, 59))
        self.assertIsNone(n(e, 2023, 6, 1))
        self.assertIsNone(n(e, 2004, 3, 1))
        self.assertIsNone(n(e, 2032, 2, 29, 0, 0))

    def test_invalid_field_count(self):
        for e in ('', '   ', '* * * *', '* * * * * *', '0 0 * *', '0 0 * * * *'):
            with self.assertRaises(ValueError, msg=repr(e)):
                n(e, 2024, 1, 1)

    def test_invalid_out_of_range(self):
        for e in ('60 * * * *', '* 24 * * *', '* * 0 * *', '* * 32 * *', '* * * 0 *', '* * * 13 *', '* * * * 8',
                  '0-60 * * * *', '* 0-24 * * *', '* * 1-32 * *', '* * 0-5 * *', '* * * 1-13 *', '* * * * 0-8',
                  '*/5,99 * * * *', '* 100 * * *', '* * * * 9'):
            with self.assertRaises(ValueError, msg=e):
                n(e, 2024, 1, 1)

    def test_invalid_syntax(self):
        for bad in ('1,,2', '1,', ',1', '5-3', '*/0', '*/-1', '*/', '5-', '-5', '1-2-3', '*/5/2', '*-5', '5/2',
                    '+5', '1_0', 'x', '1.5', '*5', '5*', '**', '?', 'L', '*/+2', '*/1_0', '1-5/0', '5-10/', '1 -5',
                    '５', '1-', '/5', '*/5-10', ','):
            with self.assertRaises(ValueError, msg=bad):
                n(bad + ' * * * *', 2024, 1, 1)
        with self.assertRaises(ValueError):
            n('* 22-3 * * *', 2024, 1, 1)
        with self.assertRaises(ValueError):
            n('0 0 * * 9', 2024, 1, 1)

    def test_invalid_names(self):
        for e in ('JAN * * * *', '* MON * * *', '* * MON * *', '* * JAN * *', '* * * MON *', '* * * * JAN',
                  '* * * * MONDAY', '* * * * FOO', '* * * JANUARY *', '* * * * FRI-SUN', '* * * * SAT-MON',
                  '* * * * MON/2', '* * * FEB/2 *', '* * * DEC-JAN *', '* * * * *-SUN', '* * * * MO', '* * * * SU-7'):
            with self.assertRaises(ValueError, msg=e):
                n(e, 2024, 1, 1)

    def test_whitespace_and_leading_zeros(self):
        self.assertEqual(n('  0\t12   *  * *  ', 2024, 1, 1, 12, 0), D(2024, 1, 2, 12, 0))
        self.assertEqual(n('05 09 01 01 *', 2024, 1, 1, 9, 5), D(2025, 1, 1, 9, 5))
        self.assertEqual(n('00 00 * * 07', 2024, 1, 3, 0, 0), D(2024, 1, 7))

    def test_non_ascii_name_lookalikes_are_invalid(self):
        for e in ['0 0 * * \u017fun', '0 0 1 \u017fep *', '0 0 * * \u017fat']:
            with self.assertRaises(ValueError):
                n(e, 2024, 1, 1)

    def test_end_of_datetime_range_gives_none(self):
        self.assertIsNone(n('0 0 30 2 *', 9995, 1, 1))
        self.assertIsNone(n('0 0 1 1 *', 9999, 6, 1))
        self.assertIsNone(n('* * * * *', 9999, 12, 31, 23, 59))
        self.assertEqual(n('* * * * *', 9999, 12, 31, 23, 58), D(9999, 12, 31, 23, 59))


if __name__ == '__main__':
    unittest.main()
