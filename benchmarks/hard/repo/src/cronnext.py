"""cronnext: next fire time of a 5-field cron expression.

    cron_next(expr, after) -> datetime | None

`expr` is a string with exactly five fields separated by one or more
whitespace characters (spaces/tabs; leading and trailing whitespace is
ignored):

    minute  hour  day-of-month  month  day-of-week

`after` is a naive datetime (it may carry seconds and microseconds).  The
result is the EARLIEST datetime that is STRICTLY GREATER than `after` and
matches the expression.  Results always have second == 0, microsecond == 0
and no tzinfo.

Field ranges
------------
    minute        0-59
    hour          0-23
    day-of-month  1-31
    month         1-12, or names JAN FEB MAR APR MAY JUN JUL AUG SEP OCT NOV DEC
    day-of-week   0-7,  or names SUN MON TUE WED THU FRI SAT
                  (SUN=0, MON=1, ... SAT=6; both 0 and 7 mean Sunday)

Names are case-insensitive ("mon", "Mon", "MON"), are allowed ONLY in the
month and day-of-week fields (and anywhere a number may appear there: in
lists, as range ends), and must be the three-letter ASCII forms only ("MONDAY"
and look-alikes with non-ASCII letters are invalid).  Name-to-number mapping is fixed: SUN is always 0, so a range such
as FRI-SUN (5-0) is invalid (see ranges); write 5-7 instead.

Field syntax
------------
A field is a comma-separated list of one or more items; the field matches the
union of its items.  Empty items ("1,,2", "1,", ",1") are invalid.  An item is:

    *          every value of the field's normal range (for day-of-week the
               normal range is 0-6, so "*" is Sun..Sat; 7 is not added)
    N          a single value, e.g. 5 or MON
    A-B        an inclusive range, e.g. 10-12 or MON-FRI.  A must be <= B,
               there is no wrap-around ("22-3" is invalid, "FRI-SUN" is
               invalid).  A and B must each be inside the field's range.
    BASE/STEP  BASE is "*" or a range A-B; takes every STEP-th value
               starting at the first value of BASE.
                 */15 in minutes    -> 0,15,30,45
                 10-30/5            -> 10,15,20,25,30
                 */2 in day-of-month-> 1,3,5,...,31   (starts at 1, not 0)
                 */5 in month       -> 1,6,11
                 */2 in day-of-week -> 0,2,4,6  (Sun,Tue,Thu,Sat)
                 1-7/3 in day-of-week -> 1,4,7  = Mon,Thu,Sun
                 */100 in minutes   -> 0   (a step larger than the range is
                                            fine: only the first value)
               STEP must be a positive integer (0 is invalid).  A step on a
               single value ("5/2", "MON/2") is invalid.  Only one "/" and
               at most one "-" per item are allowed ("1-2-3", "*/5/2",
               "*-5" are invalid).

A number is one or more ASCII digits [0-9] only; leading zeros are fine
("05" == 5).  Signs, underscores, spaces inside an item, decimals and any
other character (e.g. "+5", "1_0", "-1", "?", "L", "#") are invalid.
Values outside the field's range (minute 60, hour 24, day-of-month 0 or 32,
month 0 or 13, day-of-week 8 ...) are invalid, also inside ranges ("1-60").
Day-of-week value 7 is converted to 0 (Sunday) after expansion.

Any invalid expression raises ValueError, whenever the expression is invalid
in ANY of the five fields (all fields are validated, whatever `after` is).
A wrong number of fields (including an empty string) raises ValueError.
Expressions that are valid but can never match, e.g. "0 0 30 2 *" (Feb 30)
or "0 0 31 4 *" (Apr 31), are NOT errors: the result is None.

Day matching (the classic cron rule)
------------------------------------
A day matches when its month is in the month set AND the day passes the
day test:

  * A day-of-month or day-of-week field counts as "wildcard" when its text
    STARTS WITH "*" ("*", "*/2", "*,5" are wildcards; "1-31" and "0-6" are
    NOT, even though they cover every value).
  * If at least one of the two fields is a wildcard, the day must satisfy
    BOTH fields (a "*" field simply accepts every value of its range).
  * If NEITHER is a wildcard (both restricted), the day passes when it
    satisfies EITHER the day-of-month field OR the day-of-week field.
    Example: "0 0 13 * FRI" fires on every 13th AND on every Friday.
    Example: "0 0 30 2 MON" fires on every Monday in February (day 30 of
    February never exists, but the OR rule still lets Mondays match).
    Example: "0 0 */2 * MON" (dom is a wildcard) fires only on Mondays that
    fall on an odd day-of-month.

Minute, hour and month must each match as well.  Months have their real
lengths (Feb has 29 days in leap years, using the Gregorian rule: divisible
by 4, except centuries not divisible by 400; 1900 and 2100 are not leap, 2000
is).  Day-of-month 29/30/31 simply never match in months that lack that day.

Time range and None
-------------------
The search covers calendar years up to and including after.year + 8.  If no
matching time exists with year <= after.year + 8, return None.  Only the
calendar YEAR matters: a match on 2032-02-29 for after=2024-01-01 is returned
(2032 <= 2024 + 8) even though it is slightly more than 8 x 365 days away.
Years after 9999 do not exist (datetime's limit): when the window reaches past
9999 the search simply ends at 9999-12-31 23:59, and no match means None
(never an OverflowError).

Examples
--------
    cron_next("*/15 * * * *", datetime(2024, 1, 1, 10, 46))
        -> datetime(2024, 1, 1, 11, 0)
    cron_next("30 10 * * *", datetime(2024, 1, 1, 10, 30))      # strictly after
        -> datetime(2024, 1, 2, 10, 30)
    cron_next("* * * * *", datetime(2024, 1, 1, 10, 30, 15))
        -> datetime(2024, 1, 1, 10, 31)
    cron_next("0 0 29 2 *", datetime(2024, 3, 1))
        -> datetime(2028, 2, 29, 0, 0)
    cron_next("0 0 30 2 *", datetime(2024, 1, 1))
        -> None
    cron_next("0 0 * * 1-7/3", datetime(2024, 1, 6))             # Sat
        -> datetime(2024, 1, 7, 0, 0)                            # Sun
"""
from datetime import datetime


def cron_next(expr, after):
    raise NotImplementedError
