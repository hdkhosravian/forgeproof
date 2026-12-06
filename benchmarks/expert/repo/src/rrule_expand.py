"""rrule_expand: expand a recurrence rule (a subset of RFC 5545 RRULE) into datetimes.

    expand(rule, dtstart) -> list[datetime]

`dtstart` must be a naive `datetime.datetime` (tzinfo None); anything else
(an aware datetime, a `date`, a string) raises ValueError.  The result is the
list of occurrences in strictly ascending order, without duplicates.  Every
occurrence has exactly dtstart's time of day (hour, minute, second and
microsecond) and no tzinfo; only the calendar day varies.

Rule syntax
-----------
`rule` is one or more parts separated by ";":  NAME=VALUE;NAME=VALUE;...
No whitespace is allowed anywhere, there is no "RRULE:" prefix, and the parts
may come in any order.  Names and keyword values are case-sensitive and must be
upper case.  Each part must have a non-empty NAME, an "=" and a non-empty VALUE
(so an empty rule, an empty part such as a trailing ";", or "FREQ" without
"=" are invalid).  A name may appear at most once.  The known names are:

    FREQ        DAILY | WEEKLY | MONTHLY | YEARLY                 (required)
    INTERVAL    unsigned integer 1..1000                          (default 1)
    COUNT       unsigned integer 1..1000
    UNTIL       YYYYMMDD  or  YYYYMMDDTHHMMSS   (a valid date / time, no "Z")
    BYMONTH     list of unsigned integers 1..12
    BYMONTHDAY  list of signed integers, 1..31 or -31..-1
    BYDAY       list of weekdays, each optionally preceded by a signed ordinal
    BYSETPOS    list of signed integers, 1..366 or -366..-1
    WKST        MO only (weeks always start on Monday; any other value is invalid)

Exactly one of COUNT and UNTIL must be present.

Integers are written with ASCII digits 0-9 only; leading zeros are allowed
("007" is 7).  An "unsigned" integer has no sign.  A "signed" integer may have
a leading "+" or "-" ("+3" is 3); zero is never valid ("0", "+0", "-0").  A
list is one or more items separated by ","; an empty item ("1,,2", "1,") is
invalid.  Repeated items in a list are allowed and mean the same as one.

A weekday is MO TU WE TH FR SA SU.  A BYDAY item is a weekday ("FR") or a
signed ordinal followed by a weekday ("2MO", "+2MO", "-1FR").  Ordinals are
allowed only with FREQ=MONTHLY (range 1..5 / -5..-1) and FREQ=YEARLY (range
1..53 / -53..-1); an ordinal with DAILY or WEEKLY is invalid.

Further validity rules: BYMONTHDAY is invalid with FREQ=WEEKLY.  BYSETPOS is
invalid unless at least one of BYMONTH, BYMONTHDAY, BYDAY is also present.

Every violation of the syntax or of these rules raises ValueError: an unknown
name (including lower-case names such as "freq"), a duplicate name, a missing
FREQ, an unsupported FREQ value (e.g. HOURLY), a value out of range or not of
the stated form, both or neither of COUNT and UNTIL, and so on.  UNTIL must
be a real calendar date and time (20230229 and 20240101T246000 are invalid).

Semantics
---------
1. Periods.  The timeline is cut into periods according to FREQ:
       DAILY    single days
       WEEKLY   weeks running Monday..Sunday
       MONTHLY  calendar months
       YEARLY   calendar years
   The period containing dtstart is period 0, the next one period 1, and so
   on.  Only periods whose number is a multiple of INTERVAL are used.

2. Defaults.  Before filtering, missing parts are filled from dtstart:
       WEEKLY   without BYDAY:                       BYDAY = dtstart's weekday
       MONTHLY  without BYMONTHDAY and BYDAY:        BYMONTHDAY = dtstart's day
       YEARLY   without BYMONTHDAY and BYDAY:        BYMONTHDAY = dtstart's day,
                and if BYMONTH is also missing:      BYMONTH = dtstart's month
       DAILY    nothing is filled in.
   (So MONTHLY from January 31 yields only months that have a 31st, and
   YEARLY from February 29 yields only leap years.  Nothing is ever clamped
   to the end of a month.)

3. Candidates.  The candidate days of a used period are the days of that
   period that pass EVERY filter present (after defaults):
       BYMONTH      the day's month is listed.
       BYMONTHDAY   v > 0 matches day-of-month v; v < 0 counts from the end
                    of the month (-1 = last day, -2 = the day before).  A
                    value the month does not have (31 in April, -30 in
                    February) matches nothing in that month.
       BYDAY        the day's weekday is listed.  An item with ordinal n
                    matches only the n-th such weekday (n < 0: the |n|-th
                    from the end) within the MONTH for FREQ=MONTHLY and for
                    FREQ=YEARLY when BYMONTH is given in the rule, and within
                    the YEAR for FREQ=YEARLY without BYMONTH.  A plain item
                    matches every such weekday.  Several items are OR-ed.
   Different parts are AND-ed: BYDAY=FR;BYMONTHDAY=13 is "Friday the 13th".

4. BYSETPOS.  If present, it selects positions in the chronologically sorted
   candidate list of each period separately: 1 is the first, -1 the last.
   Positions beyond the list are ignored; the selected days stay in
   chronological order.  BYSETPOS is applied to the WHOLE period, before
   step 5.

5. dtstart.  Candidates earlier than dtstart are dropped.  dtstart itself
   is an occurrence only if it is a candidate (it is NOT automatically the
   first occurrence).

6. End.  With COUNT=n the result is the first n occurrences.  With UNTIL the
   result is every occurrence <= UNTIL (inclusive); a date-only UNTIL
   (YYYYMMDD) includes every occurrence on that date.  UNTIL earlier than
   dtstart gives [].

7. Limits (so expansion always terminates).  Only days up to December 31 of
   year min(dtstart.year + 200, 9999) are considered; if the rule runs out of
   occurrences in that window the result is simply shorter (COUNT is an upper
   bound, not a promise).  The result never has more than 1000 elements: with
   UNTIL, only the first 1000 occurrences are returned.

Examples (dtstart = datetime(2024, 1, 31, 9, 30) unless stated)
-------------------------------------------------------------
    expand("FREQ=MONTHLY;COUNT=3", dtstart)
        -> [2024-01-31 09:30, 2024-03-31 09:30, 2024-05-31 09:30]
    expand("FREQ=MONTHLY;BYMONTHDAY=-1;COUNT=3", dtstart)
        -> [2024-01-31 09:30, 2024-02-29 09:30, 2024-03-31 09:30]
    expand("FREQ=MONTHLY;BYDAY=-1FR;COUNT=2", dtstart)
        -> [2024-02-23 09:30, 2024-03-29 09:30]   (Jan 26 is before dtstart)
    expand("FREQ=MONTHLY;BYDAY=MO,TU,WE,TH,FR;BYSETPOS=-1;COUNT=2", dtstart)
        -> [2024-01-31 09:30, 2024-02-29 09:30]   (last weekday of the month)
    expand("FREQ=WEEKLY;INTERVAL=2;BYDAY=TU,TH;UNTIL=20240215", dtstart)
        -> [2024-02-01, 2024-02-13, 2024-02-15]   (all at 09:30; Jan 30 is
           before dtstart; the week of Feb 5 is skipped)
    expand("FREQ=YEARLY;COUNT=3", datetime(2024, 2, 29))
        -> [2024-02-29, 2028-02-29, 2032-02-29]
    expand("FREQ=YEARLY;BYDAY=20MO;COUNT=1", datetime(2024, 1, 1))
        -> [2024-05-13]                           (20th Monday of the year)
    expand("FREQ=MONTHLY;BYDAY=FR;BYMONTHDAY=13;COUNT=2", datetime(2024, 1, 1))
        -> [2024-09-13, 2024-12-13]
    expand("FREQ=DAILY;BYMONTH=2;BYMONTHDAY=30;COUNT=5", dtstart)
        -> []                                     (no February 30 in the window)
    expand("FREQ=DAILY;COUNT=2;UNTIL=20240201", dtstart)  -> ValueError
    expand("FREQ=WEEKLY;BYDAY=1MO;COUNT=2", dtstart)       -> ValueError
"""
from datetime import datetime


def expand(rule: str, dtstart: datetime) -> list[datetime]:
    raise NotImplementedError
