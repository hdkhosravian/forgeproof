"""Audit for expand (rrule_expand.py). Oracle: a brute-force day-by-day scan over the window, written from the
docstring's numbered semantics, fed with structured rule parameters (the rule text is rendered from them)."""
import calendar
import functools
import sys
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from auditlib import Audit, expect, raises, timed_call  # noqa: E402

from rrule_expand import expand  # noqa: E402

a = Audit()
R = a.rng
WD = ["MO", "TU", "WE", "TH", "FR", "SA", "SU"]
D = datetime


@functools.lru_cache(maxsize=None)
def _same_weekdays(year, month, weekday):
    """All days with this weekday in the year (month 0) or in the month, in order."""
    if month == 0:
        days = [date(year, 1, 1) + timedelta(i) for i in range(366 if calendar.isleap(year) else 365)]
    else:
        days = [date(year, month, i) for i in range(1, calendar.monthrange(year, month)[1] + 1)]
    return [x for x in days if x.weekday() == weekday]


def oracle(p, start):
    """p: freq, interval, count, until (datetime, already end-of-day for a date-only UNTIL), bymonth, bymonthday,
    byday [(n or None, weekday)], bysetpos. Scans every day of the window."""
    freq, interval = p["freq"], p.get("interval", 1)
    bymonth, bymonthday, byday = p.get("bymonth"), p.get("bymonthday"), p.get("byday")
    year_scope = freq == "YEARLY" and bymonth is None
    if freq == "WEEKLY" and byday is None:
        byday = [(None, start.weekday())]
    if freq in ("MONTHLY", "YEARLY") and bymonthday is None and byday is None:
        bymonthday = [start.day]
        if freq == "YEARLY" and bymonth is None:
            bymonth = [start.month]
    d0 = start.date()
    first = {"DAILY": d0, "WEEKLY": d0 - timedelta(d0.weekday()), "MONTHLY": d0.replace(day=1),
             "YEARLY": d0.replace(month=1, day=1)}[freq]
    end = date(min(start.year + 200, 9999), 12, 31)

    def pid(d):
        if freq == "DAILY":
            return (d - d0).days
        if freq == "WEEKLY":
            return (d - first).days // 7
        if freq == "MONTHLY":
            return (d.year - d0.year) * 12 + d.month - d0.month
        return d.year - d0.year

    def same_weekdays(d):
        return _same_weekdays(d.year, 0 if year_scope else d.month, d.weekday())

    def ok(d):
        if bymonth is not None and d.month not in bymonth:
            return False
        if bymonthday is not None:
            last = calendar.monthrange(d.year, d.month)[1]
            if not any((v > 0 and d.day == v) or (v < 0 and d.day == last + 1 + v) for v in bymonthday):
                return False
        if byday is not None:
            hit = False
            for n, wd in byday:
                if wd != d.weekday():
                    continue
                if n is None:
                    hit = True
                else:
                    same = same_weekdays(d)
                    hit |= (n > 0 and n <= len(same) and same[n - 1] == d) or (n < 0 and -n <= len(same) and same[n] == d)
            if not hit:
                return False
        return True

    out, group, gid, d = [], [], None, first
    limit = p.get("count") or 1000

    def flush():
        days = group
        if p.get("bysetpos"):
            idx = set()
            for v in p["bysetpos"]:
                i = v - 1 if v > 0 else len(days) + v
                if 0 <= i < len(days):
                    idx.add(i)
            days = [days[i] for i in sorted(idx)]
        for x in days:
            t = datetime.combine(x, start.time())
            if t < start:
                continue
            if p.get("until") is not None and t > p["until"]:
                return True
            out.append(t)
            if len(out) == limit:
                return True
        return False

    while True:
        g = pid(d)
        if g != gid:
            if gid is not None and flush():
                return out
            group, gid = [], g
        if g % interval == 0 and ok(d):
            group.append(d)
        if d == end:
            break
        d += timedelta(1)
    flush()
    return out


def render(p):
    """Rule text from parameters, with random part order and harmless spelling variants."""
    def num(v, signed=False):
        s = str(abs(v)) if R.random() < 0.85 else "0" + str(abs(v))
        return ("-" if v < 0 else ("+" if signed and R.random() < 0.15 else "")) + s

    parts = [f"FREQ={p['freq']}"]
    if p.get("interval", 1) != 1 or R.random() < 0.2:
        parts.append(f"INTERVAL={num(p.get('interval', 1))}")
    if p.get("count"):
        parts.append(f"COUNT={num(p['count'])}")
    if p.get("until_text"):
        parts.append(f"UNTIL={p['until_text']}")
    for name, key, signed in [("BYMONTH", "bymonth", False), ("BYMONTHDAY", "bymonthday", True),
                              ("BYSETPOS", "bysetpos", True)]:
        if p.get(key) is not None:
            parts.append(f"{name}=" + ",".join(num(v, signed) for v in p[key]))
    if p.get("byday") is not None:
        parts.append("BYDAY=" + ",".join(("" if n is None else num(n, True)) + WD[w] for n, w in p["byday"]))
    if R.random() < 0.1:
        parts.append("WKST=MO")
    R.shuffle(parts)
    return ";".join(parts)


def random_params(freqs=("DAILY", "WEEKLY", "MONTHLY", "YEARLY"), allow=("bymonth", "bymonthday", "byday", "bysetpos")):
    freq = R.choice(freqs)
    p = {"freq": freq, "interval": R.choice([1, 1, 1, 2, 3, 5])}
    if "bymonth" in allow and R.random() < 0.35:
        p["bymonth"] = [R.randint(1, 12) for _ in range(R.randint(1, 4))]
    if "bymonthday" in allow and freq != "WEEKLY" and R.random() < 0.4:
        p["bymonthday"] = [R.choice([1, -1]) * R.choice([R.randint(1, 31), R.randint(26, 31)]) for _ in range(R.randint(1, 3))]
    if "byday" in allow and R.random() < 0.5:
        items = []
        for _ in range(R.randint(1, 4)):
            n = None
            if freq in ("MONTHLY", "YEARLY") and R.random() < 0.5:
                hi = 5 if freq == "MONTHLY" or "bymonth" in p else 53
                n = R.choice([1, -1]) * R.choice([R.randint(1, 5), R.randint(1, hi)])
            items.append((n, R.randrange(7)))
        p["byday"] = items
    if "bysetpos" in allow and any(k in p for k in ("bymonth", "bymonthday", "byday")) and R.random() < 0.35:
        p["bysetpos"] = [R.choice([1, -1]) * R.randint(1, 6) for _ in range(R.randint(1, 2))]
    start = D(R.randint(1995, 2035), R.randint(1, 12), R.randint(1, 28), R.randint(0, 23), R.choice([0, 15, 59]),
              R.choice([0, 30]), R.choice([0, 0, 123456]))
    if R.random() < 0.15:
        start = start.replace(day=calendar.monthrange(start.year, start.month)[1])
    if R.random() < 0.5:
        p["count"] = R.randint(1, 40)
    else:
        u = start + timedelta(days=R.randint(-20, 1500), hours=R.randint(-30, 30))
        if R.random() < 0.4:
            p["until_text"] = u.strftime("%Y%m%d")
            p["until"] = D(u.year, u.month, u.day, 23, 59, 59, 999999)
        else:
            p["until_text"] = u.strftime("%Y%m%dT%H%M%S")
            p["until"] = u.replace(microsecond=0)
    return p, start


def differential(trials, **kw):
    for _ in range(trials):
        p, start = random_params(**kw)
        rule = render(p)
        expect(expand(rule, start), oracle(p, start), (rule, start))


def same(rule, start, want):
    expect(expand(rule, start), want, (rule, start))


@a.rule("syntax_variants_accepted")
def _():
    s = D(2024, 1, 31, 9, 30)
    base = [D(2024, 1, 31, 9, 30), D(2024, 3, 31, 9, 30), D(2024, 5, 31, 9, 30)]
    for rule in ["FREQ=MONTHLY;COUNT=3", "COUNT=3;FREQ=MONTHLY", "COUNT=003;FREQ=MONTHLY;INTERVAL=01",
                 "FREQ=MONTHLY;COUNT=3;WKST=MO", "FREQ=MONTHLY;BYMONTHDAY=31,+31,031;COUNT=3",
                 "FREQ=MONTHLY;UNTIL=20240531", "FREQ=MONTHLY;UNTIL=20240531T093000"]:
        same(rule, s, base)
    same("FREQ=MONTHLY;UNTIL=20240531T092959", s, base[:2])
    same("FREQ=MONTHLY;BYDAY=+1MO,01MO;COUNT=2", D(2024, 1, 1), [D(2024, 1, 1), D(2024, 2, 5)])


@a.rule("periods_and_interval_daily_weekly", timeout=60)
def _():
    same("FREQ=DAILY;INTERVAL=3;COUNT=4", D(2024, 2, 27, 8), [D(2024, 2, 27, 8), D(2024, 3, 1, 8), D(2024, 3, 4, 8),
                                                            D(2024, 3, 7, 8)])
    # the week of dtstart (Mon Jan 29 .. Sun Feb 4) is period 0 even though dtstart is a Saturday
    same("FREQ=WEEKLY;INTERVAL=2;BYDAY=MO,SU;COUNT=4", D(2024, 2, 3), [D(2024, 2, 4), D(2024, 2, 12), D(2024, 2, 18),
                                                                      D(2024, 2, 26)])
    differential(150, freqs=("DAILY", "WEEKLY"))


@a.rule("defaults_from_dtstart", timeout=60)
def _():
    same("FREQ=WEEKLY;COUNT=3", D(2024, 2, 29, 7), [D(2024, 2, 29, 7), D(2024, 3, 7, 7), D(2024, 3, 14, 7)])
    same("FREQ=MONTHLY;COUNT=4", D(2023, 10, 31), [D(2023, 10, 31), D(2023, 12, 31), D(2024, 1, 31), D(2024, 3, 31)])
    same("FREQ=MONTHLY;BYMONTH=2,3;COUNT=3", D(2023, 1, 30), [D(2023, 3, 30), D(2024, 3, 30), D(2025, 3, 30)])
    same("FREQ=YEARLY;COUNT=3", D(2024, 2, 29), [D(2024, 2, 29), D(2028, 2, 29), D(2032, 2, 29)])
    same("FREQ=YEARLY;COUNT=3", D(2096, 2, 29), [D(2096, 2, 29), D(2104, 2, 29), D(2108, 2, 29)])
    same("FREQ=YEARLY;BYMONTH=1,4;COUNT=3", D(2024, 3, 31), [D(2025, 1, 31), D(2026, 1, 31), D(2027, 1, 31)])
    same("FREQ=YEARLY;BYMONTHDAY=-1;COUNT=3", D(2024, 11, 5), [D(2024, 11, 30), D(2024, 12, 31), D(2025, 1, 31)])
    same("FREQ=DAILY;BYMONTH=3;COUNT=2", D(2024, 2, 28), [D(2024, 3, 1), D(2024, 3, 2)])
    differential(120, allow=())


@a.rule("bymonthday_positive_negative_missing", timeout=60)
def _():
    same("FREQ=MONTHLY;BYMONTHDAY=-1;COUNT=3", D(2024, 1, 31, 9, 30),
         [D(2024, 1, 31, 9, 30), D(2024, 2, 29, 9, 30), D(2024, 3, 31, 9, 30)])
    same("FREQ=MONTHLY;BYMONTHDAY=-30,31;COUNT=4", D(2023, 1, 1),
         [D(2023, 1, 2), D(2023, 1, 31), D(2023, 3, 2), D(2023, 3, 31)])
    same("FREQ=MONTHLY;BYMONTHDAY=30;BYMONTH=2;COUNT=1", D(2024, 1, 1), [])
    differential(150, freqs=("MONTHLY",), allow=("bymonth", "bymonthday"))


@a.rule("byday_ordinal_scope", timeout=60)
def _():
    same("FREQ=YEARLY;BYDAY=20MO;COUNT=1", D(2024, 1, 1), [D(2024, 5, 13)])
    same("FREQ=YEARLY;BYDAY=-1SU;COUNT=2", D(2024, 1, 1), [D(2024, 12, 29), D(2025, 12, 28)])
    same("FREQ=YEARLY;BYMONTH=3;BYDAY=-1SU;COUNT=2", D(2024, 1, 1), [D(2024, 3, 31), D(2025, 3, 30)])
    same("FREQ=YEARLY;BYMONTH=11;BYDAY=4TH;COUNT=2", D(2024, 1, 1), [D(2024, 11, 28), D(2025, 11, 27)])
    same("FREQ=YEARLY;BYDAY=53WE;COUNT=2", D(2024, 1, 1), [D(2025, 12, 31), D(2031, 12, 31)])
    same("FREQ=MONTHLY;BYDAY=5FR;COUNT=3", D(2024, 1, 1), [D(2024, 3, 29), D(2024, 5, 31), D(2024, 8, 30)])
    same("FREQ=MONTHLY;BYDAY=2MO,-1FR;COUNT=4", D(2024, 1, 1),
         [D(2024, 1, 8), D(2024, 1, 26), D(2024, 2, 12), D(2024, 2, 23)])
    differential(150, freqs=("MONTHLY", "YEARLY"), allow=("bymonth", "byday"))


@a.rule("parts_are_anded")
def _():
    same("FREQ=MONTHLY;BYDAY=FR;BYMONTHDAY=13;COUNT=3", D(2024, 1, 1), [D(2024, 9, 13), D(2024, 12, 13), D(2025, 6, 13)])
    same("FREQ=DAILY;BYMONTH=2;BYDAY=TH;BYMONTHDAY=-1;COUNT=2", D(2024, 1, 1), [D(2024, 2, 29), D(2030, 2, 28)])
    same("FREQ=WEEKLY;BYMONTH=1;BYDAY=WE;COUNT=6", D(2024, 1, 31),
         [D(2024, 1, 31), D(2025, 1, 1), D(2025, 1, 8), D(2025, 1, 15), D(2025, 1, 22), D(2025, 1, 29)])


@a.rule("bysetpos_whole_period_then_dtstart", timeout=60)
def _():
    same("FREQ=MONTHLY;BYDAY=MO,TU,WE,TH,FR;BYSETPOS=-1;COUNT=2", D(2024, 1, 31, 9, 30),
         [D(2024, 1, 31, 9, 30), D(2024, 2, 29, 9, 30)])
    # Jan 1 is position 1 of January; dtstart Jan 2 drops it rather than picking Jan 2
    same("FREQ=MONTHLY;BYDAY=MO,TU,WE,TH,FR;BYSETPOS=1;COUNT=2", D(2024, 1, 2), [D(2024, 2, 1), D(2024, 3, 1)])
    same("FREQ=MONTHLY;BYMONTHDAY=1,2,3;BYSETPOS=2,-2,9,2;COUNT=3", D(2024, 1, 1),
         [D(2024, 1, 2), D(2024, 2, 2), D(2024, 3, 2)])
    same("FREQ=YEARLY;BYMONTH=1,7;BYMONTHDAY=1,15;BYSETPOS=-1,1;COUNT=4", D(2024, 1, 1),
         [D(2024, 1, 1), D(2024, 7, 15), D(2025, 1, 1), D(2025, 7, 15)])
    differential(150, allow=("bymonth", "bymonthday", "byday", "bysetpos"))


@a.rule("dtstart_only_if_candidate")
def _():
    same("FREQ=WEEKLY;BYDAY=FR;COUNT=2", D(2024, 1, 31, 12), [D(2024, 2, 2, 12), D(2024, 2, 9, 12)])
    same("FREQ=MONTHLY;BYMONTHDAY=15;COUNT=1", D(2024, 1, 15, 0, 0, 0, 1), [D(2024, 1, 15, 0, 0, 0, 1)])
    same("FREQ=YEARLY;BYMONTH=6;COUNT=1", D(2024, 7, 10), [D(2025, 6, 10)])


@a.rule("until_inclusive_and_date_only")
def _():
    s = D(2024, 1, 1, 23, 59, 59, 999999)
    same("FREQ=DAILY;UNTIL=20240103", s, [s, s + timedelta(1), s + timedelta(2)])
    same("FREQ=DAILY;UNTIL=20240103T235959", s, [s, s + timedelta(1)])
    same("FREQ=DAILY;UNTIL=20240102T120000", D(2024, 1, 1, 12), [D(2024, 1, 1, 12), D(2024, 1, 2, 12)])
    same("FREQ=DAILY;UNTIL=20231231", D(2024, 1, 1), [])
    same("FREQ=WEEKLY;INTERVAL=2;BYDAY=TU,TH;UNTIL=20240215", D(2024, 1, 31, 9, 30),
         [D(2024, 2, 1, 9, 30), D(2024, 2, 13, 9, 30), D(2024, 2, 15, 9, 30)])


@a.rule("count_and_1000_cap")
def _():
    got = expand("FREQ=DAILY;UNTIL=21001231", D(2024, 1, 1, 6))
    expect((len(got), got[0], got[-1]), (1000, D(2024, 1, 1, 6), D(2024, 1, 1, 6) + timedelta(999)), "UNTIL cap")
    got = expand("FREQ=WEEKLY;BYDAY=MO,TU,WE,TH,FR,SA,SU;COUNT=1000", D(2024, 3, 3))
    expect((len(got), got[-1]), (1000, D(2024, 3, 3) + timedelta(999)), "COUNT=1000")


@a.rule("window_200_years")
def _():
    same("FREQ=YEARLY;INTERVAL=100;COUNT=5", D(2000, 2, 29), [D(2000, 2, 29)])
    same("FREQ=YEARLY;INTERVAL=50;COUNT=9", D(2000, 7, 4), [D(2000 + 50 * i, 7, 4) for i in range(5)])
    same("FREQ=YEARLY;BYMONTH=2;BYMONTHDAY=29;BYDAY=MO;COUNT=10", D(2024, 1, 1),
         oracle({"freq": "YEARLY", "count": 10, "bymonth": [2], "bymonthday": [29], "byday": [(None, 0)]}, D(2024, 1, 1)))
    same("FREQ=DAILY;BYMONTH=2;BYMONTHDAY=30;COUNT=5", D(2024, 1, 31), [])
    got = expand("FREQ=DAILY;INTERVAL=7;UNTIL=99991231T235959", D(9999, 6, 1, 1))
    expect((len(got), got[-1]), (31, D(9999, 12, 28, 1)), "year 9999")
    got = expand("FREQ=MONTHLY;BYMONTHDAY=-1;COUNT=20", D(9999, 1, 5))
    expect((len(got), got[-1]), (12, D(9999, 12, 31)), "year 9999 monthly")
    same("FREQ=WEEKLY;BYDAY=SU;COUNT=3", D(9999, 12, 20), [D(9999, 12, 26)])


@a.rule("time_of_day_and_naive")
def _():
    s = D(2024, 3, 9, 23, 59, 58, 765432)
    got = expand("FREQ=DAILY;COUNT=3", s)
    expect([(x.time(), x.tzinfo) for x in got], [(s.time(), None)] * 3, "time kept")
    expect(got, sorted(set(got)), "ascending, unique")


@a.rule("differential_everything", timeout=60)
def _():
    differential(300)


BAD_RULES = [
    "", ";", "FREQ=DAILY;", ";FREQ=DAILY;COUNT=1", "FREQ", "FREQ=", "=DAILY", "FREQ=DAILY;COUNT", "COUNT=1",
    "FREQ=DAILY", "FREQ=DAILY;COUNT=1;UNTIL=20250101", "freq=DAILY;COUNT=1", "FREQ=daily;COUNT=1",
    "FREQ=HOURLY;COUNT=1", "FREQ=SECONDLY;COUNT=1", "RRULE:FREQ=DAILY;COUNT=1", "FREQ=DAILY; COUNT=1",
    " FREQ=DAILY;COUNT=1", "FREQ=DAILY;COUNT=1 ", "FREQ=DAILY;FREQ=DAILY;COUNT=1", "FREQ=DAILY;COUNT=1;COUNT=1",
    "FREQ=DAILY;COUNT=0", "FREQ=DAILY;COUNT=1001", "FREQ=DAILY;COUNT=+1", "FREQ=DAILY;COUNT=-1", "FREQ=DAILY;COUNT=1.0",
    "FREQ=DAILY;COUNT=１", "FREQ=DAILY;COUNT=٣", "FREQ=DAILY;INTERVAL=0;COUNT=1", "FREQ=DAILY;INTERVAL=1001;COUNT=1",
    "FREQ=DAILY;UNTIL=2025010", "FREQ=DAILY;UNTIL=20250101T1200", "FREQ=DAILY;UNTIL=20250101T120000Z",
    "FREQ=DAILY;UNTIL=20230229", "FREQ=DAILY;UNTIL=20240101T246000", "FREQ=DAILY;UNTIL=20241301",
    "FREQ=DAILY;UNTIL=00000101", "FREQ=DAILY;UNTIL=2025-01-01", "FREQ=DAILY;COUNT=1;BYMONTH=0",
    "FREQ=DAILY;COUNT=1;BYMONTH=13", "FREQ=DAILY;COUNT=1;BYMONTH=-1", "FREQ=DAILY;COUNT=1;BYMONTH=+1",
    "FREQ=DAILY;COUNT=1;BYMONTH=1,,2", "FREQ=DAILY;COUNT=1;BYMONTH=1,", "FREQ=DAILY;COUNT=1;BYMONTH=,1",
    "FREQ=MONTHLY;COUNT=1;BYMONTHDAY=0", "FREQ=MONTHLY;COUNT=1;BYMONTHDAY=32", "FREQ=MONTHLY;COUNT=1;BYMONTHDAY=-32",
    "FREQ=MONTHLY;COUNT=1;BYMONTHDAY=-0", "FREQ=MONTHLY;COUNT=1;BYMONTHDAY=+-1", "FREQ=WEEKLY;COUNT=1;BYMONTHDAY=1",
    "FREQ=DAILY;COUNT=1;BYDAY=1MO", "FREQ=WEEKLY;COUNT=1;BYDAY=-1MO", "FREQ=MONTHLY;COUNT=1;BYDAY=6MO",
    "FREQ=MONTHLY;COUNT=1;BYDAY=-6MO", "FREQ=MONTHLY;COUNT=1;BYDAY=0MO", "FREQ=YEARLY;COUNT=1;BYDAY=54MO",
    "FREQ=YEARLY;COUNT=1;BYDAY=-54MO", "FREQ=MONTHLY;COUNT=1;BYDAY=MON", "FREQ=MONTHLY;COUNT=1;BYDAY=mo",
    "FREQ=MONTHLY;COUNT=1;BYDAY=1", "FREQ=MONTHLY;COUNT=1;BYDAY=MO,", "FREQ=MONTHLY;COUNT=1;BYDAY=1 MO",
    "FREQ=MONTHLY;COUNT=1;BYDAY=+MO", "FREQ=MONTHLY;COUNT=1;BYSETPOS=1", "FREQ=MONTHLY;COUNT=1;BYDAY=MO;BYSETPOS=0",
    "FREQ=MONTHLY;COUNT=1;BYDAY=MO;BYSETPOS=367", "FREQ=MONTHLY;COUNT=1;BYDAY=MO;BYSETPOS=-367",
    "FREQ=DAILY;COUNT=1;WKST=SU", "FREQ=DAILY;COUNT=1;WKST=mo", "FREQ=DAILY;COUNT=1;WKST=", "FREQ=DAILY;COUNT=1;BYHOUR=1",
    "FREQ=DAILY;COUNT=1;BYWEEKNO=1", "FREQ=DAILY;COUNT=1;BYYEARDAY=1", "FREQ=DAILY;COUNT=1;X-NAME=1",
    "FREQ=DAILY;COUNT=1;;BYMONTH=1", "FREQ=DAILY;COUNT=1=1", "FREQ=DAILY,WEEKLY;COUNT=1",
]


@a.error("invalid_rules_listed")
def _():
    for rule in BAD_RULES:
        raises(lambda: expand(rule, D(2024, 1, 1)), ValueError, repr(rule))


@a.error("fuzzed_invalid_rules")
def _():
    for _ in range(800):
        p, start = random_params()
        parts = render(p).split(";")
        how = R.randrange(8)
        if how == 0:
            parts.insert(R.randint(0, len(parts)), R.choice(parts))
        elif how == 1:
            parts.insert(R.randint(0, len(parts)), R.choice(["BYHOUR=1", "X=1", "BYWEEKNO=2", "FOO=BAR", "Count=2"]))
        elif how == 2:
            i = R.randrange(len(parts))
            parts[i] = parts[i].lower()
        elif how == 3:
            parts.append(R.choice(["", " "]))
        elif how == 4:
            parts.append("UNTIL=20300101" if p.get("count") else "COUNT=5")
        elif how == 5:
            parts = [x for x in parts if not x.startswith(("COUNT=", "UNTIL="))]
        elif how == 6:
            i = R.randrange(len(parts))
            parts[i] = parts[i].replace("=", "", 1)
        else:
            i = R.randrange(len(parts))
            name, value = parts[i].split("=")
            items = value.split(",")
            j = R.randrange(len(items))
            items[j] = R.choice(["", "0", "x", "-", "1.5", "9999", "１"]) if name != "FREQ" else "WEEKLY,DAILY"
            parts[i] = name + "=" + ",".join(items)
        rule = ";".join(parts)
        raises(lambda: expand(rule, start), ValueError, repr(rule))


@a.error("bad_dtstart")
def _():
    for s in [D(2024, 1, 1, tzinfo=timezone.utc), date(2024, 1, 1), "20240101", None]:
        raises(lambda: expand("FREQ=DAILY;COUNT=1", s), ValueError, repr(s))


@a.robust("never_matching_count_1000")
def _():
    timed_call("from rrule_expand import expand\nfrom datetime import datetime\n"
               "assert expand('FREQ=DAILY;BYMONTH=2;BYMONTHDAY=30;COUNT=1000', datetime(2000, 1, 1)) == []\n"
               "assert expand('FREQ=WEEKLY;BYMONTH=4;BYDAY=SU;BYSETPOS=2;UNTIL=99991231', datetime(9700, 1, 1)) == []\n",
               timeout=20)


@a.robust("sparse_over_200_years")
def _():
    timed_call("from rrule_expand import expand\nfrom datetime import datetime\n"
               "r = expand('FREQ=DAILY;BYMONTH=2;BYMONTHDAY=29;BYDAY=SU;UNTIL=99990101', datetime(1900, 1, 1))\n"
               "assert len(r) == 7 and r[-1].year == 2088, r\n"
               "r = expand('FREQ=YEARLY;BYDAY=-53MO,53SU;COUNT=1000', datetime(1, 1, 1))\n"
               "assert 0 < len(r) < 1000\n", timeout=20)


@a.robust("thousand_dense_results")
def _():
    timed_call("from rrule_expand import expand\nfrom datetime import datetime\n"
               "for f in ('DAILY', 'WEEKLY', 'MONTHLY', 'YEARLY'):\n"
               "    by = '' if f == 'DAILY' else ';BYDAY=MO,TU,WE,TH,FR' if f in ('WEEKLY', 'MONTHLY') else ';BYDAY=SA'\n"
               "    assert len(expand(f'FREQ={f};COUNT=1000' + by, datetime(2024, 1, 1))) == 1000\n", timeout=20)


a.finish()
