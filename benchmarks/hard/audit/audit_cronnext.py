"""Audit for cron_next (cronnext.py). Oracle: an independent field parser written from the docstring and a day-by-day
scan of the calendar (datetime/date arithmetic only), windowed to after.year + 8 and capped at 9999-12-31."""
import re
import sys
from datetime import date, datetime, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from auditlib import Audit, expect, raises  # noqa: E402

from cronnext import cron_next  # noqa: E402

a = Audit()
R = a.rng
MONTHS = "JAN FEB MAR APR MAY JUN JUL AUG SEP OCT NOV DEC".split()
DAYS = "SUN MON TUE WED THU FRI SAT".split()
# (lo, hi, star_hi, names)
FIELDS = [(0, 59, 59, {}), (0, 23, 23, {}), (1, 31, 31, {}), (1, 12, 12, {n: i for i, n in enumerate(MONTHS, 1)}),
          (0, 7, 6, {n: i for i, n in enumerate(DAYS)})]
ITEM = re.compile(r"(?:(\*)|([0-9]+|[A-Za-z]{3})(?:-([0-9]+|[A-Za-z]{3}))?)(?:/([0-9]+))?", re.ASCII)


def parse_field(text, k):
    lo, hi, star_hi, names = FIELDS[k]

    def val(s):
        v = int(s) if s.isdigit() else names.get(s.upper())
        if v is None or not lo <= v <= hi:
            raise ValueError(s)
        return v

    out = set()
    for item in text.split(","):
        m = ITEM.fullmatch(item)
        if not m:
            raise ValueError(item)
        star, first, second, step = m.groups()
        if step is not None and int(step) == 0:
            raise ValueError(item)
        if star:
            start, end = lo, star_hi
        elif second is not None:
            start, end = val(first), val(second)
            if start > end:
                raise ValueError(item)
        else:
            if step is not None:
                raise ValueError(item)
            start = end = val(first)
        out.update(range(start, end + 1, int(step or 1)))
    return {v % 7 for v in out} if k == 4 else out


def parse(expr):
    fields = re.split(r"[ \t]+", expr.strip(" \t"))
    if len(fields) != 5:
        raise ValueError("field count")
    sets = [parse_field(f, k) for k, f in enumerate(fields)]
    return sets, fields[2].startswith("*"), fields[4].startswith("*")


def oracle(expr, after):
    (mins, hours, doms, months, dows), dstar, wstar = parse(expr)
    floor = after.replace(second=0, microsecond=0)
    if floor == datetime(9999, 12, 31, 23, 59):
        return None
    start = floor + timedelta(minutes=1)
    times = sorted((h, m) for h in hours for m in mins)
    d, last = start.date(), min(after.year + 8, 9999)
    while d.year <= last:
        if d.month in months:
            dm, wm = d.day in doms, (d.isoweekday() % 7) in dows
            if (dm and wm) if (dstar or wstar) else (dm or wm):
                for h, m in times:
                    t = datetime(d.year, d.month, d.day, h, m)
                    if t >= start:
                        return t
        if d == date.max:
            break
        d += timedelta(days=1)
    return None


def value_text(v, k):
    names = FIELDS[k][3]
    if names and R.random() < 0.4:
        for n, i in names.items():
            if i == v:
                return R.choice([n, n.lower(), n.title(), n[0] + n[1:].lower()])
    return "0" * (R.random() < 0.1) + str(v)


def gen_item(k, dense):
    lo, hi, star_hi, _ = FIELDS[k]
    r = R.random()
    if r < (0.45 if dense else 0.1):
        return "*" + (f"/{R.randint(1, 12)}" if R.random() < 0.4 else "")
    x, y = sorted((R.randint(lo, hi), R.randint(lo, hi)))
    if r < 0.6:
        return value_text(x, k)
    return value_text(x, k) + "-" + value_text(y, k) + (f"/{R.randint(1, 9)}" if R.random() < 0.4 else "")


def gen_field(k, dense):
    return ",".join(gen_item(k, dense) for _ in range(R.randint(1, 3)))


def gen_expr(dense=True):
    fields = [gen_field(k, dense or k < 2) for k in range(5)]
    seps = [R.choice([" ", "  ", "\t", " \t "]) for _ in range(4)]
    out = fields[0] + "".join(s + f for s, f in zip(seps, fields[1:]))
    return R.choice(["", " ", "\t"]) + out + R.choice(["", " ", "\t "])


def gen_after(y0=1990, y1=2100):
    base = datetime(R.randint(y0, y1), R.randint(1, 12), R.randint(1, 28), R.randint(0, 23), R.randint(0, 59),
                    R.choice([0, 0, R.randint(0, 59)]), R.choice([0, 0, R.randint(0, 999999)]))
    return base + timedelta(days=R.randint(0, 3))


def check(expr, after):
    got = cron_next(expr, after)
    want = oracle(expr, after)
    if got != want or (got is not None and (type(got) is not datetime or got.tzinfo is not None or got.second
                                            or got.microsecond)):
        raise AssertionError(f"cron_next({expr!r}, {after!r}): got {got!r}, want {want!r}")


D = datetime


@a.rule("documented_examples")
def _():
    for expr, after, want in [("*/15 * * * *", D(2024, 1, 1, 10, 46), D(2024, 1, 1, 11, 0)),
                              ("30 10 * * *", D(2024, 1, 1, 10, 30), D(2024, 1, 2, 10, 30)),
                              ("* * * * *", D(2024, 1, 1, 10, 30, 15), D(2024, 1, 1, 10, 31)),
                              ("0 0 29 2 *", D(2024, 3, 1), D(2028, 2, 29)), ("0 0 30 2 *", D(2024, 1, 1), None),
                              ("0 0 31 4 *", D(2024, 1, 1), None), ("0 0 * * 1-7/3", D(2024, 1, 6), D(2024, 1, 7)),
                              ("0 0 13 * FRI", D(2024, 1, 1), D(2024, 1, 5)), ("0 0 13 * FRI", D(2024, 1, 5), D(2024, 1, 12)),
                              ("0 0 13 * FRI", D(2024, 1, 12), D(2024, 1, 13)), ("0 0 30 2 MON", D(2024, 1, 1), D(2024, 2, 5)),
                              ("0 0 */2 * MON", D(2024, 1, 1), D(2024, 1, 15))]:
        expect(cron_next(expr, after), want, (expr, after))


@a.rule("field_sets_steps_ranges", timeout=40)
def _():
    for _ in range(300):
        expr = f"{gen_field(0, True)} {gen_field(1, True)} * * *"
        after = gen_after()
        for _ in range(4):
            check(expr, after)
            after = cron_next(expr, after) or after


@a.rule("names_case_insensitive_and_sunday_7")
def _():
    for _ in range(300):
        mon, day = R.randint(1, 12), R.randint(0, 6)
        mname, dname = MONTHS[mon - 1], DAYS[day]
        after = gen_after()
        for m in (mname, mname.lower(), mname.capitalize()):
            expect(cron_next(f"0 0 * {m} *", after), cron_next(f"0 0 * {mon} *", after), m)
        for d in (dname, dname.lower(), dname.title()):
            expect(cron_next(f"0 12 * * {d}", after), cron_next(f"0 12 * * {day}", after), d)
        check(f"0 12 * * {7 if day == 0 else day}", after)
    for after in (D(2024, 1, 1), D(2024, 1, 7, 12)):
        expect(cron_next("0 0 * * 7", after), cron_next("0 0 * * 0", after), "7 is Sunday")
        expect(cron_next("0 0 * * 5-7", after), cron_next("0 0 * * fri,sat,sun", after), "5-7")


@a.rule("day_or_rule_and_wildcards", timeout=40)
def _():
    for _ in range(400):
        dom = R.choice([gen_field(2, False), "*", "*/2", "*/" + str(R.randint(3, 15)), "*," + str(R.randint(1, 31)),
                        "1-31"])
        dow = R.choice([gen_field(4, False), "*", "*/2", "*,3", "0-6", "1-7/3"])
        check(f"0 0 {dom} {gen_field(3, True) if R.random() < 0.3 else '*'} {dow}", gen_after())


@a.rule("random_differential", timeout=60)
def _():
    for _ in range(1500):
        check(gen_expr(dense=R.random() < 0.7), gen_after())


@a.rule("strictly_after_and_seconds_zeroed")
def _():
    for _ in range(500):
        expr = gen_expr(True)
        after = gen_after()
        got = cron_next(expr, after)
        if got is not None:
            check(expr, got)  # from an exact fire time, the next one is strictly later
            check(expr, got - timedelta(microseconds=1))
            check(expr, got.replace(second=59, microsecond=999999))


@a.rule("gregorian_leap_years")
def _():
    for after, want in [(D(2096, 3, 1), D(2104, 2, 29)), (D(1896, 3, 1), D(1904, 2, 29)), (D(1999, 1, 1), D(2000, 2, 29)),
                        (D(2099, 12, 31, 23, 59), D(2104, 2, 29)), (D(2399, 6, 1), D(2400, 2, 29))]:
        expect(cron_next("0 0 29 2 *", after), want, after)
    for _ in range(100):
        check("0 0 29 2 *", gen_after(1600, 2800))


@a.rule("window_is_after_year_plus_8", timeout=60)
def _():
    sparse = ["0 0 */29 2 MON", "0 0 */31 12 5", "30 6 29 2 *", "0 0 * 2 *", "0 0 */30 2 *", "0 0 31 2-12/2 *",
              "0 0 1 1 SUN-MON/7"]
    for _ in range(150):
        check(R.choice(sparse), gen_after(1900, 2400))


@a.rule("never_matching_is_none")
def _():
    for expr in ["0 0 30 2 *", "0 0 31 4 *", "0 0 31 2,4,6,9,11 *", "59 23 30-31 FEB *", "0 0 31 apr-jun/2 *"]:
        expect(cron_next(expr, gen_after()), None, expr)


@a.rule("year_9999_boundary_is_none_not_error")
def _():
    for expr, after, want in [("0 0 29 2 *", D(9996, 3, 1), None), ("59 23 31 12 *", D(9999, 12, 31, 23, 58), D(9999, 12, 31, 23, 59)),
                              ("59 23 31 12 *", D(9999, 12, 31, 23, 59), None), ("* * * * *", datetime.max, None),
                              ("* * * * *", D(9999, 12, 31, 23, 58, 59, 999999), D(9999, 12, 31, 23, 59)),
                              ("0 0 1 1 *", D(9995, 6, 1), D(9996, 1, 1)), ("0 0 1 1 *", D(9999, 1, 1), None),
                              ("0 0 30 2 *", D(9998, 1, 1), None)]:
        expect(cron_next(expr, after), want, (expr, after))


BAD = ["", " ", "* * * *", "* * * * * *", "60 * * * *", "* 24 * * *", "* * 0 * *", "* * 32 * *", "* * * 0 *", "* * * 13 *",
       "* * * * 8", "1-60 * * * *", "22-3 * * * *", "* * * * FRI-SUN", "* * * * 5-0", "1,,2 * * * *", "1, * * * *",
       ",1 * * * *", "*/0 * * * *", "5/2 * * * *", "* * * * MON/2", "1-2-3 * * * *", "*/5/2 * * * *", "*-5 * * * *",
       "+5 * * * *", "1_0 * * * *", "-1 * * * *", "? * * * *", "* * L * *", "* * * * 5#2", "1.5 * * * *",
       "MON * * * *", "* JAN * * *", "* * MON * *", "* * * MON *", "* * * * JAN", "* * * * MONDAY", "* * * JANUARY *",
       "* * * * MÖN", "* * * * ＭＯＮ", "١ * * * *", "* * * * * ", "* * * * *",
       "*\n* * * *", "* * * * *\n", "*/ * * * *", "/5 * * * *", "1- * * * *", "-5 * * * *", "*/-1 * * * *",
       "*/+1 * * * *", "* * * * 7-8", "0-59/0 * * * *", "a * * * *", "*/1.5 * * * *"]


@a.error("rejects_documented_invalid_expressions")
def _():
    for expr in BAD:
        raises(lambda: cron_next(expr, D(2024, 1, 1)), ValueError, repr(expr))


@a.error("validates_all_fields_whatever_after")
def _():
    for expr in ["0 0 30 2 60", "0 0 30 2 MON-SUN", "0 0 31 4 */0", "60 0 30 2 *", "0 0 1 1 1,"]:
        for after in (D(2024, 1, 1), D(9999, 12, 31, 23, 59), datetime.max, D(1, 1, 1)):
            raises(lambda: cron_next(expr, after), ValueError, repr((expr, after)))


def corrupt(expr):
    fields = re.split(r"[ \t]+", expr.strip(" \t"))
    k = R.randrange(5)
    lo, hi = FIELDS[k][:2]
    c = R.randint(0, 9)
    if c == 0:
        fields[k] += ","
    elif c == 1:
        fields[k] = R.choice([str(hi + 1), str(hi + R.randint(2, 99))]) + "," + fields[k]
    elif c == 2:
        fields[k] += "," + str(R.randint(lo, hi)) + "/" + str(R.randint(1, 5))
    elif c == 3:
        fields[k] += ",*/0"
    elif c == 4:
        fields[k] = str(hi) + "-" + str(lo) + "," + fields[k] if hi != lo else fields[k] + ","
    elif c == 5:
        i = R.randint(0, len(fields[k]))
        fields[k] = fields[k][:i] + R.choice(["?", "L", "#", "+", "_", ".", " ", "١"]) + fields[k][i:]
    elif c == 6:
        fields[k] = R.choice(["*-5", "1-2-3", "*/5/2", "x"]) + "," + fields[k]
    elif c == 7:
        wrong = {3: DAYS, 4: MONTHS}.get(k, MONTHS + DAYS)  # names of another field
        fields[k] += "," + R.choice(wrong).lower()
    elif c == 8:
        if R.random() < 0.5:
            fields.pop(R.randrange(5))
        else:
            fields.insert(R.randrange(6), "*")
    else:
        fields[k] = "," + fields[k]
    return " ".join(fields)


@a.error("rejects_fuzzed_invalid_expressions")
def _():
    for _ in range(1500):
        bad = corrupt(gen_expr())
        raises(lambda: cron_next(bad, gen_after()), ValueError, repr(bad))


@a.error("fuzz_only_value_error_or_result", timeout=60)
def _():
    alphabet = list("0123456789*/-, \t") + ["MON", "jan", "7", "60", " "]
    for _ in range(600):
        fields = ["".join(R.choice(alphabet) for _ in range(R.randint(0, 4))) for _ in range(5)]
        expr = " ".join(fields)
        try:
            got = cron_next(expr, D(2024, 5, 5, 5, 5))
        except ValueError:
            continue
        except Exception as error:  # noqa: BLE001
            raise AssertionError(f"{expr!r}: raised {type(error).__name__}: {error}")
        if got is not None and type(got) is not datetime:
            raise AssertionError(f"{expr!r}: returned {got!r}")


a.finish()
