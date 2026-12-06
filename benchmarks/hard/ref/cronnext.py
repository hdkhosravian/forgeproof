"""Reference implementation of cron_next (see stub docstring for the spec)."""
import re
from datetime import datetime, timedelta

_MONTHS = {n: i for i, n in enumerate("JAN FEB MAR APR MAY JUN JUL AUG SEP OCT NOV DEC".split(), 1)}
_DAYS = {n: i for i, n in enumerate("SUN MON TUE WED THU FRI SAT".split())}


def _value(s, lo, hi, names):
    if re.fullmatch(r"[0-9]+", s):
        v = int(s)
    elif re.fullmatch(r"[A-Za-z]{3}", s) and s.upper() in names:
        v = names[s.upper()]
    else:
        raise ValueError("bad value %r" % s)
    if not lo <= v <= hi:
        raise ValueError("value out of range %r" % s)
    return v


def _field(text, lo, hi, names, star_hi):
    out = set()
    for item in text.split(","):
        base, sep, step = item.partition("/")
        if sep:
            if not re.fullmatch(r"[0-9]+", step) or int(step) < 1:
                raise ValueError("bad step %r" % item)
            step = int(step)
        else:
            step = 1
        if base == "*":
            a, b = lo, star_hi
        elif "-" in base:
            parts = base.split("-")
            if len(parts) != 2:
                raise ValueError("bad range %r" % item)
            a, b = _value(parts[0], lo, hi, names), _value(parts[1], lo, hi, names)
            if a > b:
                raise ValueError("descending range %r" % item)
        else:
            if sep:
                raise ValueError("step on single value %r" % item)
            a = b = _value(base, lo, hi, names)
        out.update(range(a, b + 1, step))
    return out


def _parse(expr):
    if not isinstance(expr, str):
        raise ValueError("expr must be str")
    f = re.split(r"[ \t]+", expr.strip(" \t"))
    if len(f) != 5:
        raise ValueError("need 5 fields")
    mi = _field(f[0], 0, 59, {}, 59)
    hr = _field(f[1], 0, 23, {}, 23)
    dom = _field(f[2], 1, 31, {}, 31)
    mon = _field(f[3], 1, 12, _MONTHS, 12)
    dow = {d % 7 for d in _field(f[4], 0, 7, _DAYS, 6)}
    return sorted(mi), sorted(hr), dom, mon, dow, f[2].startswith("*"), f[4].startswith("*")


def cron_next(expr, after):
    mi, hr, dom, mon, dow, dstar, wstar = _parse(expr)
    if after.replace(second=0, microsecond=0) == datetime.max.replace(second=0, microsecond=0):
        return None
    start = after.replace(second=0, microsecond=0) + timedelta(minutes=1)
    day = start.replace(hour=0, minute=0)
    while day.year <= after.year + 8:
        if day.month in mon:
            dm, wm = day.day in dom, (day.weekday() + 1) % 7 in dow
            if (dm and wm) if (dstar or wstar) else (dm or wm):
                for h in hr:
                    for m in mi:
                        t = day.replace(hour=h, minute=m)
                        if t >= start:
                            return t
        if day.date() == datetime.max.date():
            break
        day += timedelta(days=1)
    return None
