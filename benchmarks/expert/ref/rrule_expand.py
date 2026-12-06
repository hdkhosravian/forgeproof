"""Reference for rrule_expand (see repo/src/rrule_expand.py for the specification)."""
import calendar
import re
from datetime import date, datetime

_WD = {"MO": 0, "TU": 1, "WE": 2, "TH": 3, "FR": 4, "SA": 5, "SU": 6}
_NAMES = {"FREQ", "INTERVAL", "COUNT", "UNTIL", "BYMONTH", "BYMONTHDAY", "BYDAY", "BYSETPOS", "WKST"}
_LIMIT = 1000


def _uint(text, lo, hi):
    if not re.fullmatch(r"[0-9]+", text) or not lo <= int(text) <= hi:
        raise ValueError(f"bad value {text!r}")
    return int(text)


def _sint(text, hi):
    m = re.fullmatch(r"([+-]?)([0-9]+)", text)
    if not m or not 1 <= int(m.group(2)) <= hi:
        raise ValueError(f"bad value {text!r}")
    return -int(m.group(2)) if m.group(1) == "-" else int(m.group(2))


def _items(text):
    items = text.split(",")
    if "" in items:
        raise ValueError("empty list item")
    return items


def _until(text):
    m = re.fullmatch(r"([0-9]{4})([0-9]{2})([0-9]{2})(?:T([0-9]{2})([0-9]{2})([0-9]{2}))?", text)
    if not m:
        raise ValueError(f"bad UNTIL {text!r}")
    y, mo, d = int(m.group(1)), int(m.group(2)), int(m.group(3))
    if m.group(4) is None:
        return datetime(y, mo, d, 23, 59, 59, 999999)
    return datetime(y, mo, d, int(m.group(4)), int(m.group(5)), int(m.group(6)))


def _parse(rule):
    if not isinstance(rule, str):
        raise ValueError("rule must be a string")
    parts = {}
    for item in rule.split(";"):
        name, eq, value = item.partition("=")
        if not eq or not name or not value:
            raise ValueError(f"bad part {item!r}")
        if name not in _NAMES:
            raise ValueError(f"unknown part {name!r}")
        if name in parts:
            raise ValueError(f"duplicate part {name!r}")
        parts[name] = value
    freq = parts.get("FREQ")
    if freq not in ("DAILY", "WEEKLY", "MONTHLY", "YEARLY"):
        raise ValueError("missing or unsupported FREQ")
    if ("COUNT" in parts) == ("UNTIL" in parts):
        raise ValueError("exactly one of COUNT and UNTIL is required")
    if parts.get("WKST", "MO") != "MO":
        raise ValueError("WKST must be MO")
    r = {"freq": freq, "interval": _uint(parts.get("INTERVAL", "1"), 1, 1000),
         "count": _uint(parts["COUNT"], 1, 1000) if "COUNT" in parts else None,
         "until": _until(parts["UNTIL"]) if "UNTIL" in parts else None,
         "bymonth": {_uint(x, 1, 12) for x in _items(parts["BYMONTH"])} if "BYMONTH" in parts else None,
         "bymonthday": {_sint(x, 31) for x in _items(parts["BYMONTHDAY"])} if "BYMONTHDAY" in parts else None,
         "bysetpos": {_sint(x, 366) for x in _items(parts["BYSETPOS"])} if "BYSETPOS" in parts else None,
         "byday": None}
    if "BYDAY" in parts:
        byday = set()
        for item in _items(parts["BYDAY"]):
            m = re.fullmatch(r"([+-]?[0-9]+)?(MO|TU|WE|TH|FR|SA|SU)", item)
            if not m:
                raise ValueError(f"bad BYDAY item {item!r}")
            n = None
            if m.group(1) is not None:
                if freq == "MONTHLY":
                    n = _sint(m.group(1), 5)
                elif freq == "YEARLY":
                    n = _sint(m.group(1), 53)
                else:
                    raise ValueError("BYDAY ordinal needs MONTHLY or YEARLY")
            byday.add((n, _WD[m.group(2)]))
        r["byday"] = byday
    if freq == "WEEKLY" and r["bymonthday"] is not None:
        raise ValueError("BYMONTHDAY is invalid with WEEKLY")
    if r["bysetpos"] is not None and r["bymonth"] is None and r["bymonthday"] is None and r["byday"] is None:
        raise ValueError("BYSETPOS needs another BYxxx part")
    r["year_scope"] = freq == "YEARLY" and r["bymonth"] is None
    return r


def _matches(r, d):
    if r["bymonth"] is not None and d.month not in r["bymonth"]:
        return False
    nd = calendar.monthrange(d.year, d.month)[1]
    if r["bymonthday"] is not None and d.day not in r["bymonthday"] and d.day - nd - 1 not in r["bymonthday"]:
        return False
    if r["byday"] is not None:
        if r["year_scope"]:
            pos, size = d.timetuple().tm_yday, 366 if calendar.isleap(d.year) else 365
        else:
            pos, size = d.day, nd
        first, last = (pos - 1) // 7 + 1, -((size - pos) // 7 + 1)
        if not any(wd == d.weekday() and n in (None, first, last) for n, wd in r["byday"]):
            return False
    return True


def expand(rule, dtstart):
    if not isinstance(dtstart, datetime) or dtstart.tzinfo is not None:
        raise ValueError("dtstart must be a naive datetime")
    r = _parse(rule)
    freq, step = r["freq"], r["interval"]
    if freq == "WEEKLY" and r["byday"] is None:
        r["byday"] = {(None, dtstart.weekday())}
    if freq in ("MONTHLY", "YEARLY") and r["bymonthday"] is None and r["byday"] is None:
        r["bymonthday"] = {dtstart.day}
        if freq == "YEARLY" and r["bymonth"] is None:
            r["bymonth"] = {dtstart.month}
    last = date(min(dtstart.year + 200, 9999), 12, 31).toordinal()
    start = dtstart.toordinal()
    out = []
    k = 0
    while True:
        if freq == "DAILY":
            lo = start + k
            hi = lo
        elif freq == "WEEKLY":
            lo = start - dtstart.weekday() + 7 * k
            hi = lo + 6
        elif freq == "MONTHLY":
            y, m = divmod(dtstart.year * 12 + dtstart.month - 1 + k, 12)
            if y > 9999:
                break
            lo = date(y, m + 1, 1).toordinal()
            hi = lo + calendar.monthrange(y, m + 1)[1] - 1
        else:
            y = dtstart.year + k
            if y > 9999:
                break
            lo, hi = date(y, 1, 1).toordinal(), date(y, 12, 31).toordinal()
        if lo > last:
            break
        days = [d for d in map(date.fromordinal, range(lo, min(hi, last) + 1)) if _matches(r, d)]
        if r["bysetpos"] is not None:
            days = [days[i] for i in sorted({p - 1 if p > 0 else len(days) + p for p in r["bysetpos"]})
                    if 0 <= i < len(days)]
        for d in days:
            if d.toordinal() < start:
                continue
            t = datetime.combine(d, dtstart.time())
            if r["until"] is not None and t > r["until"]:
                return out
            out.append(t)
            if len(out) == (r["count"] or _LIMIT):
                return out
        k += step
    return out
