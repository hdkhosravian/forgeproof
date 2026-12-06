"""Reference: digit-wise signed decimal-string arithmetic."""
import re

_RE = re.compile(r"([+-]?)([0-9]*)(?:\.([0-9]*))?")


def _parse(s):
    m = _RE.fullmatch(s) if isinstance(s, str) else None
    if not m or not (m.group(2) or m.group(3)):
        raise ValueError("malformed number: %r" % (s,))
    frac = m.group(3) or ""
    return m.group(1) == "-", (m.group(2) + frac), len(frac)


def _digits(s):
    return [ord(c) - 48 for c in s]


def _strip(s):
    return s.lstrip("0")


def _cmp_mag(x, y):
    x, y = _strip(x), _strip(y)
    if len(x) != len(y):
        return -1 if len(x) < len(y) else 1
    return (x > y) - (x < y)


def _add_mag(x, y):
    n = max(len(x), len(y))
    x, y = x.rjust(n, "0"), y.rjust(n, "0")
    out, carry = [], 0
    for i in range(n - 1, -1, -1):
        t = ord(x[i]) + ord(y[i]) - 96 + carry
        out.append(chr(48 + t % 10))
        carry = t // 10
    if carry:
        out.append("1")
    return "".join(reversed(out))


def _sub_mag(x, y):  # requires x >= y
    x, y = _strip(x), _strip(y)
    n = len(x)
    y = y.rjust(n, "0")
    out, borrow = [], 0
    for i in range(n - 1, -1, -1):
        t = ord(x[i]) - ord(y[i]) - borrow
        borrow = 1 if t < 0 else 0
        out.append(chr(48 + t + 10 * borrow))
    return "".join(reversed(out))


def _mul_mag(x, y):
    dx, dy = _digits(x), _digits(y)
    acc = [0] * (len(dx) + len(dy))
    for i in range(len(dx) - 1, -1, -1):
        if dx[i] == 0:
            continue
        for j in range(len(dy) - 1, -1, -1):
            acc[i + j + 1] += dx[i] * dy[j]
    carry = 0
    for k in range(len(acc) - 1, -1, -1):
        t = acc[k] + carry
        acc[k] = t % 10
        carry = t // 10
    return "".join(chr(48 + d) for d in acc)


def _fmt(neg, digits, scale):
    digits = _strip(digits)
    if not digits:
        return "0"
    if scale:
        digits = digits.rjust(scale + 1, "0")
        ip, fp = digits[:-scale], digits[-scale:].rstrip("0")
    else:
        ip, fp = digits, ""
    return ("-" if neg else "") + ip + ("." + fp if fp else "")


def _align(a, b):
    na, da, sa = _parse(a)
    nb, db, sb = _parse(b)
    s = max(sa, sb)
    return na, da + "0" * (s - sa), nb, db + "0" * (s - sb), s


def _signed_add(na, da, nb, db, s):
    if na == nb:
        return _fmt(na, _add_mag(da, db), s)
    c = _cmp_mag(da, db)
    if c == 0:
        return "0"
    if c > 0:
        return _fmt(na, _sub_mag(da, db), s)
    return _fmt(nb, _sub_mag(db, da), s)


def add(a, b):
    na, da, nb, db, s = _align(a, b)
    return _signed_add(na, da, nb, db, s)


def sub(a, b):
    na, da, nb, db, s = _align(a, b)
    return _signed_add(na, da, not nb, db, s)


def mul(a, b):
    na, da, sa = _parse(a)
    nb, db, sb = _parse(b)
    return _fmt(na != nb, _mul_mag(da, db), sa + sb)


def cmp(a, b):
    na, da, nb, db, s = _align(a, b)
    za, zb = not _strip(da), not _strip(db)
    na, nb = na and not za, nb and not zb
    if na != nb:
        return -1 if na else 1
    c = _cmp_mag(da, db)
    return -c if na else c
