def _v(text):
    parts = text.split(".")
    if len(parts) != 3 or not all(p.isdigit() for p in parts):
        raise ValueError("bad version")
    return tuple(int(p) for p in parts)


def satisfies(version, rng):
    v = _v(version)
    comps = rng.split()
    if not comps:
        raise ValueError("empty range")
    for c in comps:
        if c == "*":
            continue
        if c[0] == "^":
            lo = _v(c[1:])
            if lo[0] > 0:
                hi = (lo[0] + 1, 0, 0)
            elif lo[1] > 0:
                hi = (0, lo[1] + 1, 0)
            else:
                hi = (0, 0, lo[2] + 1)
            ok = lo <= v < hi
        elif c[0] == "~":
            lo = _v(c[1:])
            ok = lo <= v < (lo[0], lo[1] + 1, 0)
        else:
            for op in (">=", "<=", ">", "<", "="):
                if c.startswith(op):
                    x = _v(c[len(op):])
                    ok = {">=": v >= x, "<=": v <= x, ">": v > x, "<": v < x, "=": v == x}[op]
                    break
            else:
                ok = v == _v(c)
        if not ok:
            return False
    return True
