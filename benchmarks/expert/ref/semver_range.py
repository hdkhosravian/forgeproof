import re

_NUM = r"(?:0|[1-9][0-9]*)"
_PID = r"(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)"
_PRE = rf"{_PID}(?:\.{_PID})*"
_BUILD = r"[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*"
_VERSION = re.compile(rf"({_NUM})\.({_NUM})\.({_NUM})(?:-({_PRE}))?(?:\+({_BUILD}))?")
_PART = r"(?:0|[1-9][0-9]*|[xX*])"
_PARTIAL = re.compile(rf"({_PART})(?:\.({_PART})(?:\.({_PART})(?:-({_PRE}))?(?:\+({_BUILD}))?)?)?")
_SEP = re.compile(r"[ \t]+")


def _n(text):
    return len(text), text  # digit strings without leading zeros order like this; avoids int()'s 4300-digit limit


def _inc(n):
    _, text = n
    nines = len(text) - len(text.rstrip("9"))
    head = text[:len(text) - nines]
    out = (head[:-1] + "123456789"[int(head[-1])] if head else "1") + "0" * nines
    return _n(out)


ZERO_N = _n("0")


def _version(text):
    match = _VERSION.fullmatch(text)
    if not match:
        raise ValueError(f"invalid version {text!r}")
    return _n(match[1]), _n(match[2]), _n(match[3]), match[4]


def _partial(text):
    match = _PARTIAL.fullmatch(text)
    if not match:
        raise ValueError(f"invalid partial version {text!r}")
    parts = [None if g is None or g in "xX*" else _n(g) for g in match.groups()[:3]]
    for i in range(1, 3):
        if parts[i - 1] is None and match[i + 1] is not None and parts[i] is not None:
            raise ValueError(f"number after wildcard in {text!r}")
    if (match[4] is not None or match[5] is not None) and None in parts:
        raise ValueError(f"prerelease or build on a partial version {text!r}")
    return parts[0], parts[1], parts[2], match[4]


def _key(v):
    major, minor, patch, pre = v
    if pre is None:
        return major, minor, patch, 1, ()
    return major, minor, patch, 0, tuple((0, _n(i)) if i.isdigit() else (1, i) for i in pre.split("."))


ANY = [(">=", (ZERO_N, ZERO_N, ZERO_N, None))]
NONE = [("<", (ZERO_N, ZERO_N, ZERO_N, "0"))]


def _term(token):
    op = ""
    for candidate in ("<=", ">=", "<", ">", "=", "^", "~"):
        if token.startswith(candidate):
            op = candidate
            break
    M, m, p, pre = _partial(token[len(op):])
    full = (M, m, p, pre)
    if op in ("", "="):
        if M is None:
            return ANY
        if m is None:
            return [(">=", (M, ZERO_N, ZERO_N, None)), ("<", (_inc(M), ZERO_N, ZERO_N, "0"))]
        if p is None:
            return [(">=", (M, m, ZERO_N, None)), ("<", (M, _inc(m), ZERO_N, "0"))]
        return [("=", full)]
    if op == ">":
        if M is None:
            return NONE
        if m is None:
            return [(">=", (_inc(M), ZERO_N, ZERO_N, None))]
        if p is None:
            return [(">=", (M, _inc(m), ZERO_N, None))]
        return [(">", full)]
    if op == ">=":
        return ANY if M is None else [(">=", (M, m or ZERO_N, p or ZERO_N, pre))]
    if op == "<":
        if M is None:
            return NONE
        if m is None:
            return [("<", (M, ZERO_N, ZERO_N, "0"))]
        if p is None:
            return [("<", (M, m, ZERO_N, "0"))]
        return [("<", full)]
    if op == "<=":
        if M is None:
            return ANY
        if m is None:
            return [("<", (_inc(M), ZERO_N, ZERO_N, "0"))]
        if p is None:
            return [("<", (M, _inc(m), ZERO_N, "0"))]
        return [("<=", full)]
    if M is None:
        return ANY
    if m is None:
        return [(">=", (M, ZERO_N, ZERO_N, None)), ("<", (_inc(M), ZERO_N, ZERO_N, "0"))]
    if op == "~":
        return [(">=", (M, m, p or ZERO_N, pre)), ("<", (M, _inc(m), ZERO_N, "0"))]
    if M != ZERO_N:
        high = (_inc(M), ZERO_N, ZERO_N, "0")
    elif m != ZERO_N or p is None:
        high = (ZERO_N, _inc(m), ZERO_N, "0")
    else:
        high = (ZERO_N, ZERO_N, _inc(p), "0")
    return [(">=", (M, m, p or ZERO_N, pre)), ("<", high)]


def _hyphen(low, high):
    M, m, p, pre = _partial(low)
    out = ANY if M is None else [(">=", (M, m or ZERO_N, p or ZERO_N, pre))]
    M, m, p, pre = _partial(high)
    if M is None:
        return out
    if m is None:
        return out + [("<", (_inc(M), ZERO_N, ZERO_N, "0"))]
    if p is None:
        return out + [("<", (M, _inc(m), ZERO_N, "0"))]
    return out + [("<=", (M, m, p, pre))]


def _sets(text):
    sets = []
    for part in text.split("||"):
        part = part.strip(" \t")
        if not part:
            raise ValueError("empty comparator set")
        tokens = _SEP.split(part)
        if "-" in tokens:
            if len(tokens) != 3 or tokens[1] != "-":
                raise ValueError(f"bad hyphen range {part!r}")
            sets.append(_hyphen(tokens[0], tokens[2]))
        else:
            sets.append([c for token in tokens for c in _term(token)])
    return sets


_OPS = {"<": lambda c: c < 0, "<=": lambda c: c <= 0, ">": lambda c: c > 0, ">=": lambda c: c >= 0, "=": lambda c: c == 0}


def satisfies(version: str, range_text: str) -> bool:
    if not isinstance(version, str) or not isinstance(range_text, str):
        raise TypeError("version and range_text must be str")
    v = _version(version)
    sets = _sets(range_text)
    key = _key(v)
    for comparators in sets:
        ok = True
        for op, bound in comparators:
            other = _key(bound)
            if not _OPS[op]((key > other) - (key < other)):
                ok = False
                break
        if ok and (v[3] is None or any(b[3] is not None and b[:3] == v[:3] for _, b in comparators)):
            return True
    return False
