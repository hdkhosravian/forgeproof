"""Reference solution for globmatch (see the stub docstring for the spec)."""

_STAR2 = object()


def _split(pattern):
    segs, cur, i, n = [], [], 0, len(pattern)
    while i < n:
        c = pattern[i]
        if c == "\\":
            if i + 1 >= n or pattern[i + 1] == "/":
                raise ValueError("dangling backslash")
            cur.append(pattern[i:i + 2])
            i += 2
            continue
        if c == "/":
            segs.append("".join(cur))
            cur = []
        else:
            cur.append(c)
        i += 1
    segs.append("".join(cur))
    return segs


def _member(seg, i):
    if seg[i] == "\\":
        return seg[i + 1], i + 2
    return seg[i], i + 1


def _parse_class(seg, i):
    n, neg, items, first = len(seg), False, [], True
    if i < n and seg[i] == "!":
        neg, i = True, i + 1
    while True:
        if i >= n:
            raise ValueError("unterminated [")
        if seg[i] == "]" and not first:
            return i + 1, ("[", neg, items)
        first = False
        lo, i = _member(seg, i)
        if i + 1 < n and seg[i] == "-" and seg[i + 1] != "]":
            hi, i = _member(seg, i + 1)
            if hi < lo:
                raise ValueError("reversed range")
            items.append((lo, hi))
        else:
            items.append((lo, lo))


def _parse_seg(seg):
    if seg == "**":
        return _STAR2
    toks, i, n = [], 0, len(seg)
    while i < n:
        c = seg[i]
        if c == "\\":
            toks.append(("c", seg[i + 1]))
            i += 2
        elif c == "*":
            if not toks or toks[-1][0] != "*":
                toks.append(("*",))
            i += 1
        elif c == "?":
            toks.append(("?",))
            i += 1
        elif c == "[":
            i, tok = _parse_class(seg, i + 1)
            toks.append(tok)
        else:
            toks.append(("c", c))
            i += 1
    return toks


def _tok_match(tok, ch):
    kind = tok[0]
    if kind == "c":
        return tok[1] == ch
    if kind == "?":
        return True
    inside = any(lo <= ch <= hi for lo, hi in tok[2])
    return inside != tok[1]


def _seg_match(toks, s):
    n = len(toks)

    def close(states):
        out = set(states)
        for k in states:
            while k < n and toks[k][0] == "*":
                k += 1
                out.add(k)
        return out

    cur = close({0})
    for ch in s:
        nxt = set()
        for k in cur:
            if k == n:
                continue
            if toks[k][0] == "*":
                nxt.add(k)
            elif _tok_match(toks[k], ch):
                nxt.add(k + 1)
        cur = close(nxt)
        if not cur:
            return False
    return n in cur


def glob_match(pattern, path):
    raw = _split(pattern)
    anchored = False
    if len(raw) > 1 and raw[0] == "":
        anchored = True
        raw = raw[1:]
    dir_only = False
    if len(raw) > 1 and raw[-1] == "":
        dir_only = True
        raw = raw[:-1]
    if any(s == "" for s in raw):
        raise ValueError("empty pattern segment")
    if len(raw) > 1:
        anchored = True
    pats = [_parse_seg(s) for s in raw]  # validate everything up front
    if not anchored:
        pats.insert(0, _STAR2)

    if path == "" or path.startswith("/") or "//" in path:
        raise ValueError("invalid path")
    is_dir = path.endswith("/")
    if dir_only and not is_dir:
        return False
    segs = (path[:-1] if is_dir else path).split("/")

    m, n = len(pats), len(segs)
    memo = {}

    def ok(i, j):
        if i == m:
            return j == n
        key = (i, j)
        if key not in memo:
            p = pats[i]
            if p is _STAR2:
                r = ok(i + 1, j) or (j < n and ok(i, j + 1))
            else:
                r = j < n and _seg_match(p, segs[j]) and ok(i + 1, j + 1)
            memo[key] = r
        return memo[key]

    # iterate j downward to keep recursion shallow on long paths
    for j in range(n, -1, -1):
        for i in range(m, -1, -1):
            ok(i, j)
    return ok(0, 0)
