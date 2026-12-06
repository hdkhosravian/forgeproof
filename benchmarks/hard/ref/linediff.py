"""Reference solution for linediff (see the stub docstring for the spec)."""


def diff_lines(a, b):
    n, m = len(a), len(b)
    # L[i][j] = LCS length of a[i:] and b[j:]
    L = [[0] * (m + 1) for _ in range(n + 1)]
    for i in range(n - 1, -1, -1):
        row, nxt = L[i], L[i + 1]
        for j in range(m - 1, -1, -1):
            row[j] = nxt[j + 1] + 1 if a[i] == b[j] else max(nxt[j], row[j + 1])
    ops = []
    i = j = 0
    while i < n or j < m:
        if i < n and j < m and a[i] == b[j]:
            ops.append(("=", a[i]))
            i += 1
            j += 1
        elif i < n and L[i + 1][j] == L[i][j]:
            ops.append(("-", a[i]))
            i += 1
        else:
            ops.append(("+", b[j]))
            j += 1
    return ops


def apply_diff(a, ops):
    out = []
    i = 0
    for op, line in ops:
        if op not in ("=", "-", "+"):
            raise ValueError("bad op %r" % (op,))
        if op != "+":
            if i >= len(a) or a[i] != line:
                raise ValueError("diff does not match input at line %d" % (i + 1))
            i += 1
        if op != "-":
            out.append(line)
    if i != len(a):
        raise ValueError("input not fully consumed")
    return out


def unified(a, b, context=3):
    if context < 0:
        raise ValueError("context must be >= 0")
    ops = diff_lines(a, b)
    # old/new lines consumed before ops[k]
    old = [0]
    new = [0]
    for op, _ in ops:
        old.append(old[-1] + (op != "+"))
        new.append(new[-1] + (op != "-"))
    # changes: maximal runs of non-"=" ops as [start, end)
    changes = []
    k = 0
    while k < len(ops):
        if ops[k][0] == "=":
            k += 1
            continue
        s = k
        while k < len(ops) and ops[k][0] != "=":
            k += 1
        changes.append([s, k])
    groups = []
    for ch in changes:
        if groups and ch[0] - groups[-1][1] <= 2 * context:
            groups[-1][1] = ch[1]
        else:
            groups.append(ch)
    out = []
    for s, e in groups:
        s = max(s - context, 0)
        e = min(e + context, len(ops))
        os_, ns = old[e] - old[s], new[e] - new[s]
        ol = old[s] + 1 if os_ else old[s]
        nl = new[s] + 1 if ns else new[s]
        out.append("@@ -%d,%d +%d,%d @@" % (ol, os_, nl, ns))
        for op, line in ops[s:e]:
            out.append((" " if op == "=" else op) + line)
    return out
