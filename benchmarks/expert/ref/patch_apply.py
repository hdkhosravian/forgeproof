"""Reference for patch_apply (see repo/src/patch_apply.py for the specification)."""
import re

_HEADER = re.compile(r"@@ -([0-9]+)(?:,([0-9]+))? \+([0-9]+)(?:,([0-9]+))? @@(?: .*)?", re.S)


def _split(text):
    """[(text, terminator)] cut only after '\\n'."""
    out, i = [], 0
    while i < len(text):
        j = text.find("\n", i)
        if j < 0:
            out.append((text[i:], ""))
            break
        if j > i and text[j - 1] == "\r":
            out.append((text[i:j - 1], "\r\n"))
        else:
            out.append((text[i:j], "\n"))
        i = j + 1
    return out


def _parse(diff):
    raw = diff.split("\n")
    if raw[-1] == "":
        raw.pop()
    lines = [x[:-1] if x.endswith("\r") else x for x in raw]
    i = 0
    if lines and lines[0].startswith("--- "):
        if len(lines) < 2 or not lines[1].startswith("+++ "):
            raise ValueError("'--- ' header without '+++ '")
        i = 2
    hunks = []
    while i < len(lines):
        m = _HEADER.fullmatch(lines[i])
        if not m:
            raise ValueError(f"expected a hunk header: {lines[i]!r}")
        if hunks and (hunks[-1]["old_eof"] or hunks[-1]["new_eof"]):
            raise ValueError("a hunk with a no-newline marker must be the last")
        a = int(m.group(1))
        b = 1 if m.group(2) is None else int(m.group(2))
        d = 1 if m.group(4) is None else int(m.group(4))
        if (a == 0 and b > 0) or (b == 0 and d == 0):
            raise ValueError("bad hunk header")
        i += 1
        body, ro, rn, old_eof, new_eof, last = [], b, d, False, False, None
        while ro or rn or (i < len(lines) and lines[i].startswith("\\")):
            if i >= len(lines):
                raise ValueError("hunk body is too short")
            line = lines[i]
            i += 1
            kind, text = (line[:1], line[1:]) if line else (" ", "")
            if kind == "\\":
                if last is None:
                    raise ValueError("misplaced no-newline marker")
                old_eof |= last in " -"
                new_eof |= last in " +"
                last = None
                continue
            if kind not in " -+":
                raise ValueError(f"bad hunk line {line!r}")
            if kind in " -" and (ro == 0 or old_eof) or kind in " +" and (rn == 0 or new_eof):
                raise ValueError("hunk body does not match its counts")
            ro -= kind in " -"
            rn -= kind in " +"
            body.append((kind, text))
            last = kind
        p = a - 1 if b > 0 else a
        if hunks and p < hunks[-1]["p"] + hunks[-1]["b"]:
            raise ValueError("hunks overlap or are out of order")
        hunks.append({"p": p, "b": b, "body": body, "old_eof": old_eof, "new_eof": new_eof,
                      "old": [t for k, t in body if k != "+"]})
    if not hunks:
        raise ValueError("no hunks")
    return hunks


def apply_patch(original, diff):
    if not isinstance(original, str) or not isinstance(diff, str):
        raise ValueError("original and diff must be str")
    hunks = _parse(diff)
    src = _split(original)
    n = len(src)
    newline = next((t for _, t in src if t), "\n")
    open_end = n > 0 and src[-1][1] == ""

    def matches(h, q):
        if any(src[q + k][0] != t for k, t in enumerate(h["old"])):
            return False
        at_end = q + h["b"] == n
        if h["old_eof"] and not (at_end and open_end):
            return False
        if not h["old_eof"] and at_end and open_end:
            return False
        return at_end or not h["new_eof"]

    out, lo = [], 0
    for h in hunks:
        b, p, hi = h["b"], h["p"], n - h["b"]
        q, step = None, max(0, p - hi, lo - p)  # skip steps where both candidates are out of range
        while p + step <= hi or p - step >= lo:
            for cand in ((p,) if step == 0 else (p + step, p - step)):
                if lo <= cand <= hi and matches(h, cand):
                    q = cand
                    break
            if q is not None:
                break
            step += 1
        if q is None:
            raise ValueError("hunk does not apply")
        out.extend(t + e for t, e in src[lo:q])
        k = q
        adds = [j for j, (kind, _) in enumerate(h["body"]) if kind != "-"]
        for j, (kind, text) in enumerate(h["body"]):
            if kind == " ":
                out.append(src[k][0] + src[k][1])
            elif kind == "+":
                out.append(text + ("" if h["new_eof"] and j == adds[-1] else newline))
            k += kind != "+"
        lo = q + b
    out.extend(t + e for t, e in src[lo:])
    return "".join(out)
