"""Reference strict JSON parser (RFC 8259), hand written."""

_WS = " \t\n\r"
_ESC = {'"': '"', "\\": "\\", "/": "/", "b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t"}
_DIGITS = "0123456789"
_HEX = "0123456789abcdefABCDEF"
_MAX_DEPTH = 200


def parse_json(text):
    if not isinstance(text, str):
        raise ValueError("text must be a str")
    n = len(text)

    def fail(msg, i):
        raise ValueError("%s at offset %d" % (msg, i))

    def ws(i):
        while i < n and text[i] in _WS:
            i += 1
        return i

    def hex4(i):
        s = text[i:i + 4]
        if len(s) != 4 or any(c not in _HEX for c in s):
            fail("bad \\u escape", i)
        return int(s, 16)

    def string(i):
        i += 1
        out = []
        while True:
            if i >= n:
                fail("unterminated string", i)
            c = text[i]
            if c == '"':
                return "".join(out), i + 1
            if c == "\\":
                i += 1
                if i >= n:
                    fail("unterminated string", i)
                e = text[i]
                if e in _ESC:
                    out.append(_ESC[e])
                    i += 1
                elif e == "u":
                    cp = hex4(i + 1)
                    i += 5
                    if 0xD800 <= cp < 0xDC00:
                        if text[i:i + 2] != "\\u":
                            fail("lone high surrogate", i)
                        lo = hex4(i + 2)
                        if not 0xDC00 <= lo < 0xE000:
                            fail("lone high surrogate", i)
                        cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00)
                        i += 6
                    elif 0xDC00 <= cp < 0xE000:
                        fail("lone low surrogate", i)
                    out.append(chr(cp))
                else:
                    fail("bad escape", i)
            elif c < " ":
                fail("control character in string", i)
            else:
                out.append(c)
                i += 1

    def number(i):
        j = i
        if text[j] == "-":
            j += 1
        if j < n and text[j] == "0":
            j += 1
        elif j < n and text[j] in "123456789":
            while j < n and text[j] in _DIGITS:
                j += 1
        else:
            fail("bad number", i)
        is_float = False
        if j < n and text[j] == ".":
            j += 1
            if not (j < n and text[j] in _DIGITS):
                fail("bad fraction", j)
            while j < n and text[j] in _DIGITS:
                j += 1
            is_float = True
        if j < n and text[j] in "eE":
            j += 1
            if j < n and text[j] in "+-":
                j += 1
            if not (j < n and text[j] in _DIGITS):
                fail("bad exponent", j)
            while j < n and text[j] in _DIGITS:
                j += 1
            is_float = True
        tok = text[i:j]
        return (float(tok) if is_float else int(tok)), j

    def value(i, depth):
        i = ws(i)
        if i >= n:
            fail("unexpected end of input", i)
        c = text[i]
        if c == '"':
            return string(i)
        if c == "[":
            return array(i, depth + 1)
        if c == "{":
            return obj(i, depth + 1)
        if c == "-" or c in _DIGITS:
            return number(i)
        for word, val in (("true", True), ("false", False), ("null", None)):
            if text.startswith(word, i):
                return val, i + len(word)
        fail("unexpected character", i)

    def array(i, depth):
        if depth > _MAX_DEPTH:
            fail("nesting too deep", i)
        result = []
        i = ws(i + 1)
        if i < n and text[i] == "]":
            return result, i + 1
        while True:
            v, i = value(i, depth)
            result.append(v)
            i = ws(i)
            if i >= n:
                fail("unterminated array", i)
            if text[i] == ",":
                i += 1
            elif text[i] == "]":
                return result, i + 1
            else:
                fail("expected , or ]", i)

    def obj(i, depth):
        if depth > _MAX_DEPTH:
            fail("nesting too deep", i)
        result = {}
        i = ws(i + 1)
        if i < n and text[i] == "}":
            return result, i + 1
        while True:
            i = ws(i)
            if i >= n or text[i] != '"':
                fail("expected string key", i)
            k, i = string(i)
            i = ws(i)
            if i >= n or text[i] != ":":
                fail("expected :", i)
            v, i = value(i + 1, depth)
            result[k] = v
            i = ws(i)
            if i >= n:
                fail("unterminated object", i)
            if text[i] == ",":
                i += 1
            elif text[i] == "}":
                return result, i + 1
            else:
                fail("expected , or }", i)

    v, i = value(0, 0)
    i = ws(i)
    if i != n:
        fail("trailing data", i)
    return v
