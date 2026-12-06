"""calc: arithmetic expression evaluator (recursive descent, no code execution)."""
import math

_WS = " \t\r\n"
_DIGITS = "0123456789"
_NAME_START = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_"
_FUNCS = ("min", "max", "abs")


def _tokenize(text):
    toks, i, n = [], 0, len(text)
    while i < n:
        c = text[i]
        if c in _WS:
            i += 1
        elif c in _DIGITS:
            j = i
            while j < n and text[j] in _DIGITS:
                j += 1
            if j + 1 < n and text[j] == "." and text[j + 1] in _DIGITS:
                j += 1
                while j < n and text[j] in _DIGITS:
                    j += 1
                toks.append(("num", float(text[i:j])))
            else:
                toks.append(("num", int(text[i:j])))
            i = j
        elif c in _NAME_START:
            j = i
            while j < n and (text[j] in _NAME_START or text[j] in _DIGITS):
                j += 1
            toks.append(("name", text[i:j]))
            i = j
        elif text.startswith("//", i):
            toks.append(("op", "//"))
            i += 2
        elif c in "+-*/%^(),":
            toks.append(("op", c))
            i += 1
        else:
            raise ValueError("bad character %r" % c)
    return toks


def _check(v):
    if isinstance(v, complex) or (isinstance(v, float) and not math.isfinite(v)):
        raise ValueError("result is not a finite real number")
    return v


def _binop(op, a, b):
    try:
        if op == "+":
            r = a + b
        elif op == "-":
            r = a - b
        elif op == "*":
            r = a * b
        elif op == "^":
            r = a ** b
        elif b == 0:
            raise ValueError("division by zero")
        elif op == "/":
            r = a / b
        elif op == "//":
            r = a // b
        else:
            r = a % b
    except (ZeroDivisionError, OverflowError) as e:
        raise ValueError(str(e))
    return _check(r)


class _Parser:
    def __init__(self, toks):
        self.t, self.i = toks, 0

    def peek(self):
        return self.t[self.i] if self.i < len(self.t) else (None, None)

    def take(self, op):
        if self.peek() != ("op", op):
            raise ValueError("expected %r" % op)
        self.i += 1

    def expr(self):
        v = self.term()
        while self.peek() in (("op", "+"), ("op", "-")):
            op = self.t[self.i][1]
            self.i += 1
            v = _binop(op, v, self.term())
        return v

    def term(self):
        v = self.unary()
        while self.peek() in (("op", "*"), ("op", "/"), ("op", "//"), ("op", "%")):
            op = self.t[self.i][1]
            self.i += 1
            v = _binop(op, v, self.unary())
        return v

    def unary(self):
        if self.peek() in (("op", "-"), ("op", "+")):
            op = self.t[self.i][1]
            self.i += 1
            v = self.unary()
            return -v if op == "-" else v
        return self.power()

    def power(self):
        base = self.atom()
        if self.peek() == ("op", "^"):
            self.i += 1
            return _binop("^", base, self.unary())
        return base

    def atom(self):
        kind, val = self.peek()
        if kind == "num":
            self.i += 1
            return val
        if kind == "name":
            self.i += 1
            if val not in _FUNCS:
                raise ValueError("unknown name %r" % val)
            self.take("(")
            args = [self.expr()]
            while self.peek() == ("op", ","):
                self.i += 1
                args.append(self.expr())
            self.take(")")
            if val == "abs":
                if len(args) != 1:
                    raise ValueError("abs takes one argument")
                return abs(args[0])
            return min(args) if val == "min" else max(args)
        if (kind, val) == ("op", "("):
            self.i += 1
            v = self.expr()
            self.take(")")
            return v
        raise ValueError("syntax error")


def evaluate(text):
    p = _Parser(_tokenize(text))
    v = p.expr()
    if p.i != len(p.t):
        raise ValueError("unexpected trailing input")
    return v
