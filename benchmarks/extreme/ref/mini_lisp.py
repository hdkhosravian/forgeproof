"""mini_lisp: an interpreter for a small Scheme-like Lisp.

    run(src: str) -> str
    class LispError(Exception)

`src` must be a `str`; anything else raises TypeError.  Every error in the
program (reading or evaluating) raises LispError whose str() is EXACTLY one
of the messages listed in 7; no other exception type may escape (no
ZeroDivisionError, RecursionError, KeyError, ...).  On an error nothing is
returned (output produced so far is discarded).

1. Reader
---------
The WHOLE source is read first; only then are the expressions evaluated
in order.  So a read error anywhere wins over any evaluation error.
  * Whitespace: space, tab, "\\n", "\\r".  ";" starts a comment to end of line.
  * Delimiters: "(" ")" "'" '"' ";" and whitespace end an atom.
  * "'d" reads as the list (quote d).
  * Strings: '"' ... '"' with escapes \\n \\t \\\\ \\" only; any other
    character after "\\" -> "bad escape".  A string may span lines.
  * Atoms: matching  [+-]?[0-9]+  -> integer;  [+-]?[0-9]+/[0-9]+  -> exact
    rational (sign on the numerator, reduced; "4/2" is the integer 2,
    "x/0" -> "division by zero");  "#t" / "#f" -> booleans;  every other
    atom is a symbol (case-sensitive).  So "1.5", "1/-2", "-", "+", "...",
    "1+" are symbols.
  * Lists: "(" datum* ")"; a lone "." atom inside a list makes a dotted
    list: "(a b . c)".  "." must be preceded by at least one datum and
    followed by exactly one datum and then ")"; otherwise "bad syntax".
    A "." outside a list, or a "'" directly followed by "." or ")", is
    "bad syntax".
  * A ")" with no open list -> "unexpected )"; end of input inside a list,
    a string, or right after "'" -> "unexpected end of input".

2. Values
---------
Numbers are exact: integers (arbitrary size) and rationals; an arithmetic
result whose denominator is 1 IS an integer.  Booleans #t/#f are NOT
numbers.  Also: strings, symbols, the empty list (), pairs, procedures,
and the unspecified value.  ONLY #f is false; 0, (), "" are true.

3. Evaluation
-------------
Numbers, strings, booleans and () evaluate to themselves.  A symbol
evaluates to its binding in the innermost enclosing scope (lexical
scope; closures capture their defining environment).  A list whose first
element is one of the special-form names below is that form (these names
are always recognised, whatever is bound); any other list is a call:
evaluate the operator, then the operands LEFT TO RIGHT, then apply.  An
improper list as code -> "bad syntax".

Special forms ("body" = one or more expressions, evaluated in order,
value of the last; an empty body is "bad syntax"):
  (quote d)                        d, unevaluated.
  (if c then)  (if c then else)    one-armed if with false c -> unspecified.
  (define name expr)               binds in the CURRENT scope (top level or
  (define (name . params) body)    the innermost lambda/let frame);
                                   redefining is allowed; -> unspecified.
  (lambda params body)             params: (a b), (a b . rest), or a bare
                                   symbol (all arguments as a list).  Too
                                   few/many arguments -> "arity mismatch".
  (let ((v e) ...) body)           e's evaluated in the OUTER scope.
  (let name ((v e) ...) body)      named let: name is bound, in a scope
                                   visible only to body, to a procedure
                                   with params v... and the given body;
                                   it is then called with the e values.
  (let* ((v e) ...) body)          sequential.
  (letrec ((v e) ...) body)        all v created first, unassigned; then
                                   each e is evaluated in the new scope and
                                   assigned, in order.  Reading a variable
                                   that is still unassigned ->
                                   "unassigned variable: v".
  (cond clause ...)                clauses tried in order:
                                   (test body) -> body;  (test) -> value of
                                   test;  (test => f) -> f called with the
                                   test value;  (else body) -> body.
                                   No clause chosen -> unspecified.
  (begin e ...)                    value of last; (begin) -> unspecified.
  (set! name expr)                 assigns the innermost existing binding;
                                   none -> "unbound symbol: name";
                                   -> unspecified.
  (and e ...)  (or e ...)          short-circuit; return the deciding value
                                   itself: (and) -> #t, (or) -> #f,
                                   (and 1 2) -> 2, (or #f 3) -> 3.
Wrong shapes of these forms (missing parts, a non-symbol where a name is
needed, extra parts in quote/if/set!/define) -> "bad syntax".

Proper tail calls: a call in tail position (last body expression; if
branches; cond clause bodies, the call made by "=>"; last of begin/and/
or; let/let*/letrec/named-let bodies; and the call made by `apply`)
must not grow the Python stack: loops of 100000 or more iterations
written as tail recursion -- including mutual recursion and recursion
through apply or "=>" -- must work.  Non-tail recursion at least 2000
deep (e.g. a recursive sum over 2000 numbers) must also work.

4. Builtins (all are procedures, first-class values)
----------------------------------------------------
  + *        any number of numbers; (+) -> 0, (*) -> 1.
  - /        one or more; (- x) negates, (/ x) is 1/x, else left to right.
             Exact: (/ 1 3) -> 1/3, (/ 6 3) -> 2.  Dividing by 0 ->
             "division by zero".
  = < >      two or more numbers, chained: (< 1 2 3) -> #t.
  cons car cdr list null? pair?
  eq?        #t for: the same pair object; equal numbers; equal strings;
             the same symbol; both (); the same boolean; the same procedure.
             (eq? (list 1) (list 1)) -> #f; (eq? 1 #t) -> #f.
  equal?     like eq? but pairs are compared structurally.
  apply      (apply f a ... lst), two or more arguments: f called with
             a ... and the elements of lst; lst must be a proper list ->
             otherwise "not a list".
  display    (display x): writes x in display form; -> unspecified.
  write      (write x): writes x in written form; -> unspecified.
  newline    (newline): writes "\\n"; -> unspecified.
Wrong argument count -> "arity mismatch" (checked before argument types).
A non-number where a number is needed -> "not a number"; car/cdr of a
non-pair -> "not a pair".

5. Printing
-----------
Written form: integers in decimal ("-5"); rationals "n/d" ("-1/2");
#t #f; symbols by name; () ; lists "(1 2 3)"; improper lists
"(1 2 . 3)" and "(1 . 2)"; (quote x) is printed as "(quote x)", never
"'x"; strings in double quotes with "\\\\", '"', newline and tab escaped
as \\\\ \\" \\n \\t; every procedure as "#<procedure>"; the unspecified
value as "#<unspecified>".  Display form is the same except that strings
(also inside lists) are output raw, without quotes or escapes.
Printing and equal? must handle lists 100000 elements long.

6. Result of run
----------------
The text written by display/write/newline, in order.  Then, if there is
at least one expression and the value of the LAST one is not the
unspecified value: if the text so far is non-empty and does not end with
"\\n", a "\\n" is added; then the written form of that value and "\\n".
    run("(+ 1 2)") -> "3\\n"            run('(display "hi")') -> "hi"
    run('(display "hi") 5') -> "hi\\n5\\n"   run("(define x 1)") -> ""
    run("'(a . (b))") -> "(a b)\\n"     run('"a\\\\nb"') -> '"a\\\\nb"\\n'

7. Error messages (exact)
-------------------------
  "unbound symbol: NAME"     "unassigned variable: NAME"
  "arity mismatch"           "not a procedure"
  "not a number"             "not a pair"            "not a list"
  "division by zero"         "bad syntax"            "bad escape"
  "unexpected )"             "unexpected end of input"
  "recursion too deep"       (only for non-tail recursion deeper than
                              the implementation supports; at least 2000)
"""

import re
import sys
from fractions import Fraction


class LispError(Exception):
    pass


class Symbol:
    __slots__ = ("name",)
    table = {}

    def __init__(self, name):
        self.name = name


def sym(name):
    s = Symbol.table.get(name)
    if s is None:
        s = Symbol.table[name] = Symbol(name)
    return s


class Nil:
    pass


NIL = Nil()


class Unspec:
    pass


UNSPEC = Unspec()
UNASSIGNED = object()


class Pair:
    __slots__ = ("car", "cdr")

    def __init__(self, car, cdr):
        self.car, self.cdr = car, cdr


class Builtin:
    def __init__(self, fn, lo, hi):
        self.fn, self.lo, self.hi = fn, lo, hi


class Closure:
    def __init__(self, params, rest, body, env):
        self.params, self.rest, self.body, self.env = params, rest, body, env


class Env:
    __slots__ = ("vars", "outer")

    def __init__(self, vars, outer):
        self.vars, self.outer = vars, outer

    def find(self, s):
        e = self
        while e is not None:
            if s in e.vars:
                return e
            e = e.outer
        return None


# ---------------------------------------------------------------- reader

INT = re.compile(r"[+-]?[0-9]+\Z")
RAT = re.compile(r"([+-]?[0-9]+)/([0-9]+)\Z")
DELIM = set(" \t\n\r()'\";")
DOT = object()


def norm(q):
    return q.numerator if q.denominator == 1 else q


def read_all(src):
    i, n = 0, len(src)
    out = []

    def atom(tok):
        if INT.match(tok):
            return int(tok)
        m = RAT.match(tok)
        if m:
            if int(m.group(2)) == 0:
                raise LispError("division by zero")
            return norm(Fraction(int(m.group(1)), int(m.group(2))))
        if tok == "#t":
            return True
        if tok == "#f":
            return False
        if tok == ".":
            return DOT
        return sym(tok)

    # iterative reader: one item list per open "(", and per level the
    # number of "'" still waiting for their datum
    frames = []
    pending_quotes = [0]

    def emit(d):
        if d is DOT:
            if not frames or pending_quotes[-1]:
                raise LispError("bad syntax")
            frames[-1].append(DOT)
            return
        while pending_quotes[-1]:
            pending_quotes[-1] -= 1
            d = Pair(sym("quote"), Pair(d, NIL))
        (frames[-1] if frames else out).append(d)

    while i < n:
        c = src[i]
        if c in " \t\n\r":
            i += 1
        elif c == ";":
            while i < n and src[i] != "\n":
                i += 1
        elif c == "(":
            frames.append([])
            pending_quotes.append(0)
            i += 1
        elif c == ")":
            if not frames:
                raise LispError("unexpected )")
            if pending_quotes[-1]:
                raise LispError("bad syntax")
            items = frames.pop()
            pending_quotes.pop()
            i += 1
            tail = NIL
            if DOT in items:
                k = items.index(DOT)
                if k == 0 or k != len(items) - 2 or DOT in items[k + 1:]:
                    raise LispError("bad syntax")
                tail = items[-1]
                items = items[:k]
            for x in reversed(items):
                tail = Pair(x, tail)
            emit(tail)
        elif c == "'":
            pending_quotes[-1] += 1
            i += 1
        elif c == '"':
            i += 1
            buf = []
            while True:
                if i >= n:
                    raise LispError("unexpected end of input")
                c = src[i]
                if c == '"':
                    i += 1
                    break
                if c == "\\":
                    if i + 1 >= n:
                        raise LispError("unexpected end of input")
                    e = src[i + 1]
                    if e == "n":
                        buf.append("\n")
                    elif e == "t":
                        buf.append("\t")
                    elif e in '\\"':
                        buf.append(e)
                    else:
                        raise LispError("bad escape")
                    i += 2
                else:
                    buf.append(c)
                    i += 1
            emit("".join(buf))
        else:
            j = i
            while j < n and src[j] not in DELIM:
                j += 1
            emit(atom(src[i:j]))
            i = j
    if frames or pending_quotes[-1]:
        raise LispError("unexpected end of input")
    return out


# ---------------------------------------------------------------- printing

def to_str(x, display):
    out = []

    def p(x):
        if x is True:
            out.append("#t")
        elif x is False:
            out.append("#f")
        elif isinstance(x, int):
            out.append(str(x))
        elif isinstance(x, Fraction):
            out.append("%d/%d" % (x.numerator, x.denominator))
        elif isinstance(x, str):
            if display:
                out.append(x)
            else:
                out.append('"' + x.replace("\\", "\\\\").replace('"', '\\"')
                           .replace("\n", "\\n").replace("\t", "\\t") + '"')
        elif isinstance(x, Symbol):
            out.append(x.name)
        elif x is NIL:
            out.append("()")
        elif isinstance(x, Pair):
            out.append("(")
            p(x.car)
            x = x.cdr
            while isinstance(x, Pair):
                out.append(" ")
                p(x.car)
                x = x.cdr
            if x is not NIL:
                out.append(" . ")
                p(x)
            out.append(")")
        elif isinstance(x, (Builtin, Closure)):
            out.append("#<procedure>")
        else:
            out.append("#<unspecified>")

    p(x)
    return "".join(out)


# ---------------------------------------------------------------- builtins

def isnum(x):
    return (isinstance(x, (int, Fraction))) and not isinstance(x, bool)


def nums(args):
    for a in args:
        if not isnum(a):
            raise LispError("not a number")
    return args


def b_add(a):
    return norm(Fraction(sum(nums(a))))


def b_mul(a):
    r = 1
    for x in nums(a):
        r *= x
    return norm(Fraction(r))


def b_sub(a):
    nums(a)
    if len(a) == 1:
        return -a[0]
    r = a[0]
    for x in a[1:]:
        r -= x
    return norm(Fraction(r))


def b_div(a):
    nums(a)
    if len(a) == 1:
        a = [1] + a
    r = Fraction(a[0])
    for x in a[1:]:
        if x == 0:
            raise LispError("division by zero")
        r /= x
    return norm(r)


def chain(op):
    def f(a):
        nums(a)
        return all(op(a[k], a[k + 1]) for k in range(len(a) - 1))
    return f


def b_car(a):
    if not isinstance(a[0], Pair):
        raise LispError("not a pair")
    return a[0].car


def b_cdr(a):
    if not isinstance(a[0], Pair):
        raise LispError("not a pair")
    return a[0].cdr


def b_list(a):
    r = NIL
    for x in reversed(a):
        r = Pair(x, r)
    return r


def eqv(x, y):
    if isinstance(x, bool) or isinstance(y, bool):
        return x is y
    if isnum(x) and isnum(y):
        return x == y
    if isinstance(x, str) and isinstance(y, str):
        return x == y
    return x is y


def equal(x, y):
    stack = [(x, y)]
    while stack:
        x, y = stack.pop()
        while isinstance(x, Pair) and isinstance(y, Pair):
            stack.append((x.car, y.car))
            x, y = x.cdr, y.cdr
        if isinstance(x, Pair) or isinstance(y, Pair):
            return False
        if not eqv(x, y):
            return False
    return True


def list_to_py(x):
    out = []
    while isinstance(x, Pair):
        out.append(x.car)
        x = x.cdr
    if x is not NIL:
        raise LispError("not a list")
    return out


APPLY = Builtin(None, 2, None)


def make_globals(output):
    def disp(a):
        output.append(to_str(a[0], True))
        return UNSPEC

    def wr(a):
        output.append(to_str(a[0], False))
        return UNSPEC

    def nl(a):
        output.append("\n")
        return UNSPEC

    g = {
        "+": Builtin(b_add, 0, None), "*": Builtin(b_mul, 0, None),
        "-": Builtin(b_sub, 1, None), "/": Builtin(b_div, 1, None),
        "=": Builtin(chain(lambda x, y: x == y), 2, None),
        "<": Builtin(chain(lambda x, y: x < y), 2, None),
        ">": Builtin(chain(lambda x, y: x > y), 2, None),
        "cons": Builtin(lambda a: Pair(a[0], a[1]), 2, 2),
        "car": Builtin(b_car, 1, 1), "cdr": Builtin(b_cdr, 1, 1),
        "list": Builtin(b_list, 0, None),
        "null?": Builtin(lambda a: a[0] is NIL, 1, 1),
        "pair?": Builtin(lambda a: isinstance(a[0], Pair), 1, 1),
        "eq?": Builtin(lambda a: eqv(a[0], a[1]), 2, 2),
        "equal?": Builtin(lambda a: equal(a[0], a[1]), 2, 2),
        "apply": APPLY,
        "display": Builtin(disp, 1, 1), "write": Builtin(wr, 1, 1),
        "newline": Builtin(nl, 0, 0),
    }
    return Env({sym(k): v for k, v in g.items()}, None)


# ---------------------------------------------------------------- evaluator

def bad():
    raise LispError("bad syntax")


def to_list(x):
    out = []
    while isinstance(x, Pair):
        out.append(x.car)
        x = x.cdr
    if x is not NIL:
        bad()
    return out


def parse_params(p):
    names = []
    while isinstance(p, Pair):
        if not isinstance(p.car, Symbol):
            bad()
        names.append(p.car)
        p = p.cdr
    if p is NIL:
        return names, None
    if isinstance(p, Symbol):
        return names, p
    bad()


def make_lambda(params, body, env):
    if not body:
        bad()
    names, rest = parse_params(params)
    return Closure(names, rest, body, env)


def bindings(b):
    out = []
    for item in to_list(b):
        parts = to_list(item)
        if len(parts) != 2 or not isinstance(parts[0], Symbol):
            bad()
        out.append(parts)
    return out


def call(f, args):
    """Return ('v', value) or ('t', expr, env) for a tail call."""
    while True:
        if f is APPLY:
            if len(args) < 2:
                raise LispError("arity mismatch")
            f, args = args[0], args[1:-1] + list_to_py(args[-1])
            continue
        if isinstance(f, Builtin):
            if len(args) < f.lo or (f.hi is not None and len(args) > f.hi):
                raise LispError("arity mismatch")
            return ("v", f.fn(args))
        if isinstance(f, Closure):
            np = len(f.params)
            if len(args) < np or (f.rest is None and len(args) > np):
                raise LispError("arity mismatch")
            vars = dict(zip(f.params, args))
            if f.rest is not None:
                vars[f.rest] = b_list(args[np:])
            env = Env(vars, f.env)
            for e in f.body[:-1]:
                evaluate(e, env)
            return ("t", f.body[-1], env)
        raise LispError("not a procedure")


SPECIAL = {"quote", "if", "define", "lambda", "let", "let*", "letrec", "cond",
           "begin", "set!", "and", "or"}


def evaluate(x, env):
    while True:
        if isinstance(x, Symbol):
            e = env.find(x)
            if e is None:
                raise LispError("unbound symbol: " + x.name)
            v = e.vars[x]
            if v is UNASSIGNED:
                raise LispError("unassigned variable: " + x.name)
            return v
        if not isinstance(x, Pair):
            return x
        form = to_list(x)
        head = form[0]
        if isinstance(head, Symbol) and head.name in SPECIAL:
            k = head.name
            args = form[1:]
            if k == "quote":
                if len(args) != 1:
                    bad()
                return args[0]
            if k == "if":
                if len(args) not in (2, 3):
                    bad()
                if evaluate(args[0], env) is not False:
                    x = args[1]
                elif len(args) == 3:
                    x = args[2]
                else:
                    return UNSPEC
                continue
            if k == "define":
                if not args:
                    bad()
                target = args[0]
                if isinstance(target, Symbol):
                    if len(args) != 2:
                        bad()
                    env.vars[target] = evaluate(args[1], env)
                elif isinstance(target, Pair) and isinstance(target.car, Symbol):
                    env.vars[target.car] = make_lambda(target.cdr, args[1:], env)
                else:
                    bad()
                return UNSPEC
            if k == "lambda":
                if not args:
                    bad()
                return make_lambda(args[0], args[1:], env)
            if k == "let" and args and isinstance(args[0], Symbol):
                if len(args) < 3:
                    bad()
                bs = bindings(args[1])
                vals = [evaluate(e, env) for _, e in bs]
                loop_env = Env({}, env)
                proc = make_lambda(b_list([v for v, _ in bs]), args[2:], loop_env)
                loop_env.vars[args[0]] = proc
                r = call(proc, vals)
                x, env = r[1], r[2]
                continue
            if k in ("let", "let*", "letrec"):
                if len(args) < 2:
                    bad()
                bs = bindings(args[0])
                body = args[1:]
                if k == "let":
                    env = Env({v: evaluate(e, env) for v, e in bs}, env)
                elif k == "let*":
                    for v, e in bs:
                        env = Env({v: evaluate(e, env)}, env)
                    env = Env({}, env)
                else:
                    env = Env({v: UNASSIGNED for v, _ in bs}, env)
                    for v, e in bs:
                        env.vars[v] = evaluate(e, env)
                for e in body[:-1]:
                    evaluate(e, env)
                x = body[-1]
                continue
            if k == "cond":
                chosen = False
                for clause in args:
                    parts = to_list(clause)
                    if not parts:
                        bad()
                    if isinstance(parts[0], Symbol) and parts[0].name == "else":
                        if len(parts) < 2:
                            bad()
                        body = parts[1:]
                    else:
                        t = evaluate(parts[0], env)
                        if t is False:
                            continue
                        if len(parts) == 1:
                            return t
                        if isinstance(parts[1], Symbol) and parts[1].name == "=>":
                            if len(parts) != 3:
                                bad()
                            f = evaluate(parts[2], env)
                            r = call(f, [t])
                            if r[0] == "v":
                                return r[1]
                            x, env = r[1], r[2]
                            chosen = True
                            break
                        body = parts[1:]
                    for e in body[:-1]:
                        evaluate(e, env)
                    x = body[-1]
                    chosen = True
                    break
                if not chosen:
                    return UNSPEC
                continue
            if k == "begin":
                if not args:
                    return UNSPEC
                for e in args[:-1]:
                    evaluate(e, env)
                x = args[-1]
                continue
            if k == "set!":
                if len(args) != 2 or not isinstance(args[0], Symbol):
                    bad()
                e = env.find(args[0])
                if e is None:
                    raise LispError("unbound symbol: " + args[0].name)
                v = evaluate(args[1], env)
                e.vars[args[0]] = v
                return UNSPEC
            if k in ("and", "or"):
                if not args:
                    return k == "and"
                for e in args[:-1]:
                    v = evaluate(e, env)
                    if (v is False) == (k == "and"):
                        return v
                x = args[-1]
                continue
        f = evaluate(head, env)
        vals = [evaluate(a, env) for a in form[1:]]
        r = call(f, vals)
        if r[0] == "v":
            return r[1]
        x, env = r[1], r[2]


def run(src: str) -> str:
    if not isinstance(src, str):
        raise TypeError("run() argument must be str")
    exprs = read_all(src)
    output = []
    env = make_globals(output)
    old = sys.getrecursionlimit()
    sys.setrecursionlimit(max(old, 20000))
    try:
        value = UNSPEC
        for e in exprs:
            value = evaluate(e, env)
    except RecursionError:
        raise LispError("recursion too deep") from None
    finally:
        sys.setrecursionlimit(old)
    text = "".join(output)
    if exprs and value is not UNSPEC:
        if text and not text.endswith("\n"):
            text += "\n"
        text += to_str(value, False) + "\n"
    return text
