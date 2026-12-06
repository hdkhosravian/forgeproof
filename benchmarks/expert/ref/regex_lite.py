"""Reference for regex_lite: parser to a small program, run by a Pike VM (threads in priority order, deduplicated
per position on (pc, empty-iteration flags)), so time is O(len(pattern) * len(text))."""

_PUNCT = set("\\.[](){}*+?|^$-")
_DIGIT = [("0", "9")]
_WORD = [("0", "9"), ("A", "Z"), ("a", "z"), ("_", "_")]
_SPACE = [(" ", " "), ("\t", "\r")]  # \t \n \v \f \r are contiguous
_CLASS_ESC = {"d": _DIGIT, "w": _WORD, "s": _SPACE}


class _Parser:
    def __init__(self, p):
        self.p, self.i, self.ngroups, self.nloops = p, 0, 0, 0

    def peek(self):
        return self.p[self.i] if self.i < len(self.p) else None

    def alt(self):
        branches = [self.seq()]
        while self.peek() == "|":
            self.i += 1
            branches.append(self.seq())
        return ("alt", branches) if len(branches) > 1 else branches[0]

    def seq(self):
        items = []
        while self.peek() not in (None, "|", ")"):
            atom = self.atom()
            c = self.peek()
            if c in ("*", "+", "?"):
                if atom[0] in ("bol", "eol"):
                    raise ValueError("quantifier after anchor")
                self.i += 1
                lazy = self.peek() == "?"
                self.i += lazy
                if self.peek() in ("*", "+", "?"):
                    raise ValueError("dangling quantifier")
                loop = None
                if atom[0] == "group" and c != "?":
                    loop = self.nloops
                    self.nloops += 1
                atom = ("rep", c, not lazy, atom, loop)
            items.append(atom)
        return ("seq", items)

    def atom(self):
        c = self.p[self.i]
        self.i += 1
        if c in "*+?":
            raise ValueError("nothing to repeat")
        if c in "]{}":
            raise ValueError(f"unescaped {c!r}")
        if c == "(":
            self.ngroups += 1
            k = self.ngroups
            inner = self.alt()
            if self.peek() != ")":
                raise ValueError("missing )")
            self.i += 1
            return ("group", k, inner)
        if c == ".":
            return ("set", True, [("\n", "\n")])
        if c == "^":
            return ("bol",)
        if c == "$":
            return ("eol",)
        if c == "[":
            return self.cls()
        if c == "\\":
            e = self.escape()
            return ("set", False, e) if isinstance(e, list) else ("set", False, [(e, e)])
        return ("set", False, [(c, c)])

    def escape(self):
        if self.i >= len(self.p):
            raise ValueError("trailing backslash")
        c = self.p[self.i]
        self.i += 1
        if c in _CLASS_ESC:
            return _CLASS_ESC[c]
        if c in _PUNCT:
            return c
        raise ValueError(f"unknown escape \\{c}")

    def cls(self):
        neg = self.peek() == "^"
        self.i += neg
        first, ranges = True, []
        while True:
            c = self.peek()
            if c is None:
                raise ValueError("unterminated class")
            if c == "]":
                if first:
                    raise ValueError("empty class")
                self.i += 1
                return ("set", neg, ranges)
            if c == "[":
                raise ValueError("unescaped [ in class")
            lo = self.item(first)
            first = False
            if self.peek() == "-" and self.i + 1 < len(self.p) and self.p[self.i + 1] != "]":
                self.i += 1
                hi = self.item(False)
                if isinstance(lo, list) or isinstance(hi, list):
                    raise ValueError("class escape in range")
                if lo > hi:
                    raise ValueError("bad range")
                ranges.append((lo, hi))
            else:
                ranges.extend(lo if isinstance(lo, list) else [(lo, lo)])

    def item(self, first):
        c = self.p[self.i]
        self.i += 1
        if c == "\\":
            return self.escape()
        if c == "[":
            raise ValueError("unescaped [ in class")
        if c == "-" and not first and self.peek() != "]":
            raise ValueError("misplaced -")
        return c


def _compile(node, prog):
    kind = node[0]
    if kind == "seq":
        for item in node[1]:
            _compile(item, prog)
    elif kind == "alt":
        jumps = []
        for n, branch in enumerate(node[1]):
            if n < len(node[1]) - 1:
                split = len(prog)
                prog.append(None)
                _compile(branch, prog)
                jumps.append(len(prog))
                prog.append(None)
                prog[split] = ("split", split + 1, len(prog))
            else:
                _compile(branch, prog)
        for j in jumps:
            prog[j] = ("jmp", len(prog))
    elif kind == "group":
        prog.append(("save", 2 * node[1]))
        _compile(node[2], prog)
        prog.append(("save", 2 * node[1] + 1))
    elif kind in ("bol", "eol"):
        prog.append((kind,))
    elif kind == "set":
        prog.append(("set", node[1], tuple(node[2])))
    else:
        _, op, greedy, body, loop = node
        if op == "?":
            split = len(prog)
            prog.append(None)
            _compile(body, prog)
            prog[split] = ("split", split + 1, len(prog)) if greedy else ("split", len(prog), split + 1)
        elif loop is None:  # one-character body: an ordinary NFA loop
            start = len(prog)
            if op == "*":
                prog.append(None)
                _compile(body, prog)
                prog.append(("jmp", start))
                prog[start] = ("split", start + 1, len(prog)) if greedy else ("split", len(prog), start + 1)
            else:
                _compile(body, prog)
                prog.append(("split", start, len(prog) + 1) if greedy else ("split", len(prog) + 1, start))
        else:  # group body: sre's REPEAT/UNTIL, no further iteration after an empty one
            enter = len(prog)
            prog.append(None)
            body_at = len(prog)
            _compile(body, prog)
            until = len(prog)
            prog.append(("until", loop, greedy, body_at, until + 1))
            prog[enter] = ("enter", loop, body_at if op == "+" else until)


def _in(c, neg, ranges):
    for lo, hi in ranges:
        if lo <= c <= hi:
            return not neg
    return neg


def match(pattern, text):
    if not isinstance(pattern, str) or not isinstance(text, str):
        raise ValueError("pattern and text must be str")
    parser = _Parser(pattern)
    tree = parser.alt()
    if parser.i != len(pattern):
        raise ValueError("unbalanced )")
    prog = []
    _compile(tree, prog)
    prog.append(("match",))
    nslots = 2 * parser.ngroups + 2
    n = len(text)

    def closure(out, seen, pc, flags, caps, pos):
        stack = [(pc, flags, caps)]
        while stack:
            pc, flags, caps = stack.pop()
            key = (pc, flags)
            if key in seen:
                continue
            seen.add(key)
            ins = prog[pc]
            op = ins[0]
            if op == "jmp":
                stack.append((ins[1], flags, caps))
            elif op == "split":
                stack.append((ins[2], flags, caps))
                stack.append((ins[1], flags, caps))
            elif op == "save":
                k = ins[1]
                stack.append((pc + 1, flags, caps[:k] + (pos,) + caps[k + 1:]))
            elif op == "bol":
                if pos == 0:
                    stack.append((pc + 1, flags, caps))
            elif op == "eol":
                if pos == n:
                    stack.append((pc + 1, flags, caps))
            elif op == "enter":
                stack.append((ins[2], flags & ~(1 << ins[1]), caps))
            elif op == "until":
                _, loop, greedy, body_at, after = ins
                bit = 1 << loop
                tail = (after, flags & ~bit, caps)
                if flags & bit:
                    stack.append(tail)
                elif greedy:
                    stack.append(tail)
                    stack.append((body_at, flags | bit, caps))
                else:
                    stack.append((body_at, flags | bit, caps))
                    stack.append(tail)
            else:  # set or match: a thread that waits for the next character (or has matched)
                out.append((pc, caps))

    threads, found = [], None
    for pos in range(n + 1):
        seen = set()
        nxt = []
        for pc, caps in threads:
            closure(nxt, seen, pc, 0, caps, pos)
        if found is None:
            closure(nxt, seen, 0, 0, (pos,) + (None,) * (nslots - 1), pos)
        threads = []
        c = text[pos] if pos < n else None
        for pc, caps in nxt:
            ins = prog[pc]
            if ins[0] == "match":
                found = caps[:1] + (pos,) + caps[2:]
                break  # lower-priority threads lose
            if c is not None and _in(c, ins[1], ins[2]):
                threads.append((pc + 1, caps))
        if not threads:
            if found is not None or pos == n:
                break
    if found is None:
        return None
    return tuple(text[found[2 * k]:found[2 * k + 1]] if found[2 * k + 1] is not None and found[2 * k] is not None
                 else None for k in range(nslots // 2))
