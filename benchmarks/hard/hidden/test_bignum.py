import os, sys, unittest, random, re, ast, io, tokenize
from decimal import Decimal, localcontext
sys.path.insert(0, os.environ["SRC"])
import bignum
from bignum import add, sub, mul, cmp

CANON = re.compile(r"-?(0|[1-9][0-9]*)(\.[0-9]*[1-9])?\Z")


def D(s):
    return Decimal(s)


def canon(d):
    s = format(d, "f")
    if "." in s:
        s = s.rstrip("0").rstrip(".")
    return "0" if s in ("-0", "") else s


def exp(op, a, b):
    with localcontext() as c:
        c.prec = 20000
        return canon(op(D(a), D(b)))


def expcmp(a, b):
    x, y = D(a), D(b)
    return (x > y) - (x < y)


def rnd(rng, ni, nf):
    alpha = rng.choice(["0123456789", "09", "9", "01", "0123456789"])
    ip = "".join(rng.choice(alpha) for _ in range(ni))
    fp = "".join(rng.choice(alpha) for _ in range(nf))
    if rng.random() < 0.3:
        ip = "0" * rng.randint(1, 4) + ip
    if rng.random() < 0.3:
        fp = fp + "0" * rng.randint(1, 4)
    if not ip and not fp:
        ip = "0"
    s = ip
    if fp or (rng.random() < 0.3):
        if fp or ip:
            s = ip + "." + fp
    return rng.choice(["", "", "-", "-", "+"]) + s


class H(unittest.TestCase):
    def test_forbidden_constructs_absent(self):
        path = bignum.__file__
        src = open(path, encoding="utf-8").read()
        tree = ast.parse(src)
        bad_names = {"int", "float", "Decimal", "Fraction", "eval", "exec", "compile",
                     "__import__", "__builtins__", "builtins", "importlib"}
        for node in ast.walk(tree):
            if isinstance(node, ast.Name):
                self.assertNotIn(node.id, bad_names)
            elif isinstance(node, ast.Attribute):
                self.assertNotIn(node.attr, {"Decimal", "Fraction", "__builtins__"})
            elif isinstance(node, ast.Import):
                for a in node.names:
                    self.assertNotIn(a.name.split(".")[0], {"decimal", "fractions", "builtins", "importlib"})
            elif isinstance(node, ast.ImportFrom):
                self.assertNotIn((node.module or "").split(".")[0], {"decimal", "fractions", "builtins", "importlib"})
            elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                self.assertNotIn(node.value, bad_names)
        # textual grep on the source with docstrings and comments removed
        doc = set()
        for n in ast.walk(tree):
            if isinstance(n, (ast.Module, ast.FunctionDef, ast.ClassDef, ast.AsyncFunctionDef)):
                d = ast.get_docstring(n, clean=False)
                if d is not None:
                    doc.add(d)
        text = src
        for tok in tokenize.generate_tokens(io.StringIO(src).readline):
            if tok.type == tokenize.COMMENT:
                text = text.replace(tok.string, "")
            elif tok.type == tokenize.STRING:
                try:
                    v = ast.literal_eval(tok.string)
                except Exception:
                    continue
                if v in doc or (isinstance(v, str) and v.strip() in {d.strip() for d in doc}):
                    text = text.replace(tok.string, "")
        for pat in (r"(?<![A-Za-z0-9_])int\(", "Decimal", r"(?<![A-Za-z0-9_])float\(", "fractions"):
            self.assertIsNone(re.search(pat, text), pat)

    def test_return_types(self):
        for f in (add, sub, mul):
            self.assertIs(type(f("1", "2")), str)
        for a, b, e in (("1", "2", -1), ("2", "1", 1), ("2", "2.0", 0)):
            r = cmp(a, b)
            self.assertIs(type(r), int)
            self.assertEqual(r, e)

    def test_parse_forms_and_canonical_output(self):
        cases = {
            "+7": "7", ".5": "0.5", "5.": "5", "-123.450": "-123.45", "007": "7",
            "-.5": "-0.5", "+.5": "0.5", "-5.": "-5", "00.100": "0.1", "100": "100",
            "1000.000": "1000", "10.0100": "10.01", "0": "0", "-0": "0", "+0": "0",
            "0.000": "0", "-0.0": "0", ".0": "0", "0.": "0", "-.0": "0", "00": "0",
            "-0007.5000": "-7.5", "120": "120", "-1200.0": "-1200", "0.0010": "0.001",
        }
        for s, e in cases.items():
            self.assertEqual(add(s, "0"), e, s)
            self.assertEqual(add("0", s), e, s)
            self.assertEqual(sub(s, "0"), e, s)
            self.assertEqual(mul(s, "1"), e, s)
            self.assertEqual(mul("1.000", s), e, s)

    def test_add_basic_and_carry(self):
        cases = [("0.9", "0.1", "1"), ("999.999", "0.001", "1000"), ("99", "1", "100"),
                 ("1.5", "2.25", "3.75"), ("0.1", "0.2", "0.3"), (".5", "5.", "5.5"),
                 ("0.05", "0.95", "1"), ("9.99", "9.99", "19.98"), ("123456789", "987654321", "1111111110"),
                 ("0.000001", "1000000", "1000000.000001"), ("1", "0.00001", "1.00001")]
        for a, b, e in cases:
            self.assertEqual(add(a, b), e)
            self.assertEqual(add(b, a), e)

    def test_add_signs_and_zero(self):
        cases = [("-5", "3", "-2"), ("3", "-5", "-2"), ("-3", "-4", "-7"), ("0.3", "-0.5", "-0.2"),
                 ("-0.5", "0.5", "0"), ("5", "-5", "0"), ("-0", "-0", "0"), ("-0.0", "0.00", "0"),
                 ("-12.50", "12.5", "0"), ("-1", "0", "-1"), ("0", "-1", "-1"), ("-0.001", "-0.009", "-0.01"),
                 ("-100", "99.5", "-0.5"), ("100", "-99.5", "0.5"), ("-999.99", "1000", "0.01")]
        for a, b, e in cases:
            self.assertEqual(add(a, b), e, (a, b))
            self.assertEqual(add(b, a), e, (b, a))

    def test_sub(self):
        cases = [("5", "7", "-2"), ("0", "0.5", "-0.5"), ("1", "0.999", "0.001"), ("-1", "-1", "0"),
                 ("10", "0.1", "9.9"), ("1000", "1", "999"), ("1", "1000", "-999"), ("100.00", "99.99", "0.01"),
                 ("0", "0", "0"), ("-0", "0", "0"), ("0", "-0", "0"), ("-5", "3", "-8"), ("3", "-5", "8"),
                 ("-3", "-5", "2"), ("-5", "-3", "-2"), ("0.5", "0.5", "0"), (".5", "0.50", "0"),
                 ("1", "0.0000001", "0.9999999"), ("10000", "0.0001", "9999.9999"), ("0", "-0.25", "0.25")]
        for a, b, e in cases:
            self.assertEqual(sub(a, b), e, (a, b))

    def test_mul_basic(self):
        cases = [("12.5", "0.4", "5"), ("-0.1", "0.1", "-0.01"), ("0.1", "0.1", "0.01"),
                 ("123.456", "1000", "123456"), ("-3", "-3", "9"), ("1.5", "1.5", "2.25"),
                 ("99999", "99999", "9999800001"), ("-2.5", "4", "-10"), ("0.5", "0.5", "0.25"),
                 ("100", "100", "10000"), ("2.50", "4.0", "10"), (".5", "5.", "2.5"),
                 ("-1.25", "-8", "10"), ("1000000", "0.000001", "1"), ("0.001", "-1000", "-1"),
                 ("12345.6789", "1", "12345.6789"), ("-12345.6789", "-1", "12345.6789")]
        for a, b, e in cases:
            self.assertEqual(mul(a, b), e, (a, b))
            self.assertEqual(mul(b, a), e, (b, a))

    def test_mul_exact_many_fraction_digits(self):
        self.assertEqual(mul("0.000001", "0.000001"), "0.000000000001")
        self.assertEqual(mul("0.1", "0.00000000000000000001"), "0.000000000000000000001")
        self.assertEqual(mul("-0.5", "0." + "0" * 49 + "2"), "-0." + "0" * 49 + "1")
        a, b = "3.14159265358979323846264338327950288", "2.71828182845904523536028747135266249"
        self.assertEqual(mul(a, b), exp(lambda x, y: x * y, a, b))
        a = "0." + "9" * 150
        self.assertEqual(mul(a, a), exp(lambda x, y: x * y, a, a))
        a, b = "1." + "0" * 120 + "1", "1." + "0" * 120 + "1"
        self.assertEqual(mul(a, b), "1." + "0" * 120 + "2" + "0" * 120 + "1")

    def test_mul_zero_and_signs(self):
        for z in ("0", "-0", "+0", "0.000", "-0.0", ".0", "0."):
            for x in ("5", "-5", "-123.456", "0.001", "99999999999999999999"):
                self.assertEqual(mul(z, x), "0", (z, x))
                self.assertEqual(mul(x, z), "0", (x, z))
            self.assertEqual(mul(z, z), "0")
        self.assertEqual(mul("-0.0", "-0.0"), "0")
        self.assertEqual(mul("-0.001", "0"), "0")
        self.assertEqual(mul("-1", "1"), "-1")
        self.assertEqual(mul("-1", "-1"), "1")

    def test_cmp_values(self):
        cases = [("-1", "-0.5", -1), ("1.0", "1", 0), ("-0", "0", 0), ("0.5", "0.49999", 1),
                 ("-0.5", "-0.49999", -1), ("10", "9", 1), ("2", "10", -1), ("-10", "-9", -1),
                 (".5", "0.50", 0), ("+3", "3", 0), ("-0.0001", "0", -1), ("0.0001", "0", 1),
                 ("123456789012345678901234567890.1", "123456789012345678901234567890.01", 1),
                 ("-0.0", "0.0", 0), ("0", "-0.001", 1), ("-5", "5", -1), ("5", "-5", 1),
                 ("0.1", "0.09", 1), ("9.99", "10", -1), ("-9.99", "-10", 1), ("007", "7.000", 0),
                 ("1", "1.0000000000000000000001", -1), ("100", "99.999", 1), ("-100", "-99.999", -1)]
        for a, b, e in cases:
            self.assertEqual(cmp(a, b), e, (a, b))
            self.assertEqual(cmp(b, a), -e, (b, a))
            self.assertEqual(cmp(a, a), 0)

    def test_malformed_rejected_everywhere(self):
        bad = ["", "1.2.3", "--1", "+-1", "-+1", "1e5", "1E5", "1e-5", " 1", "1 ", "1 2", "+", "-", ".", "+.", "-.",
               "1_000", "0x10", "1,5", "NaN", "inf", "-inf", "--", "1-", "1+1", "\n1", "1\n", "1\n2", "\t1",
               "٣٤", "１２", "1.٥", "..5", ".5.", "1..2", "0b1", "1f", "abc", "-.e1", "+ 1", "- 1"]
        good = "1.5"
        for b in bad:
            for f in (add, sub, mul, cmp):
                with self.assertRaises(ValueError, msg=("first", f.__name__, b)):
                    f(b, good)
                with self.assertRaises(ValueError, msg=("second", f.__name__, b)):
                    f(good, b)
                with self.assertRaises(ValueError, msg=("both", f.__name__, b)):
                    f(b, b)
        # validation does not depend on the other operand being zero
        for f in (add, sub, mul, cmp):
            with self.assertRaises(ValueError):
                f("0", "1e5")
            with self.assertRaises(ValueError):
                f("1e5", "0")

    def test_valid_edge_forms_accepted(self):
        ok = ["0", "-0", "+0", ".0", "0.", "-.0", "+.0", "-0.", "00", "000.000", "+.5", "-5.", "9" * 50, "." + "0" * 30 + "1"]
        for a in ok:
            for b in ok:
                self.assertIs(type(add(a, b)), str)
                self.assertIs(type(sub(a, b)), str)
                self.assertIs(type(mul(a, b)), str)
                self.assertIn(cmp(a, b), (-1, 0, 1))

    def test_big_add_sub_vs_reference(self):
        rng = random.Random(20240607)
        for i in range(150):
            a = rnd(rng, rng.choice([0, 1, 5, 50, 400]), rng.choice([0, 1, 7, 100, 400]))
            b = rnd(rng, rng.choice([0, 1, 5, 50, 400]), rng.choice([0, 1, 7, 100, 400]))
            self.assertEqual(add(a, b), exp(lambda x, y: x + y, a, b), (a, b))
            self.assertEqual(sub(a, b), exp(lambda x, y: x - y, a, b), (a, b))

    def test_big_mul_vs_reference(self):
        rng = random.Random(777)
        for i in range(60):
            a = rnd(rng, rng.choice([0, 3, 40, 400]), rng.choice([0, 2, 30, 200]))
            b = rnd(rng, rng.choice([0, 3, 40, 400]), rng.choice([0, 2, 30, 200]))
            self.assertEqual(mul(a, b), exp(lambda x, y: x * y, a, b), (a, b))
        a, b = "9" * 400, "9" * 400
        self.assertEqual(mul(a, b), exp(lambda x, y: x * y, a, b))
        a = "9" * 200 + "." + "9" * 200
        self.assertEqual(mul(a, a), exp(lambda x, y: x * y, a, a))
        a = "1" + "0" * 399
        self.assertEqual(mul(a, a), "1" + "0" * 798)

    def test_big_cmp_vs_reference(self):
        rng = random.Random(31337)
        for i in range(200):
            a = rnd(rng, rng.choice([0, 1, 30, 400]), rng.choice([0, 5, 200]))
            self.assertEqual(cmp(a, a), 0)
            # near-equal pair: change a single digit of the number's last digit position
            b = a
            if rng.random() < 0.5:
                b = rnd(rng, rng.choice([0, 1, 30, 400]), rng.choice([0, 5, 200]))
            else:
                b = add(a, "0." + "0" * rng.randint(0, 150) + "1")
            self.assertEqual(cmp(a, b), expcmp(a, b), (a, b))
            self.assertEqual(cmp(b, a), expcmp(b, a), (b, a))

    def test_carry_and_borrow_chains(self):
        n = "9" * 400
        self.assertEqual(add(n, "1"), "1" + "0" * 400)
        self.assertEqual(sub("1" + "0" * 400, "1"), n)
        self.assertEqual(sub("1", "1" + "0" * 400), "-" + n)
        self.assertEqual(add("0." + "9" * 300, "0." + "0" * 299 + "1"), "1")
        self.assertEqual(sub("1", "0." + "9" * 300), "0." + "0" * 299 + "1")
        self.assertEqual(sub("-1", "-0." + "9" * 300), "-0." + "0" * 299 + "1")
        self.assertEqual(add(n + "." + n, "0." + "0" * 399 + "1"), "1" + "0" * 400)
        self.assertEqual(sub("1" + "0" * 200 + "." + "0" * 200, "0." + "0" * 199 + "1"),
                         "9" * 200 + "." + "9" * 199 + "9")

    def test_output_always_canonical(self):
        rng = random.Random(4242)
        for i in range(120):
            a = rnd(rng, rng.choice([0, 2, 60]), rng.choice([0, 3, 60]))
            b = rnd(rng, rng.choice([0, 2, 60]), rng.choice([0, 3, 60]))
            for r in (add(a, b), sub(a, b), mul(a, b), add(a, a), sub(a, a), mul(a, "0")):
                self.assertRegex(r, CANON)
                self.assertNotEqual(r, "-0")
        self.assertEqual(sub(a, a), "0")

    def test_cmp_agrees_with_sub_sign(self):
        rng = random.Random(99)
        for i in range(120):
            a = rnd(rng, rng.choice([0, 1, 3, 25]), rng.choice([0, 2, 25]))
            b = rnd(rng, rng.choice([0, 1, 3, 25]), rng.choice([0, 2, 25]))
            d = sub(a, b)
            e = 0 if d == "0" else (-1 if d.startswith("-") else 1)
            self.assertEqual(cmp(a, b), e, (a, b, d))
            self.assertEqual(add(sub(a, b), b), exp(lambda x, y: x + y, d, b))
            self.assertEqual(add(a, b), add(b, a))
            self.assertEqual(mul(a, b), mul(b, a))

    def test_big_operands_with_padding_zeros(self):
        pad = "0" * 300
        a = "-" + pad + "123456789.123456789" + pad
        b = "+" + pad + ".5" + pad
        self.assertEqual(add(a, b), "-123456788.623456789")
        self.assertEqual(sub(a, b), "-123456789.623456789")
        self.assertEqual(mul(a, b), "-61728394.5617283945")
        self.assertEqual(cmp(a, b), -1)
        self.assertEqual(cmp(pad + "7." + pad, "+7"), 0)
        self.assertEqual(add(pad + "0." + pad, "-" + pad + "0"), "0")
        big = "7" * 400
        self.assertEqual(mul(pad + big + "." + pad, "1." + pad), big)


unittest.main()
