import os, subprocess, sys, unittest
sys.path.insert(0, os.environ["SRC"])
from money_fmt import format_money as f

class H(unittest.TestCase):
    def test_grouping_lengths(self):
        want = ["1.00", "12.00", "123.00", "1,234.00", "12,345.00", "123,456.00", "1,234,567.00", "12,345,678.00"]
        self.assertEqual([f("12345678"[:k]) for k in range(1, 9)], want)
        self.assertEqual(f("1000000000000000000000000"), "1,000,000,000,000,000,000,000,000.00")

    def test_half_even(self):
        cases = {"0.125": "0.12", "0.135": "0.14", "0.1250001": "0.13", "-0.125": "-0.12", "2.675": "2.68",
                 "0.005": "0.00", "0.015": "0.02", "0.025": "0.02", "-0.015": "-0.02", "0.0149999": "0.01"}
        self.assertEqual({k: f(k) for k in cases}, cases)

    def test_half_even_places_zero(self):
        self.assertEqual([f(x, places=0) for x in ("0.5", "1.5", "2.5", "-3.5", "-0.5", "9.5", "99.5")],
                         ["0", "2", "2", "-4", "0", "10", "100"])

    def test_carry_into_new_group(self):
        self.assertEqual(f("999999.995"), "1,000,000.00")
        self.assertEqual(f("-999.999"), "-1,000.00")
        self.assertEqual(f("99999.5", places=0), "100,000")

    def test_places_range(self):
        self.assertEqual([f("3.14159265", places=p) for p in range(7)],
                         ["3", "3.1", "3.14", "3.142", "3.1416", "3.14159", "3.141593"])
        self.assertEqual(f("1", places=6), "1.000000")

    def test_negative_zero(self):
        for x in ("-0", "-0.000", "-0.004", "-0.005", "-.001", "-0e5", "-1e-9"):
            self.assertEqual(f(x), "0.00", x)
            self.assertEqual(f(x, style="parens"), "0.00", x)
        self.assertEqual(f("-0.4", places=0), "0")

    def test_parens_style(self):
        self.assertEqual(f("-1234.5", style="parens"), "(1,234.50)")
        self.assertEqual(f("1234.5", style="parens"), "1,234.50")
        self.assertEqual(f("-0.006", style="parens"), "(0.01)")
        self.assertEqual(f("-7", places=0, style="parens"), "(7)")

    def test_separators(self):
        self.assertEqual(f("1234.5", group=".", decimal=","), "1.234,50")
        self.assertEqual(f("-1234567.5", group=" ", decimal=","), "-1 234 567,50")
        self.assertEqual(f("1234567", group="'", places=0), "1'234'567")
        self.assertEqual(f("1234.5", group=" ", decimal="·"), "1 234·50")

    def test_optional_forms_and_plus(self):
        self.assertEqual([f(x) for x in ("5.", ".5", "+5", "-.5", "007", "+0007.50", "0")],
                         ["5.00", "0.50", "5.00", "-0.50", "7.00", "7.50", "0.00"])

    def test_exponent(self):
        self.assertEqual(f("1.5e3", places=0), "1,500")
        self.assertEqual(f("1.25e2"), "125.00")
        self.assertEqual(f("1E+02"), "100.00")
        self.assertEqual(f("12.50E0005"), "1,250,000.00")
        self.assertEqual(f("125e-4"), "0.01")
        self.assertEqual(f("135e-4"), "0.01")
        self.assertEqual(f("155e-4"), "0.02")
        self.assertEqual(f("-5e-3"), "0.00")
        self.assertEqual(f("1e-0"), "1.00")

    def test_exponent_limits(self):
        self.assertEqual(f("1e1000", places=0), "10" + ",000" * 333)
        self.assertEqual(f("1e-1000"), "0.00")
        self.assertEqual(f("5e000000001000", places=0), "50" + ",000" * 333)
        for bad in ("1e1001", "1e-1001", "1e99999999999999999999"):
            with self.assertRaises(ValueError, msg=bad):
                f(bad)

    def test_exact_beyond_28_digits(self):
        self.assertEqual(f("0.00500000000000000000000000000000000001"), "0.01")
        self.assertEqual(f("0.00499999999999999999999999999999999999"), "0.00")
        self.assertEqual(f("12345678901234567890123456789012345678.905"),
                         "12,345,678,901,234,567,890,123,456,789,012,345,678.90")
        self.assertEqual(f("-99999999999999999999999999999999999999.995"),
                         "-100,000,000,000,000,000,000,000,000,000,000,000,000.00")

    def test_grammar_rejects(self):
        bad = ["", " ", ".", "+", "-", "--1", "+-1", "1.2.3", "e5", "1e", "1e+", ".e1", "1_000", "1,000", " 1", "1 ",
               "1\n", "0x10", "Infinity", "inf", "NaN", "١٢", "１", "1e2e3", "1.5e2.0", "1e٢", "1d2"]
        for x in bad:
            with self.assertRaises(ValueError, msg=repr(x)):
                f(x)

    def test_non_str_amount(self):
        from decimal import Decimal
        for x in (5, Decimal("5"), b"5", None, ["5"]):
            with self.assertRaises(ValueError, msg=repr(x)):
                f(x)

    def test_bad_keywords(self):
        calls = [dict(places=7), dict(places=-1), dict(places=True), dict(places="2"), dict(places=None),
                 dict(group=""), dict(group=",,"), dict(group="1"), dict(group="-"), dict(decimal="("),
                 dict(decimal=")"), dict(group=".", decimal="."), dict(decimal=","), dict(group=5),
                 dict(style="Minus"), dict(style="paren"), dict(style=None)]
        for kw in calls:
            with self.assertRaises(ValueError, msg=repr(kw)):
                f("1", **kw)

    def test_large_input_fast_and_exact(self):
        code = ("import sys\nfrom money_fmt import format_money as f\n"
                "x = '9' * 10000 + '.995'\nout = f(x)\n"
                "assert out == '10' + ',000' * 3333 + '.00', (out[:20], out[-20:])\n"
                "assert sys.get_int_max_str_digits() == 4300\n")
        try:
            subprocess.run([sys.executable, "-c", f"import sys; sys.path.insert(0, {os.environ['SRC']!r})\n{code}"],
                           check=True, timeout=10, capture_output=True)
        except subprocess.TimeoutExpired:
            raise AssertionError("over 10s") from None

unittest.main()
