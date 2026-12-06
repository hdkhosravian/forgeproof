import io, os, sys, tokenize, unittest
sys.path.insert(0, os.environ["SRC"])
import calc
from calc import evaluate

class H(unittest.TestCase):
    def eq(self, s, want):
        r = evaluate(s)
        self.assertEqual(r, want, s)
        self.assertIs(type(r), type(want), "%s -> %r has wrong type" % (s, r))

    def bad(self, *items):
        for s in items:
            with self.assertRaises(ValueError, msg=repr(s)):
                evaluate(s)

    def test_no_forbidden_names(self):
        path = os.path.join(os.environ["SRC"], "calc.py")
        bad = {"eval", "exec", "compile", "ast", "literal_eval"}
        with open(path, "rb") as f:
            for tok in tokenize.tokenize(f.readline):
                if tok.type == tokenize.NAME:
                    self.assertNotIn(tok.string, bad)
                elif tok.type == tokenize.STRING:
                    self.assertNotIn(tok.string.strip("'\"rbuRBU"), bad)

    def test_basic_precedence_and_left_assoc(self):
        self.eq("2+3*4", 14); self.eq("(2+3)*4", 20); self.eq("10-3-2", 5)
        self.eq("2*3%4", 2); self.eq("7//2*2", 6); self.eq("100//7//2", 7)
        self.eq("8/2*3", 12.0); self.eq("100/10/5", 2.0); self.eq("1+2*3-4//2%3", 5)

    def test_power_right_assoc_and_unary_minus(self):
        self.eq("2^3^2", 512); self.eq("(2^3)^2", 64)
        self.eq("-2^2", -4); self.eq("(-2)^2", 4); self.eq("-(-3)^2", -9)
        self.eq("--2^2", 4); self.eq("2*3^2", 18); self.eq("-2*3", -6)

    def test_unary_after_operators(self):
        self.eq("2^-1", 0.5); self.eq("2^-2^2", 0.0625); self.eq("-2^-2", -0.25)
        self.eq("2*-3", -6); self.eq("5--3", 8); self.eq("5+-3", 2); self.eq("5-+3", 2)
        self.eq("2/-4", -0.5); self.eq("2//-3", -1); self.eq("7%-3", -2)
        self.eq("- - 3", 3); self.eq("-+-2", 2); self.eq("1 + + + 1", 2)

    def test_int_exactness(self):
        self.eq("3^50", 3 ** 50); self.eq("10^20+1", 10 ** 20 + 1)
        self.eq("123456789*987654321*123456789", 123456789 * 987654321 * 123456789)
        self.eq("2^100//3^20", 2 ** 100 // 3 ** 20)
        self.eq("0^0", 1); self.eq("2^0", 1); self.eq("2^-0", 1); self.eq("-0", 0)
        self.eq("007+1", 8)

    def test_division_and_float_results(self):
        self.eq("6/3", 2.0); self.eq("7/2", 3.5); self.eq("0/5", 0.0)
        self.eq("2.0+1", 3.0); self.eq("1+2.0", 3.0); self.eq("2^3.0", 8.0)
        self.eq("2.0^3", 8.0); self.eq("6//4.0", 1.0); self.eq("4^0.5", 2.0)
        self.eq("2^-2", 0.25); self.eq("(-2)^-1", -0.5); self.eq("-0.0", -0.0)
        self.assertAlmostEqual(evaluate("2^0.5"), 2 ** 0.5, places=15)

    def test_decimals_are_ieee_floats(self):
        self.eq("0.1+0.2", 0.1 + 0.2); self.eq("00.50", 0.5); self.eq("1.5*4", 6.0)
        self.eq("0.1*3", 0.1 * 3); self.eq("10.0/4", 2.5)

    def test_floor_div_and_mod_semantics(self):
        self.eq("-7//2", -4); self.eq("7//-2", -4); self.eq("-7%3", 2); self.eq("7%3", 1)
        self.eq("7.5//2", 3.0); self.eq("-5.5%2", 0.5); self.eq("5.5%2", 1.5)
        self.eq("5%3.0", 2.0); self.eq("-7//2.0", -4.0)

    def test_whitespace(self):
        self.eq(" \t\r\n1 \n+\t 2 \r\n", 3)
        self.eq("max\t(\n1 ,\r 2 )", 2)
        self.eq("2 ^ - 1", 0.5); self.eq(" ( 7 ) // 2 ", 3)
        self.bad("1 +1", "1+ 2", "1\x0b+1", "1\x0c+1", "1 +1")

    def test_whitespace_never_inside_tokens(self):
        self.bad("1 2", "1 . 5", "1. 5", "7 / / 2", "7/ /2", "7 / /2", "2 * * 3", "1 0", "- - ")

    def test_number_literal_rules(self):
        self.bad(".5", "5.", "1.2.3", "1e3", "1E3", "1_000", "0x10", "1..2", "2.", "1.+2", "+.5")
        self.bad("٣+1", "1+١", "１+1", "1٠")

    def test_names_and_functions_errors(self):
        self.bad("pi", "x", "max", "abs", "MAX(1,2)", "Min(1)", "sqrt(4)", "max2(1)", "_(1)",
                 "2max(1)", "2x", "2(3)", "(1)(2)", "(max)(1)", "1+foo", "max(a)")

    def test_function_arity_and_syntax(self):
        self.bad("min()", "max()", "abs()", "abs(1,2)", "abs(1,2,3)", "max(1,)", "max(,1)",
                 "max(1 2)", "max((1,2))", "(1,2)", "1,2", ",", "max(1,,2)", "max(1", "max 1",
                 "max(1))", "abs(-)")

    def test_functions_values_and_types(self):
        self.eq("max(1,2,3)", 3); self.eq("min(3,1,2)", 1); self.eq("max(-1,-2)", -1)
        self.eq("min(2.5,3)", 2.5); self.eq("max(2,2.5)", 2.5); self.eq("min(1,2.5)", 1)
        self.eq("max(7)", 7); self.eq("min(2.5)", 2.5)
        self.eq("max(1,1.0)", 1); self.eq("min(1.0,1)", 1.0); self.eq("max(1.0,1)", 1.0)
        self.eq("abs(-3)", 3); self.eq("abs(-2.5)", 2.5); self.eq("abs(3)", 3); self.eq("abs(0)", 0)
        self.eq("abs(-2^2)", 4); self.eq("abs(1-10)", 9)
        self.eq("max(1+2, 2*3, -4)", 6); self.eq("min(max(1,5), abs(-3), 10//3)", 3)

    def test_function_is_an_atom(self):
        self.eq("max(1,2)^2", 4); self.eq("-abs(-2)^2", -4); self.eq("2^max(1,3)", 8)
        self.eq("2*max(1,2)^2", 8); self.eq("abs(-2)^-1", 0.5); self.eq("max(min(4,2)^3, 1)", 8)
        self.eq("abs(abs(abs(-5)))", 5)

    def test_syntax_errors(self):
        self.bad("1+", "+", "-", "*2", "^2", "2^", "1 + * 2", "1++", "1 2", "1)", "(1", "()",
                 ")(", "((1)", "(1))", "2**3", "2 ** 3", "1+*2", "/2", "2//", "1 % % 2", "1 $ 2",
                 "1 = 1", "a=1", "1;2", "[1]", "{1}", "1 // / 2", "3 !")

    def test_empty_input(self):
        self.bad("", " ", "\t\n\r  ", "()", "  (  )  ")

    def test_division_and_modulo_by_zero(self):
        self.bad("1/0", "1//0", "1%0", "1/0.0", "1//0.0", "5%0.0", "0/0", "5/(2-2)",
                 "1 % (3-3)", "max(1/0)", "2+3/(1-1)*4", "1/-0", "1/(0*0.5)")

    def test_power_domain_and_overflow(self):
        self.bad("0^-1", "0.0^-1", "0^-2", "(-8)^0.5", "(-8)^(1/3)", "(-2.0)^0.5", "(1-9)^0.5")
        self.bad("2.0^10000", "10.0^308*10", "10^400+0.5", "10.0^400", "(0-10.0^308)*10")
        self.eq("(-8.0)^2.0", 64.0); self.eq("(-2)^3", -8); self.eq("(-8)^2.0", 64.0)
        self.eq("0^2", 0); self.eq("0.0^0", 1.0)

    def test_nesting_and_long_chains(self):
        self.eq("(" * 50 + "1" + ")" * 50, 1)
        self.eq("(" * 50 + "2" + "+1)" * 50, 52)
        self.eq("+".join(["1"] * 2000), 2000)
        self.eq("1" + "-1" * 1000, 1 - 1000)
        self.eq("max(" * 20 + "5" + ")" * 20, 5)

unittest.main()
