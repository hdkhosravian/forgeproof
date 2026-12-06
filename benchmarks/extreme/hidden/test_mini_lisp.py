import os, sys, unittest
sys.path.insert(0, os.environ["SRC"])
from mini_lisp import run, LispError


class H(unittest.TestCase):
    def check(self, table):
        for src, want in table:
            self.assertEqual(run(src), want, src)

    def err(self, table):
        for src, msg in table:
            with self.assertRaises(LispError, msg=src) as cm:
                run(src)
            self.assertEqual(str(cm.exception), msg, src)

    def test_integers_and_reader_numbers(self):
        self.check([("42", "42\n"), ("-7", "-7\n"), ("+5", "5\n"), ("007", "7\n"),
                    ("123456789012345678901234567890", "123456789012345678901234567890\n"),
                    ("4/2", "2\n"), ("-6/4", "-3/2\n"), ("+1/3", "1/3\n"), ("0/5", "0\n")])

    def test_symbol_like_atoms(self):
        self.check([("'1.5", "1.5\n"), ("'1/-2", "1/-2\n"), ("'-", "-\n"), ("'...", "...\n"),
                    ("'1+", "1+\n"), ("'Abc", "Abc\n"), ("(eq? 'a 'A)", "#f\n")])
        self.err([("1.5", "unbound symbol: 1.5")])

    def test_exact_arithmetic(self):
        self.check([("(/ 1 3)", "1/3\n"), ("(/ 6 3)", "2\n"), ("(+ 1/2 1/2)", "1\n"), ("(* 2/3 3/4)", "1/2\n"),
                    ("(- 1/2 1)", "-1/2\n"), ("(/ 2)", "1/2\n"), ("(- 5)", "-5\n"), ("(/ -1 2)", "-1/2\n"),
                    ("(/ 1 -2)", "-1/2\n"), ("(+)", "0\n"), ("(*)", "1\n"), ("(- 10 1 2 3)", "4\n"),
                    ("(/ 60 2 3)", "10\n"), ("(* 99999999999 99999999999)", "9999999999800000000001\n")])

    def test_comparisons(self):
        self.check([("(< 1 2 3)", "#t\n"), ("(< 1 3 2)", "#f\n"), ("(> 3 2 1)", "#t\n"), ("(= 1/2 2/4)", "#t\n"),
                    ("(= 2 4/2 2)", "#t\n"), ("(< 1/3 1/2)", "#t\n")])

    def test_division_by_zero(self):
        self.err([("(/ 1 0)", "division by zero"), ("(/ 0)", "division by zero"), ("1/0", "division by zero"),
                  ("(/ 5 1 0)", "division by zero")])

    def test_booleans_are_not_numbers(self):
        self.err([("(+ 1 #t)", "not a number"), ("(< #f 1)", "not a number"), ("(- \"1\")", "not a number"),
                  ("(* 'a)", "not a number")])
        self.check([("(eq? 1 #t)", "#f\n"), ("(equal? 0 #f)", "#f\n"), ("(equal? (list 1) (list #t))", "#f\n")])

    def test_truthiness(self):
        self.check([("(if 0 'y 'n)", "y\n"), ("(if '() 'y 'n)", "y\n"), ('(if "" \'y \'n)', "y\n"),
                    ("(if #f 'y 'n)", "n\n")])

    def test_and_or_return_deciding_value(self):
        self.check([("(and)", "#t\n"), ("(or)", "#f\n"), ("(and 1 2)", "2\n"), ("(and 1 #f 3)", "#f\n"),
                    ("(or #f 3)", "3\n"), ("(or #f #f)", "#f\n"), ("(or '() 1)", "()\n"),
                    ("(or 1 (car '()))", "1\n"), ("(and #f (car '()))", "#f\n")])

    def test_printing_lists_and_pairs(self):
        self.check([("'()", "()\n"), ("(cons 1 2)", "(1 . 2)\n"), ("(cons 1 (cons 2 3))", "(1 2 . 3)\n"),
                    ("(list 1 (list 2 3) '())", "(1 (2 3) ())\n"), ("'(a . (b c))", "(a b c)\n"),
                    ("'(a . ())", "(a)\n"), ("''a", "(quote a)\n"), ("'(1 'x)", "(1 (quote x))\n"),
                    ("(list #t #f 1/2)", "(#t #f 1/2)\n"), ("car", "#<procedure>\n"),
                    ("(lambda (x) x)", "#<procedure>\n"), ("(list (if #f #f))", "(#<unspecified>)\n")])

    def test_strings_write_vs_display(self):
        self.check([('"hi"', '"hi"\n'), ('"a\\nb"', '"a\\nb"\n'), ('"q\\"\\\\\\t"', '"q\\"\\\\\\t"\n'),
                    ('(display "a\\nb")', "a\nb"), ('(write "a\\nb")', '"a\\nb"'),
                    ('(display (list "x" "y z" 1))', "(x y z 1)"), ('(write (list "x"))', '("x")'),
                    ('"multi\nline"', '"multi\\nline"\n')])

    def test_run_output_assembly(self):
        self.check([("", ""), ("; just a comment", ""), ("(define x 1)", ""), ('(display "hi")', "hi"),
                    ('(display "hi") 5', "hi\n5\n"), ('(display "hi") (newline) 5', "hi\n5\n"),
                    ("(display 1) (display 2)", "12"), ("1 2 3", "3\n"), ("(begin)", ""),
                    ("(if #f #f)", ""), ("(cond (#f 1))", ""), ("(define x 1) (set! x 2)", ""),
                    ("(define x 1) x", "1\n"), ("(write 'a) (newline) (newline)", "a\n\n")])

    def test_argument_order_left_to_right(self):
        self.check([('(list (begin (display "a") 1) (begin (display "b") 2))', "ab\n(1 2)\n")])

    def test_define_and_closures(self):
        self.check([("(define (sq x) (* x x)) (sq 12)", "144\n"),
                    ("(define (adder n) (lambda (x) (+ x n))) ((adder 3) 4)", "7\n"),
                    ("(define (make) (define c 0) (lambda () (set! c (+ c 1)) c))"
                     " (define a (make)) (define b (make)) (a) (a) (b) (list (a) (b))", "(3 2)\n"),
                    ("(define x 1) (define (f) x) (let ((x 2)) (f))", "1\n"),
                    ("(define x 1) (define x 2) x", "2\n")])

    def test_variadic_lambda(self):
        self.check([("((lambda args args) 1 2 3)", "(1 2 3)\n"), ("((lambda args args))", "()\n"),
                    ("((lambda (a . r) (list a r)) 1 2 3)", "(1 (2 3))\n"),
                    ("((lambda (a . r) r) 1)", "()\n"),
                    ("(define (f a b . c) c) (f 1 2 3 4)", "(3 4)\n"),
                    ("(define (g . xs) xs) (g)", "()\n")])
        self.err([("((lambda (a . r) a))", "arity mismatch"), ("((lambda (x) x) 1 2)", "arity mismatch"),
                  ("((lambda (x y) x) 1)", "arity mismatch")])

    def test_let_forms(self):
        self.check([("(define x 10) (let ((x 1) (y x)) (list x y))", "(1 10)\n"),
                    ("(define x 10) (let* ((x 1) (y x)) (list x y))", "(1 1)\n"),
                    ("(letrec ((ev (lambda (n) (if (= n 0) #t (od (- n 1)))))"
                     " (od (lambda (n) (if (= n 0) #f (ev (- n 1)))))) (ev 10))", "#t\n"),
                    ("(let () 5)", "5\n"), ("(let ((x 1)) (define y 2) (+ x y))", "3\n"),
                    ("(define y 7) (let ((x 1)) (define y 2) y) y", "7\n")])
        self.err([("(letrec ((a b) (b 1)) a)", "unassigned variable: b"),
                  ("(let ((x 1) (y x)) y)", "unbound symbol: x")])

    def test_named_let(self):
        self.check([("(let loop ((i 0) (acc '())) (if (= i 3) acc (loop (+ i 1) (cons i acc))))", "(2 1 0)\n"),
                    ("(let loop ((i 0)) (if (< i 100000) (loop (+ i 1)) i))", "100000\n"),
                    ("(define loop 5) (let loop ((i 0)) i) loop", "5\n")])

    def test_cond(self):
        self.check([("(cond (#f 1) (2 3))", "3\n"), ("(cond (#f 1) (else 2 3))", "3\n"), ("(cond (7))", "7\n"),
                    ("(cond ((cons 1 2) => cdr))", "2\n"), ("(cond (#f => car) (else 'e))", "e\n"),
                    ("(cond ((car '(5)) => (lambda (x) (* x x))))", "25\n")])

    def test_set_bang(self):
        self.check([("(define x 1) (define (f) (set! x (+ x 1))) (f) (f) x", "3\n"),
                    ("(define x 1) (let ((x 5)) (set! x 6)) x", "1\n")])
        self.err([("(set! y 1)", "unbound symbol: y"), ("(let ((a 1)) (set! b 2))", "unbound symbol: b")])

    def test_list_builtins(self):
        self.check([("(car '(1 2))", "1\n"), ("(cdr '(1 2))", "(2)\n"), ("(null? '())", "#t\n"),
                    ("(null? '(1))", "#f\n"), ("(pair? '())", "#f\n"), ("(pair? (cons 1 2))", "#t\n"),
                    ("(null? #f)", "#f\n"), ("(list)", "()\n")])
        self.err([("(car '())", "not a pair"), ("(cdr 5)", "not a pair"), ("(car)", "arity mismatch"),
                  ("(cons 1)", "arity mismatch"), ("(car '(1) '(2))", "arity mismatch"),
                  ("(car 1 2)", "arity mismatch")])

    def test_eq_and_equal(self):
        self.check([("(eq? (list 1) (list 1))", "#f\n"), ("(equal? (list 1 (list 2)) '(1 (2)))", "#t\n"),
                    ("(let ((x '(1))) (eq? x x))", "#t\n"), ("(eq? '() '())", "#t\n"),
                    ("(eq? 'a 'a)", "#t\n"), ("(eq? 1/2 2/4)", "#t\n"), ('(eq? "ab" "ab")', "#t\n"),
                    ("(eq? car car)", "#t\n"), ("(eq? (lambda (x) x) (lambda (x) x))", "#f\n"),
                    ("(equal? (cons 1 2) (cons 1 2))", "#t\n"), ("(equal? (cons 1 2) (cons 1 3))", "#f\n"),
                    ("(equal? '(1 2) '(1 2 3))", "#f\n"), ("(eq? #f '())", "#f\n")])

    def test_apply(self):
        self.check([("(apply + '(1 2 3))", "6\n"), ("(apply + 1 2 '(3 4))", "10\n"), ("(apply list '())", "()\n"),
                    ("(apply apply (list + (list 1 2)))", "3\n")])
        self.err([("(apply + 1 2)", "not a list"), ("(apply + '(1 . 2))", "not a list"),
                  ("(apply +)", "arity mismatch")])

    def test_tail_calls_self_and_mutual(self):
        self.check([("(define (count n) (if (= n 0) 'done (count (- n 1)))) (count 100000)", "done\n"),
                    ("(define (ev n) (if (= n 0) #t (od (- n 1)))) (define (od n) (if (= n 0) #f (ev (- n 1))))"
                     " (ev 100001)", "#f\n")])

    def test_tail_calls_in_forms(self):
        self.check([("(define (f n) (cond ((= n 0) 'done) (else (f (- n 1))))) (f 100000)", "done\n"),
                    ("(define (f n) (or (= n 0) (f (- n 1)))) (f 100000)", "#t\n"),
                    ("(define (f n) (and (> n -1) (if (= n 0) 'ok (f (- n 1))))) (f 100000)", "ok\n"),
                    ("(define (f n) (begin 1 (if (= n 0) 'ok (let ((m (- n 1))) (f m))))) (f 100000)", "ok\n"),
                    ("(define (f n) (let* ((m n)) (letrec ((k m)) (if (= k 0) 'ok (f (- k 1)))))) (f 100000)",
                     "ok\n")])

    def test_tail_calls_through_apply_and_arrow(self):
        self.check([("(define (f n) (if (= n 0) 'done (apply f (list (- n 1))))) (f 100000)", "done\n"),
                    ("(define (f n) (cond ((= n 0) 'done) ((- n 1) => f))) (f 100000)", "done\n")])

    def test_deep_non_tail_recursion(self):
        self.check([("(define (sum n) (if (= n 0) 0 (+ n (sum (- n 1))))) (sum 2000)", "2001000\n")])

    def test_long_lists_print_and_compare(self):
        build = "(define (build n acc) (if (= n 0) acc (build (- n 1) (cons n acc)))) "
        want = "(" + " ".join(str(i) for i in range(1, 100001)) + ")\n"
        self.check([(build + "(build 100000 '())", want),
                    (build + "(equal? (build 100000 '()) (build 100000 '()))", "#t\n")])

    def test_quote_and_comments(self):
        self.check([("(quote (1 . 2))", "(1 . 2)\n"), ("'(a ; c\n b)", "(a b)\n"),
                    ("(car ''x)", "quote\n"), ("'#t", "#t\n"), ("'\"s\"", '"s"\n'),
                    ("(define if 3) (if #f 1 2)", "2\n")])

    def test_unbound_and_not_procedure(self):
        self.err([("x", "unbound symbol: x"), ("(foo 1)", "unbound symbol: foo"), ("(1 2)", "not a procedure"),
                  ('("f")', "not a procedure"), ("((list 1))", "not a procedure"),
                  ("(define x 5) (x)", "not a procedure")])

    def test_reader_errors(self):
        self.err([("(+ 1 2", "unexpected end of input"), (")", "unexpected )"), ("1 2)", "unexpected )"),
                  ('"abc', "unexpected end of input"), ("'", "unexpected end of input"),
                  ('"a\\qb"', "bad escape"), ("(. 1)", "bad syntax"), ("(1 . 2 3)", "bad syntax"),
                  ("(1 .)", "bad syntax"), (".", "bad syntax"), ("(1 . . 2)", "bad syntax"),
                  ("(')", "bad syntax")])

    def test_whole_source_read_first(self):
        self.err([('(display "x") (car \'()) (', "unexpected end of input"),
                  ("(undefined-thing) )", "unexpected )")])

    def test_special_form_syntax_errors(self):
        self.err([("(if)", "bad syntax"), ("(if 1 2 3 4)", "bad syntax"), ("(lambda (x))", "bad syntax"),
                  ("(lambda (1) 1)", "bad syntax"), ("(let ((x)) x)", "bad syntax"), ("(quote)", "bad syntax"),
                  ("(quote 1 2)", "bad syntax"), ("(define)", "bad syntax"), ("(set! 1 2)", "bad syntax"),
                  ("(let ((x 1)))", "bad syntax"), ("(+ 1 . 2)", "bad syntax")])

    def test_error_discards_output(self):
        self.err([('(display "partial") (car 5)', "not a pair")])

    def test_type_error(self):
        for bad in [None, b"1", 1]:
            with self.assertRaises(TypeError):
                run(bad)


unittest.main()
