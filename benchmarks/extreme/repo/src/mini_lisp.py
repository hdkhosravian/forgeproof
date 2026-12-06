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


class LispError(Exception):
    pass


def run(src: str) -> str:
    raise NotImplementedError
