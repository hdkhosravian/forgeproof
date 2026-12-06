import sys, unittest
sys.path.insert(0, "src")
from mini_lisp import run

class T(unittest.TestCase):
    def test_add(self): self.assertEqual(run('(+ 1 2)'), '3\n')
    def test_define_call(self): self.assertEqual(run('(define (sq x) (* x x)) (sq 5)'), '25\n')
    def test_if(self): self.assertEqual(run('(if (< 1 2) 10 20)'), '10\n')

unittest.main()
