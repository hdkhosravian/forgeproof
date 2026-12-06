import sys, unittest
sys.path.insert(0, "src")
from md_emphasis import render

class T(unittest.TestCase):
    def test_em(self): self.assertEqual(render('*foo bar*'), '<em>foo bar</em>')
    def test_strong(self): self.assertEqual(render('**foo** bar'), '<strong>foo</strong> bar')
    def test_code(self): self.assertEqual(render('use `x` here'), 'use <code>x</code> here')

unittest.main()
