import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import vc6_helpers as helpers


class Helpers(unittest.TestCase):
    def test_expanded(self):
        src = ['inline unsigned f(unsigned a) { return a*3u+1u; }',
               'unsigned g(unsigned b) { return (b*3u)+1u; }',
               'unsigned near(unsigned n) { return n*(3u+1u); }',
               'unsigned effect(unsigned n) { return n++*3u+1u; }',
               'unsigned indirect(unsigned n) { return f(n); }']
        result = helpers.candidates({'x': list(enumerate(src, 1))}, 'f')
        self.assertEqual(result['matches'], [dict(file='x', line=2, name='g')])
        self.assertEqual(result['calls'][0]['owner'], 'indirect')
        self.assertIn('limitation', result['declarations'][3])

    def test_return_types_scope_and_effects(self):
        src = ['unsigned int f(int a) { return a; }', 'int neg(int a) { return a; }',
               'long int neg2(int a) { return a; }', 'struct C { unsigned int method(int a) { return a; } };',
               'template<class T> unsigned int hidden(int a) { return a; }', 'C::C() : value(0) {}',
               'Dir Direction(int n);', 'unsigned int g(int a) { return a; }']
        result = helpers.candidates({'x': list(enumerate(src, 1))}, 'f')
        self.assertEqual([x['name'] for x in result['matches']], ['g'])
        self.assertEqual(result['unresolved'][0]['name'], 'value')
        self.assertTrue(any(x['kind']=='possible declaration' and x['name']=='Direction' for x in result['declarations']))

    def test_nested_bound_and_same_line(self):
        src = 'unsigned f(unsigned n) { return ' + 'g('*1600 + 'n' + ')'*1600 + '; }'
        self.assertTrue(helpers.candidates({'x': [(1, src)]}, 'f')['failed'])
        test = helpers.candidates({'x': [(1, 'unsigned k(unsigned n){ return f(n)+f(n); }')]}, 'f')
        self.assertEqual(len(test['calls']), 2)
        self.assertNotEqual(test['calls'][0]['position'], test['calls'][1]['position'])

    def test_refuse(self):
        r = helpers.candidates({'x': [(1, 'unsigned f(int a) { return f(a);')]}, 'f')
        self.assertEqual(len(r['failed']), 1)
        self.assertFalse(r['matches'])
