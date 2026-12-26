from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import helper_search as S
import helper_tree as H


def fn(name, *stmts):
    return H.Function(name, name, '', 't.cpp', 1, 2, 'FUNCTION_DECL', False, False, False,
                      [], 'void', ('{}', '', *stmts), identity=name)


class StrictTests(unittest.TestCase):
    def test_loose_false_friends(self):
        x = ('p', '0')
        guard = ('&&', '', ('g', 'ptr'), ('.', 'ready', ('*', '', ('g', 'ptr'))))
        for pattern, target in [(guard, ('&&', '', guard[3], guard[2])),
                                (x, ('?', 'unknown')), (x, ('read', 'volatile int', ('l', 'v'))),
                                (x, ('macro', 'step')),
                                (('+', '', x, x), ('+', '', ('++', '', x), ('++', '', x)))]:
            p = H.to_pattern(pattern)
            self.assertIsNotNone(H.unify(p, target, {}))
            self.assertIsNone(S.bind([p], [target]))
        self.assertIsNone(S.bind([H.to_pattern(guard)], [('&&', '', guard[2], ('.', 'other', guard[3][2]))]))

    def test_nested_receiver(self):
        body = ('!', '', ('.', 'Base::ready', H.THIS_OBJ))
        target = ('!', '', ('.', 'Base::ready', ('*', '', ('l', 'obj'))))
        helper = fn('empty', ('return', '', body))
        caller = fn('caller', ('if', '', ('&&', '', ('l', 'obj'), target), ('call', 'go')))
        twin = fn('twin', ('return', '', target))
        hits, dropped = S.known([helper, caller, twin], 'empty')
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].sites[0][2], {'S': target[2][2]})
        self.assertEqual(dropped['duplicate definition'], 1)

    def test_overlapping_runs_and_explanation(self):
        step = ('call', 'fire', ('p', '0'))
        helper = fn('twice', step, step)
        callers = [fn(str(i), ('call', str(i)), step, step, step) for i in range(3)]
        hits, _ = S.known([helper, *callers], 'twice')
        self.assertEqual(len(hits), 6)
        leads, _ = S.discover([helper, *callers], 4)
        self.assertTrue(any(x.form == 'explained' and x.caution == 'twice' for x in leads))
        self.assertTrue(any(x.form == 'cluster' and x.size == 6 for x in leads))

    def test_renamed_locals(self):
        owners = [fn(n, ('decl', n, ('i','5')), ('call', 'work', ('l', n)), ('call', n)) for n in 'abc']
        leads, _ = S.discover(owners, 4)
        self.assertTrue(any(len(x.sites)==3 and x.form == 'cluster' for x in leads))

    def test_decl_and_alias(self):
        p = H.to_pattern(('{}', '', ('decl', 'a', ('i', '1')), ('call', 'go', ('l', 'a'))))
        for name in ['x', 'y']:
            target = ('{}', '', ('decl', 'x', ('i', '1')), ('call', 'go', ('l', name)))
            self.assertEqual(S.bind([p], [target]) is not None, name == 'x')

    def test_constrained_statement(self):
        a = fn('refresh', ('call','ui',('i', '1')))
        b = fn('other', ('if','', ('l','p'), ('call','ui',('i','1'))), ('call','ui',('i','0')))
        hits, _ = S.known([a,b], 'refresh')
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].sites[0][1], a.body[2:])

    def test_opaque_children(self):
        for kind in ('p', 'l', 'this'):
            bad = fn('bad', ('return', '', ('!', '', (kind, '0', ('?', 'unknown')))))
            with self.assertRaisesRegex(ValueError, 'leaves'):
                S.known([bad], 'bad')
            with self.assertRaisesRegex(ValueError, 'leaves'):
                S.discover([bad])

    def test_return_pair_cannot_drop_tail(self):
        condition = ('if', '', ('g', 'flag'), ('return', '', ('b', 'true')), ('return', '', ('b', 'false')))
        self.assertEqual(len(list(S.shapes(fn('just', condition)))), 1)
        for tail in [('?', 'unknown'), ('call', 'other')]:
            self.assertEqual(list(S.shapes(fn('tail', condition, tail))), [])

    def test_bounded(self):
        a = fn('a', ('call','x'))
        with self.assertRaises(ValueError):
            S.validate([a,a])
        with patch.object(S, 'MAX_DEPTH', 1), self.assertRaises(ValueError):
            S.validate([a])
        with patch.object(S, 'MAX_HITS', 0), self.assertRaises(ValueError):
            S.known([a, fn('b', ('call','x'), ('call','y'))], 'a')
