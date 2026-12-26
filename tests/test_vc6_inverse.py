"""Arithmetic inversion and ambiguity checks without a native compiler."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from vc6_inverse import Tree, search
from vc6_inline import analyze


def fixture():
    sites = []
    terms = []
    for i, (name, value, depth, budget, running, count, after) in enumerate((
        ('tiny', 18, 1, 1000, 100, 2, 1000), ('wrapper', 24, 1, 1000, 118, 1, 1000),
        ('paid', 550, 2, 1000, 142, 2, 450), ('paid', 550, 2, 450, 692, 1, None))):
        s = dict(depth=depth, handle=min(i+1, 3), name=name, budget=budget, remaining=count, cost=value, running=running, limit=8,
                 option23=1, context_path=False, args_ok=True, flags=0)
        if after is not None:
            s.update(after_charge=after, after_children=450 if i == 1 else after)
        sites.append(s)
    terms = [[1, 2, 1000, 118], [2, 2, 450, 692], [2, 1, 450, 692], [1, 1, 450, 1242]]
    finish = [550, 1242]
    analyze(sites, 100, terms, finish)
    return Tree(dict(root='root', root_handle=4, cost=100, sites=sites, terminals=terms, finish=finish))


class Inference(unittest.TestCase):
    def setUp(self):
        self.tree = fixture()

    def solve(self, axis, *wants):
        intents = [dict(index=i, path=self.tree.paths[i], expect=w) for i, w in wants]
        return search([(self.tree, intents)], [axis])

    def test_insert_and_wrap(self):
        for kind, pos in [('insert', 2), ('wrap', 1)]:
            axis = dict(name='root', kind=kind, leaf='tiny', values=[pos])
            r = self.solve(axis, (2, 'retain'), (3, 'retain'))
            self.assertEqual(r['counts']['fit'], int(kind == 'insert'))
            if kind == 'insert':
                paid = r['examples']['fit']['results'][0]['visits'][2]
                self.assertEqual((paid['cost'], paid['budget']), (550, 500))
            else:
                self.assertEqual(r['verdict'], 'incomplete')
                self.assertIsNone(r['examples']['unknown']['results'][0]['finish'])

    def test_identity_and_joint_change(self):
        target = dict(index=2, path=self.tree.paths[2], expect='retain')
        axes = [dict(kind='root_delta', name='root', values=[9]), dict(name='root', kind='insert', leaf='tiny', values=[2])]
        r = search([(self.tree, [target])], axes)
        self.assertEqual(r['examples']['fit']['results'][0]['visits'][0]['running'], 109)
        self.tree.trace['sites'][-1]['handle'] = 99
        with self.assertRaisesRegex(ValueError, 'Ambiguous'):
            Tree(self.tree.trace)

    def test_unseen_child_and_wrong_occurrence(self):
        axis = dict(name='paid', kind='cost', values=[500, 501, 1000, 1001])
        r = self.solve(axis, (2, 'expand'), (3, 'retain'))
        self.assertEqual(r['counts'], dict(fit=2, conflict=1, unknown=1))
        self.assertEqual(self.solve(axis, (2, 'retain'), (3, 'expand'))['verdict'], 'bounded no-fit')
        self.assertEqual(self.solve(dict(axis, values=[500]), (3, 'expand'))['verdict'], 'incomplete')
        with self.assertRaises(ValueError):
            search([(self.tree, [dict(index=2, path=self.tree.paths[3], expect='expand')])], [axis])

    def test_visibility_root_and_removal(self):
        hidden = dict(name='wrapper', kind='hidden', values=[1])
        self.assertEqual(self.solve(hidden, (1, 'hidden'), (2, 'skipped'))['verdict'], 'fits')
        self.assertEqual(self.solve(dict(name='wrapper', kind='remove', values=[1]), (3, 'removed'))['verdict'], 'fits')
        self.assertEqual(self.solve(dict(name='root', kind='root', values=[550]), (3, 'expand'))['verdict'], 'incomplete')
        with self.assertRaises(ValueError):
            self.solve(dict(name='wrapper', kind='remove', values=[2]), (3, 'removed'))
        with self.assertRaises(ValueError):
            self.solve(dict(name='root', kind='insert', values=[1], leaf='wrapper'), (3, 'retain'))
