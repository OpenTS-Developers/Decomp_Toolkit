"""Trace parser controls independent of the installed VC6 binaries."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import vc6_inline as inline


def event(cost, budget, depth=1, remaining=1, **fields):
    rec = dict(name='helper', cost=cost, budget=budget, remaining=remaining, depth=depth, limit=8, running=1000, args_ok=True, flags=0xc8)
    rec.update(fields)
    return rec


class Decisions(unittest.TestCase):
    def test_nested_budget_and_free_child(self):
        sites = [
            event(50, 1000, remaining=2, running=400, after_charge=950, after_children=475),
            event(475, 475, 2, remaining=2, running=450, after_charge=0, after_children=0),
            event(40, 0, 2, running=925, after_charge=0, after_children=0),
            event(476, 475, running=1440),
        ]
        terminals = [[2, 2, 0, 925], [2, 1, 0, 965], [1, 2, 475, 1440], [1, 1, 475, 1440]]
        inline.analyze(sites, 400, terminals, [525, 1440])
        self.assertEqual([x['occurrence'] for x in sites], [1, 1, 2, 2])
        self.assertEqual([x['parent'] for x in sites], [None, 0, 0, None])
        self.assertEqual([x['decision'] for x in sites], ['expanded'] * 3 + ['budget'])

    def test_sensitivity(self):
        from vc6_model import windows
        sites = [event(600, 1000, remaining=2, running=400, after_charge=400, after_children=400, option23=1),
                 event(600, 400, running=1000, option23=1)]
        trace = dict(sites=sites, cost=400, finish=[600, 1000])
        inline.analyze(sites, 400, [[1, 2, 400, 1000], [1, 1, 400, 1000]], trace['finish'])
        bands = windows(trace, 'help', 1100)['windows']
        self.assertEqual([(s['first'], s['through'], s['outcome']['stop']) for s in bands],
                         [(1, 500, 1), (501, 1000, None), (1001, 1100, None)])
        self.assertEqual(bands[-1]['outcome']['changed'], [0])
        self.assertEqual(bands[0]['outcome']['decisions'][1], 'gates allow, outcome unknown')
        sites[0]['option23'] = 0
        with self.assertRaises(ValueError):
            windows(trace, 'helper', 1100)

    def test_gate_order(self):
        self.assertEqual(inline.classify(event(59, 58, args_ok=False)), 'budget')
        self.assertEqual(inline.classify(event(40, 17, args_ok=False)), 'argument count')
        self.assertEqual(inline.classify(event(42, 0, depth=9)), 'depth')
        self.assertEqual(inline.classify(event(42, 0, flags=0x2000)), 'unresolved')
        self.assertEqual(inline.classify(event(40, 17, running=35001)), 'running size')
        self.assertEqual(inline.classify(event(59, 59)), 'unresolved')

    def test_partial_or_inconsistent(self):
        cases = [
            ([], [], 'Missing candidate'),
            ([event(1, 2000, remaining=2)], [[1, 2, 2000, 1000]], 'Truncated candidate'),
            ([event(1, 2000, depth=2)], [[1, 1, 2000, 1000]], 'Inconsistent depth'),
            ([event(30, 2000, after_children=2000)], [[1, 1, 2000, 1030]], 'Incomplete expansion'),
            ([event(30, 2000, after_charge=1970, after_children=1970)], [[1, 1, 1970, 1030]], 'Unexpected charge'),
            ([event(60, 2000, after_charge=1940, after_children=1930)], [[1, 1, 1930, 1060]], 'Unexpected nested charge'),
            ([event(61, 1999)], [[1, 1, 2000, 1000]], 'Inconsistent depth'),
        ]
        for sites, terminals, message in cases:
            with self.subTest(sites=sites), self.assertRaisesRegex(ValueError, message):
                inline.analyze(sites, 1000, terminals, [0, 1000])

    def test_fetch_alone_is_not_success(self):
        sites = [event(60, 1000, after_charge=940)]
        with self.assertRaises(ValueError):
            inline.classify(sites[0])

    def test_expansion_must_pass_gates(self):
        for fields in [dict(args_ok=False), dict(depth=9), dict(running=35001), dict(cost=1001)]:
            s = event(30, 1000, after_charge=1000, after_children=1000)
            s.update(fields)
            with self.subTest(fields=fields), self.assertRaises(ValueError):
                inline.classify(s)

    def test_missing_free_child_or_end(self):
        sites = [event(30, 1000, running=400, after_charge=1000, after_children=1000)]
        terminal = [[1, 1, 1000, 430]]
        inline.analyze(sites, 400, terminal, [0, 430])
        for ends, finish in [([], [0, 430]), (terminal, None), (terminal, [0, 450]), ([[1, 1, 1000, 450]], [0, 450])]:
            with self.subTest(ends=ends, finish=finish), self.assertRaises(ValueError):
                inline.analyze(sites, 400, ends, finish)


if __name__ == '__main__':
    unittest.main()
