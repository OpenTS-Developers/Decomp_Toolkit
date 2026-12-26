import sys
import unittest
from pathlib import Path
from copy import deepcopy

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import vc6_registers as reg


class Registers(unittest.TestCase):
    def test_ring_and_tie(self):
        row = dict(mask=0x184, order=[1, 2, 3, 7, 8, 4], costs=[0]*9)
        row['costs'][2] = 4
        self.assertEqual(reg.choose(row), dict(candidates=[2, 7, 8], tied=[7, 8], predicted=7))
        self.assertIsNone(reg.choose(dict(row, mask=0))['predicted'])
        row = dict(order=[1, 2, 3], cursor=3, occupied=[2], conflicts=[3])
        self.assertEqual(reg.rotating(row), [1])
        self.assertEqual(reg.rotating(dict(row, conflicts=[1, 3])), [])

    def test_bad_pass_order_and_origin(self):
        choice = dict(site=reg.COLOR, group=1, chosen=1, order=[1, 2, 3], mask=2, costs=[0]*9)
        def pair(mode, events):
            return [dict(axis=mode, events=len(events)+1, functions=[dict(name='f', handle=1, events=events)]) for _ in range(2)]
        pairs = {key: pair(key, [choice]) for key in reg.PAIRS}
        request = dict(site=reg.ROTATE, pseudo=4, order=[1, 2, 3], cursor=1, occupied=[], conflicts=[])
        store = dict(site=reg.BIND, pseudo=4, assigned=1, caller=0x333ef)
        pairs['scratch'] = pair('scratch', [choice, request, store])
        self.assertNotIn('agrees', reg.analyze(pairs)[0]['scratch'][0])
        pairs['scratch'] = pair('scratch', [request, store, choice])
        with self.assertRaisesRegex(ValueError, 'Early'):
            reg.analyze(pairs)
        pairs['scratch'] = pair('scratch', [choice])
        pairs['color'] = pair('color', [choice, dict(site=reg.REMOVE, removed=2)])
        with self.assertRaisesRegex(ValueError, 'exclusion'):
            reg.analyze(pairs)

    def test_numeric_key_reuse(self):
        from vc6_alloc_trace import NEW, READY, REUSE
        first = dict(site=NEW, group=9, source=1, kind=4)
        again = dict(first, source=2)
        ready = dict(site=READY, group=9, mask=2)
        final = dict(group=9, site=reg.COLOR)
        create = [first, dict(site=REUSE, group=9), again, final]
        axes = dict(create=create, ready=[ready, ready, final])
        result, = reg.generations(axes)
        self.assertEqual((result['generation'], result['source']), (2, 2))
        with self.assertRaises(ValueError):
            reg.generations(dict(axes, ready=[ready, final, ready]))
        with self.assertRaisesRegex(ValueError, 'Missing reuse'):
            reg.generations(dict(axes, create=[first, again, final]))
        create[1]['group'] = 1
        with self.assertRaises(ValueError):
            reg.generations(axes)

    def test_shared_sequence(self):
        events = [dict(site=reg.COLOR, group=i, chosen=1, order=[1, 2, 3], mask=2, costs=[0]*9) for i in [3, 4]]
        source = [dict(handle=10, name='test', events=events)]
        pairs = {k: [dict(functions=deepcopy(source), events=3, axis=k) for _ in range(2)] for k in reg.PAIRS}
        self.assertEqual(len(reg.analyze(pairs)[0]['choices']), 2)
        for t in pairs['priority']:
            t['functions'][0]['events'].reverse()
        with self.assertRaisesRegex(ValueError, 'shared'):
            reg.analyze(pairs)
        pairs['scratch'][1]['events'] -= 1
        with self.assertRaisesRegex(ValueError, 'count'):
            reg.analyze(pairs)
