import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from vc6_derive import classify, locate, _costs
from vc6_measured import packet_result, anchor
from vc6_manifest import digest


class Derived(unittest.TestCase):
    def test_insert(self):
        for before, after in [
            ('return call(i);','return call(i) + call(i);'),
            ('while (!check(obj)) { tick(1); }','if (!check(obj)) {do {tick(1);} while (!check(obj));}')]:
            rule=classify(before,after)
            self.assertIn('leaf',rule)
            self.assertGreater(min(_costs(rule,23)),23)
            with self.assertRaises(ValueError):
                classify(before,after.replace('obj','next').replace('call(i)','call(i++)'))

    def test_outside_original_domain(self):
        # A controlled C1 observation one unit above the B envelope must remain a miss.
        from test_vc6_predict import fixture
        from vc6_derive import derive
        tree = fixture()
        bodies = [dict(name=name, handle=h, unique=True, count=cost, cost=cost, flags=0, formals=0, calls=[], lines=[],
                       ex=[1, 2], sy=[1, 2], sy_hash='same', ops='same', opcodes='same')
                  for name, h, cost in [('root',10,100), ('owner',1,100), ('leaf',2,45), ('other',3,810)]]
        bodies[1]['lines'] = [['sample.cpp', 5]]
        front = dict(total=4, unobserved=0, bodies=bodies, streams={'in':'same'})
        packet = dict(trace=tree.trace, association=dict(aligned=3,total=3), front=front,
                      edit=dict(file='sample.cpp', first=5, last=5, find='x + 12', replace='x + 19'))
        edited = dict(front, bodies=[dict(row, cost=101, count=101) if row['handle']==1 else row for row in bodies])
        original = derive(packet)
        refined = derive(packet, edited)
        self.assertEqual(original['domain'], [100, 100])
        self.assertEqual(refined['domain'], original['domain'])
        self.assertFalse(refined['refinement']['in_baseline_domain'])
        self.assertEqual(refined['axes'][0]['values'], [101])
        self.assertEqual(original, derive(packet))

    def test_empty_vs_incomplete(self):
        from vc6_derive import forecast
        packet = dict(edit={}, trace=dict(sites=[]), association=dict(aligned=0, total=0))
        self.assertEqual(forecast(packet)['reason'], 'No measured inline candidates')
        packet['association']['total'] = 1
        self.assertEqual(forecast(packet)['reason'], 'Incomplete ordered associations')

    def test_missing_expression_context(self):
        for before, after in [('2', '3'), ('(2)', '(3)'), ('a[2]', 'a[3]')]:
            with self.assertRaises(ValueError):
                classify(before, after)
        self.assertEqual(classify('return 2;', 'return 3;')['delta'], 0)

    def test_control(self):
        self.assertEqual(_costs(classify('return x+12;', 'return x+19;'),41), [41])
        for bad in ['#define T 8','return call(x);','return x++ + 2;', 'return (long)x + 8;', 'return y+7;']:
            with self.assertRaises(ValueError):
                classify('return x+4;',bad)
        with self.assertRaises(ValueError):
            locate({'bodies':[dict(lines=[['probe.cpp',5]])]*2},dict(file='probe.cpp',first=5,last=5))

    def test_incomplete_or_leaked(self):
        packet=dict(schema='vc6-b.v1',roots=[],prior='prior',game='ra2')
        with self.assertRaises(ValueError):
            packet_result(packet)
        packet['roots']=[{}]
        with self.assertRaises(ValueError):
            packet_result(packet,dict(schema='vc6-c.v1',object='edited.obj'))
        e=dict(file='a.cpp',find='old',replace='new',source_sha256=digest(b'old'))
        with self.assertRaises(ValueError):
            anchor(dict(edit=e),{'a.cpp':b'new'})
