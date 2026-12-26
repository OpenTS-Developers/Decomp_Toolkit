import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from vc6_routing import immediate, route, scan


class Detector(unittest.TestCase):
    def test_signed_and_binding(self):
        def side(code):
            return dict(hex=code, bindings=[])
        a = side('83f9ff')
        self.assertEqual(immediate(a, side('81f9ffffffff'))['status'], 'no_hit')
        self.assertEqual(immediate(a, side('81f9ff000000'))['values'], [0xffffffff,255])
        self.assertEqual(immediate(a, side('81f8ff000000'))['status'], 'excluded')
        self.assertEqual(immediate(a, dict(a, bindings=[1]))['status'], 'excluded')
        self.assertEqual(immediate(a, dict(a, bindings=None))['status'], 'unknown')
        self.assertEqual(immediate(a, side('83f9'))['status'], 'unknown')


    def test_sweep_and_ambiguity(self):
        def row(code):
            return {0:dict(raw=code, offset=0, op='cmp')}
        rows = [dict(target_offset=0, base_offset=0)]
        result = scan(row('83f901'), row('83f902'), rows, {}, {})
        self.assertEqual(result['counts'], {'hit':1})
        site = dict(immediates=result, transfers=[])
        args = ['ra2', 'code/example', '?test@@', 'old']
        self.assertEqual(route(site, ['partial unit'], *args)['kind'], 'operand')
        self.assertEqual(route(site, ['unconfirmed extent'], *args)['confidence'], 'unknown')
        self.assertEqual(scan(row('83f901'), {}, rows, {}, {})['counts'], {'unknown':1})
        site.update(immediates={'hits':[]}, flow={'first_stack_change':{'offset':4}, 'adjacent_reorders':[]})
        self.assertIn("--diagnosis 'old'", route(site, [], *args)['command'])
        event = dict(direct=True, kind='call', target=dict(kind='rel32', verified=True, name='test'))
        site['transfers'] = [dict(target=dict(transfer=event), base=None, row=1, repeated=True)]
        self.assertEqual(route(site, [], *args)['kind'], 'call boundary')
        site['transfers'][0]['base'] = dict(transfer=dict(event, target=dict(event['target'])))
        event['target']['shared_address'] = True
        self.assertIn("--source 'private'", route(site, [], *args[:-1], None, 'private')['command'])
        self.assertEqual(route(site, [], *args)['kind'], 'frame or order')
