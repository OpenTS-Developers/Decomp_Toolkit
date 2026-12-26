from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from test_vc6_capture import synthetic
from vc6_lab import control
from vc6_variants import classify, inventory, prefixes


class Variants(unittest.TestCase):

    def test_phase_sequence(self):
        from vc6_variants import verify_fixture, align_events
        order = ['@show@4', '@later@4', '@stable@4', '@orders@4']
        events = [dict(name=name, entry=int(i != 0), exit=1, handle=i) for i, name in enumerate(order)]
        case = dict(state='0', events=events, functions=dict.fromkeys(order))
        verify_fixture([case], 'declarations')
        prior = dict(name='prior', handle=7)
        aligned = align_events(events, [prior]+events)
        self.assertEqual(aligned['added'], ['prior'])
        self.assertEqual(set(aligned['delta'].values()), {0})
        with self.assertRaisesRegex(ValueError, 'sequence'):
            verify_fixture([dict(case, events=events[1:])], 'declarations')
        with self.assertRaisesRegex(ValueError, 'prediction'):
            verify_fixture([dict(case, state='first', changed=['@stable@4'])], 'phase')
        events[0]['entry'] = 1
        with self.assertRaisesRegex(ValueError, 'phase'):
            verify_fixture([case], 'declarations')

    def test_shifted_fields(self):
        from vc6_variants import shifted_fields, check_prediction
        baseline = bytes.fromhex('ff 00 01 02 00')
        positions = shifted_fields(baseline, bytes.fromhex('00 01 02 02 00'))
        self.assertEqual(positions, [0, 2])
        check_prediction(baseline, positions, 3, bytes.fromhex('02 01 04 02 00'))
        with self.assertRaises(ValueError):
            check_prediction(baseline, positions, 3, bytes.fromhex('02 01 04 02 01'))
        with self.assertRaises(ValueError):
            shifted_fields(baseline, baseline[:-1])
        with self.assertRaises(ValueError):
            shifted_fields(baseline, bytes.fromhex('00 00 01 02 00'))

    def test_bounds(self):
        for n in (1, 65):
            with self.assertRaises(ValueError):
                prefixes('declarations', n)
        self.assertEqual([x.count('typedef') for _, x in prefixes('declarations', 4)], list(range(4)))

    def test_groups_and_storage(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'unit.obj'
            cases = []
            for state, data in enumerate((synthetic(), synthetic(), synthetic(target=b'_other'), synthetic(addend=-1), synthetic(operand=8))):
                path.write_bytes(data)
                shape = control(path)[2]
                functions, _ = inventory(path, shape)
                cases.append(dict(state=state, functions=functions))
            groups = classify(cases)['_caller']
            self.assertEqual(groups['result'], 'varies')
            self.assertEqual(list(groups['outputs'].values()), [[0, 1], [2], [3], [4]])
            self.assertEqual(classify(cases[:2])['_caller']['result'], 'unchanged in tested states')
            cases[1]['functions'].clear()
            self.assertEqual(classify(cases)['_caller']['result'], 'inconclusive')
            with_data, _ = inventory(path, shape+[('.data', 1, 0x40, 'ff', [])])
            self.assertNotEqual(with_data['_caller']['assembly'], functions['_caller']['assembly'])
