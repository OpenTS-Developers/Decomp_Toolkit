from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from vc6_sites import decode
from vc6_flow import summarize, compare_flow
from test_vc6_diagnose import aligned


def sample(*parts):
    rows = aligned(*(len(s)//2 for s in parts))
    code = bytes.fromhex(''.join(parts))
    return decode(code, 0, {}, rows, 'target')[0]


class Flow(unittest.TestCase):
    def test_stack_anchors(self):
        # A saved frame pointer, local home, read, overwrite, alignment and call.
        code = sample('55', '8bec', '83ec10', '8945fc', '8b4dfc', '8945fc', '83e4f8', '89442404', 'ffd0', '8b442404', 'c3')
        summary = summarize(code)
        a, b, c, d, e = summary['stack']
        self.assertEqual(a['entry_relative'], -8)
        self.assertEqual(a['reachable_reads'], [b['offset']])
        self.assertIn(c['offset'], a['stopped_at'])
        self.assertIsNone(d['entry_relative'])
        self.assertEqual((d['anchored_offset'], e['anchored_offset']), (4, 4))
        self.assertNotEqual(d['anchor_after'], e['anchor_after'])
        self.assertFalse(d['reachable_reads'])

    def test_unknown_stack_and_implicit_overwrite(self):
        for middle in ('51', '89048c'):
            code = sample('894424fc', middle, '8b1424', 'c3')
            first = summarize(code)['stack'][0]
            self.assertEqual(first['reachable_reads'], [])
            self.assertEqual(first['stopped_at'], [4])
        self.assertIsNone(summarize(sample('8f0424', 'c3'))['stack'][0]['entry_relative'])
        a = sample('ffd0', '8b0424', 'c3')
        b = sample('ffd1', '8b0424', 'c3')
        self.assertEqual(compare_flow(a, b)['uncertain_anchor_rows'], [1])

    def test_adjacent_reordering(self):
        a = sample('895c2418', '85f6', 'c3')
        b = sample('85f6', '895c2418', 'c3')
        self.assertEqual(compare_flow(a, b)['adjacent_reorders'][0]['offset'], 0)

    def test_local_call_and_flags(self):
        code = sample('e801000000', '90', 'c3')
        from vc6_flow import graph
        self.assertEqual(graph(code)[0][0], [5])
        cmp_inc = sample('39d8', '41', '7201', '90', 'c3')
        branch = summarize(cmp_inc)['branches'][0]
        self.assertEqual(branch['last_eflags_write'], 2)
        self.assertNotIn('flag_writer', branch)

    def test_join(self):
        code = sample('7501', '50', '8b0424', 'c3')
        out = summarize(code)
        self.assertEqual(out['branches'][0]['edges'], [3, 2])
        self.assertIsNone(out['stack'][0]['anchored_offset'])

    def test_first_changed_store(self):
        a = sample('8be9', '8b4504', '33db', '895c2418', 'c3')
        b = sample('8be9', '8b4504', '33db', '895c241c', 'c3')
        first = compare_flow(a,b)['first_stack_change']
        self.assertEqual(first['row'], 3)
        self.assertEqual(first['target'][0]['local_register_writes'], {'ebx': 5})
