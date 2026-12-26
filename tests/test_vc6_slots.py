"""Synthetic checks of the VC6 stack slot model."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import vc6_slots as slots


def record(sizes, requests, *, conflicts=(), kinds=None, incoming=(), fpo=True, aligned=False, offsets=None):
    """An observation made from the model itself, with symmetric conflicts."""
    symbols = {}
    for s, size in enumerate(sizes):
        near = sorted({b for a, b in conflicts if a == s} | {a for a, b in conflicts if b == s} | {s})
        symbols[str(s)] = dict(name='v%d' % s, size=size, kind=(kinds or {}).get(s, 4), weight=requests.count(s), conflicts=near,
                               offset=(offsets or {}).get(s, 0))
    result = dict(name='?f', symbols=symbols, requests=[(s, 'src', 1) for s in requests], incoming=list(incoming), fpo=fpo, aligned=aligned)
    names, _, packed = slots.rerun(result, requests)
    return dict(result, order=names, slots=packed['slots'], first=packed['first'])


def everything(n):
    return [(a, b) for a in range(n) for b in range(a+1, n)]


class TestSlots(unittest.TestCase):
    def test_order(self):
        # Size ascending, then weight descending. The first to reach an equal weight stays ahead.
        names, weight = slots.order([0, 1, 2, 1, 0], {0: 4, 1: 4, 2: 1})
        self.assertEqual((names, weight), ([2, 1, 0], {0: 2, 1: 2, 2: 1}))
        self.assertEqual(slots.order([0, 1, 0, 1], {0: 4, 1: 4})[0], [0, 1])

    def test_sharing(self):
        shared = record([4, 4], [0, 1])
        self.assertEqual([s['members'] for s in shared['slots']], [[0, 1]])
        self.assertEqual(shared['slots'][0]['weight'], 2)
        apart = record([4, 4], [0, 1], conflicts=[(0, 1)])
        self.assertEqual([s['members'] for s in apart['slots']], [[0], [1]])
        # A conflict seen from one side is enough.
        apart['symbols']['0']['conflicts'] = [0]
        slots.replay(apart)

    def test_growth(self):
        # A slot grows for a local of at most twice its size.
        self.assertEqual([(s['members'], s['size']) for s in record([4, 8], [0, 1])['slots']], [([0, 1], 8)])
        self.assertEqual([(s['members'], s['size']) for s in record([4, 9], [0, 1])['slots']], [([0], 4), ([1], 9)])

    def test_last_slot_first(self):
        r = record([4, 4, 4], [0, 0, 0, 1, 1, 2], conflicts=[(0, 1)])
        self.assertEqual([s['members'] for s in r['slots']], [[0], [1, 2]])

    def test_parameter_home(self):
        kinds, incoming = {0: slots.PARAMETER}, [(0, 4)]
        reused = record([4, 4], [0, 1], kinds=kinds, incoming=incoming)
        self.assertEqual((reused['first'], [s['members'] for s in reused['slots']]), (1, [[0, 1]]))
        self.assertEqual(record([4, 4], [0, 1], kinds=kinds, incoming=incoming, aligned=True)['slots'][1]['members'], [1])
        # The home does not grow, whatever the lowered parameter size.
        self.assertEqual([s['members'] for s in record([6, 6], [0, 1], kinds=kinds, incoming=incoming)['slots']], [[0], [1]])

    def test_retry(self):
        # From 0x70 raw bytes a frame without EBP is packed again without parameter homes.
        kinds, incoming = {0: slots.PARAMETER}, [(0, 4)]
        for size, first in ((0x6c, 1), (0x70, 0)):
            r = record([4, 4, size], [0, 1, 2], kinds=kinds, incoming=incoming, conflicts=[(1, 2)])
            self.assertEqual(r['first'], first)
        r = record([4, 4, 0x70], [0, 1, 2], kinds=kinds, incoming=incoming, conflicts=[(1, 2)], fpo=False)
        self.assertEqual(r['first'], 1)

    def test_density(self):
        # The larger local is denser, but only a frame above 0x80 raw bytes is sorted.
        for size, expected in ((0x7c, [[0], [1]]), (0x80, [[1], [0]])):
            r = record([4, size], [0]+[1]*64, conflicts=[(0, 1)])
            self.assertEqual([s['members'] for s in r['slots']], expected)

    def test_replay_rejects(self):
        r = record([4, 4, 8], [0, 1, 1, 2], conflicts=everything(3))
        slots.replay(r)
        for change in (dict(order=[0, 1, 2]), dict(first=1), dict(slots=r['slots'][::-1])):
            with self.assertRaises(ValueError):
                slots.replay(dict(r, **change))
        r['symbols']['0']['weight'] = 5
        with self.assertRaises(ValueError):
            slots.replay(r)

    def test_search(self):
        r = record([4, 4], [0, 0, 1], conflicts=[(0, 1)])
        answer = slots.solve(r, [(1, 0)])
        self.assertTrue(answer['exhausted'])
        self.assertIn({'1': 2}, [x['changes'] for x in answer['found']])
        self.assertTrue(all(x['same_sharing'] for x in answer['found']))
        self.assertEqual(slots.solve(record([4, 0x40], [0, 1], conflicts=[(0, 1)]), [(1, 0)])['found'], [])

    def rows(self, *items):
        return [dict(target='000000: '+a, base='000000: '+b, base_source_line=line) for a, b, line in items]

    def test_retail(self):
        # Depth 32: locals at -8 and -4 appear at esp+0x18 and esp+0x1c.
        r = record([4, 4], [0, 0, 1], conflicts=[(0, 1)], offsets={0: -8, 1: -4})
        r['requests'] = [(0, 'dst', 1), (0, 'src', 2), (1, 'src', 3)]
        same = self.rows(('mov eax, [esp+0x18]', 'mov eax, [esp+0x18]', 1), ('mov eax, [esp+0x1c]', 'mov eax, [esp+0x1c]', 3))
        self.assertFalse(any(x['moved'] for x in slots.compare(r, slots.retail_offsets(r, same))['locals']))
        swapped = self.rows(('mov eax, [esp+0x1c]', 'mov eax, [esp+0x18]', 1), ('mov [esp+0x18], ecx', 'mov [esp+0x1c], edx', 3),
                            ('mov eax, [esp+0x1c]', 'mov eax, [esp+0x18]', 2))
        found = slots.compare(r, slots.retail_offsets(r, swapped))
        self.assertEqual([(x['name'], x['retail']) for x in found['locals']], [('v0', [[-4, 2]]), ('v1', [[-8, 1]])])
        self.assertEqual((found['wanted'], found['split'], found['merged']), ([(1, 0)], [], []))

    def test_retail_frame(self):
        # Retail reserves 8 more bytes. The same ESP displacement is then 8 bytes lower and a displacement 8 higher has not moved.
        r = record([4, 4], [0, 1], conflicts=[(0, 1)], offsets={0: -8, 1: -4})
        r['requests'] = [(0, 'dst', 1), (1, 'src', 3)]
        rows = [dict(target='000000: sub esp, 0x10', base='000000: sub esp, 0x8', base_source_line=1)]
        rows += self.rows(('mov eax, [esp+0x18]', 'mov eax, [esp+0x18]', 1), ('mov eax, [esp+0x24]', 'mov eax, [esp+0x1c]', 3))
        found = slots.compare(r, slots.retail_offsets(r, rows))
        self.assertEqual([x['retail'] for x in found['locals']], [[[-16, 1]], [[-4, 1]]])
        rows[0]['base'] = '000000: push ecx'
        self.assertEqual(dict(slots.retail_offsets(r, rows)), {})

    def test_retail_parameter(self):
        # A local in the home of the first parameter. Without EBP it is 4 bytes above the entry stack pointer, not 8.
        r = record([4], [0], offsets={0: 8})
        r['requests'] = [(0, 'dst', 1)]
        rows = self.rows(('mov eax, [esp+0x24]', 'mov eax, [esp+0x24]', 1))
        self.assertEqual([(slots.place(dict(r, fpo=f), 0), slots.compare(dict(r, fpo=f), slots.retail_offsets(dict(r, fpo=f), rows))['locals'][0]['moved'])
                          for f in (True, False)], [(4, False), (8, False)])

    def test_retail_ambiguity(self):
        # Two occupants of one slot at the same line give no vote. A changed instruction is not evidence.
        r = record([4, 4], [0, 1], offsets={0: -4, 1: -4})
        both = self.rows(('mov eax, [esp+0x8]', 'mov eax, [esp+0x4]', 1))
        self.assertEqual(dict(slots.retail_offsets(r, both)), {})
        self.assertEqual(slots.pairs_of(self.rows(('lea eax, [esp+0x8]', 'mov eax, [esp+0x4]', 1))), [])
        self.assertEqual(slots.pairs_of(self.rows(('mov eax, [ebp+0x8]', 'mov eax, [esp+0x8]', 1))), [])

    def test_corresponding(self):
        # Only the displacement and the choice of general registers may differ.
        def same(a, b):
            return bool(slots.pairs_of(self.rows((a, b, 1))))
        self.assertTrue(same('mov eax, dword ptr [esp+0x10]', 'mov ecx, dword ptr [esp+0x20]'))
        self.assertTrue(same('cmp dword ptr [esp+0x10], ?ax@@3HA', 'cmp dword ptr [esp+0x20], ?ax@@3HA'))
        for a, b in (('mov eax, dword ptr [esp+0x10]', 'mov dword ptr [esp+0x20], eax'),
                     ('movzx eax, byte ptr [esp+0x10]', 'movzx ecx, word ptr [esp+0x20]'),
                     ('mov ax, word ptr [esp+0x10]', 'mov eax, dword ptr [esp+0x20]'),
                     ('cmp dword ptr [esp+0x10], 0x1', 'cmp dword ptr [esp+0x20], 0x8'),
                     ('mov dword ptr [esp+0x10], ?a@@3HA', 'mov dword ptr [esp+0x20], ?b@@3HA'),
                     ('mov eax, dword ptr [esp+ecx*4+0x10]', 'mov eax, dword ptr [esp+ecx*2+0x20]'),
                     ('mov eax, dword ptr [esp+ecx*4+0x10]', 'mov eax, dword ptr [esp+0x20]')):
            self.assertFalse(same(a, b), (a, b))

    def test_reservation(self):
        def growth(a, b):
            return slots.frame_growth([dict(target='000000: '+x) for x in a]+[dict(base='000000: '+x) for x in b])
        self.assertEqual(growth(['sub esp, 0x10', 'call f', 'sub esp, 0xc'], ['sub esp, 0x8', 'call f', 'sub esp, 0x20']), 8)
        self.assertIsNone(growth(['push ecx', 'call f', 'sub esp, 0xc'], ['sub esp, 0xc', 'call f']))
        self.assertEqual(growth(['mov eax, 0x2010', 'call __chkstk'], ['mov eax, 0x2000', 'call __chkstk']), 16)

    def test_single_access(self):
        r = record([4, 4], [0, 1], conflicts=[(0, 1)], offsets={0: -8, 1: -4})
        r['requests'] = [(0, 'dst', 1), (0, 'src', 2), (1, 'src', 3)]
        rows = [('mov eax, [esp+0x1c]', 'mov eax, [esp+0x18]', 1), ('mov eax, [esp+0x18]', 'mov eax, [esp+0x1c]', 3),
                ('mov eax, [esp+0x1c]', 'mov eax, [esp+0x18]', 2)]
        found = slots.compare(r, slots.retail_offsets(r, self.rows(*rows)))
        self.assertEqual(([x['single'] for x in found['locals']], found['tentative']), ([False, True], [(1, 0)]))
        found = slots.compare(r, slots.retail_offsets(r, self.rows(*rows, rows[1])))
        self.assertEqual(found['tentative'], [])


if __name__ == '__main__':
    unittest.main()
