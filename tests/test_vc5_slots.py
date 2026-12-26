"""Synthetic checks of the VC5 stack slot report."""
from pathlib import Path
import struct
import sys
import types
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_vc6_slots as vc6
import vc5_slots
import vc6_slots
import ws


def coff(*symbols):
    """An object with only a symbol table. Each symbol is (name, section, type, auxiliary records)."""
    table, strings, count = b'', b'', 0
    for name, section, kind, aux in symbols:
        raw = name.encode()
        if len(raw) > 8:
            raw, strings = struct.pack('<II', 0, 4+len(strings)), strings+raw+b'\0'
        table += struct.pack('<8sIhHBB', raw, 0, section, kind, 2, len(aux))+b''.join(aux)
        count += 1+len(aux)
    return struct.pack('<HHIII', 0x14c, 0, 0, 16, count)+table+struct.pack('<I', 4+len(strings))+strings


def two(fpo, first, second):
    """Two locals in separate slots at the given offsets, each read once."""
    r = vc6.record([4, 4], [0, 1], conflicts=[(0, 1)], fpo=fpo, offsets={0: first, 1: second})
    return dict(r, requests=[(0, 'src', 1), (1, 'src', 3)])


class TestVC5Slots(unittest.TestCase):
    def test_hooks(self):
        self.assertEqual(set(vc5_slots.SlotTrace.signatures), {vc5_slots.SlotTrace.count, vc5_slots.SlotTrace.add, vc5_slots.SlotTrace.placed,
                                                               vc5_slots.SlotTrace.end})
        # VC5 passes the context and the FPO argument in the other order.
        old, new = vc6_slots.SlotTrace, vc5_slots.SlotTrace
        self.assertEqual((new.context_at, new.fpo_at), (old.fpo_at, old.context_at))

    def test_direction(self):
        for fpo, offsets in ((True, (-8, -4)), (False, (-4, -8))):
            vc5_slots.replay(two(fpo, *offsets))
            with self.assertRaisesRegex(ValueError, 'Slot offsets'):
                vc5_slots.replay(two(fpo, *offsets[::-1]))

    def test_defined(self):
        link = struct.pack('<I14x', 2)
        line = struct.pack('<4xH12x', 973)
        data = coff(('_f', 1, 32, [link]), ('.bf', 1, 0, [line]), ('?long_static_name@@YAXXZ', 1, 32, []), ('_import', 0, 32, []), ('_data', 2, 0, []))
        self.assertEqual(vc5_slots.defined(data), {'_f': 973, '?long_static_name@@YAXXZ': None})

    def rows(self, *items):
        return [dict(target=a and '000000: '+a, base=b and '000000: '+b, base_source_line=line) for a, b, line in items]

    def test_refused(self):
        r = two(True, -8, -4)
        good = self.rows(('mov eax, [esp+0x18]', 'mov ecx, [esp+0x1c]', 10), (None, 'nop', 11))
        self.assertIsNone(vc5_slots.refused(r, good, 10))
        self.assertIn('first line', vc5_slots.refused(r, good, 9))
        self.assertIn('Only 1 of 3', vc5_slots.refused(r, good+self.rows(('inc eax', 'dec eax', 12)), 10))
        shared = vc6.record([4, 8], [0, 1], fpo=False, offsets={0: -4, 1: -8})
        self.assertIn('different offsets', vc5_slots.refused(shared, good, 10))

    def test_order_with_ebp(self):
        # Retail exchanges the two. With EBP the lower address belongs to the later slot.
        for fpo, a, b in ((True, -8, -4), (False, -4, -8)):
            at = {-8: '[ebp-0x8]', -4: '[ebp-0x4]'} if not fpo else {-8: '[esp+0x18]', -4: '[esp+0x1c]'}
            rows = self.rows(('mov eax, '+at[b], 'mov eax, '+at[a], 10), ('mov eax, '+at[a], 'mov eax, '+at[b], 12))
            found = vc5_slots.compare(two(fpo, a, b), rows)
            self.assertEqual(found['wanted'], [(1, 0)])
            self.assertEqual([x['lines'] for x in found['locals']], [{b: [10]}, {a: [12]}])

    def test_choice(self):
        for compiler, expected in (('vc5', vc5_slots), ('vc6', vc6_slots)):
            with mock.patch('ws_toolchain.spec', return_value=(compiler,)), mock.patch.object(ws.ws_paths, 'games', return_value=['g']), \
                    mock.patch.object(expected, 'main', return_value=7) as main:
                self.assertEqual(ws.cmd_slots(types.SimpleNamespace(rest=['g', 'code/x'])), 7)
                main.assert_called_once_with(['g', 'code/x'])


if __name__ == '__main__':
    unittest.main()
