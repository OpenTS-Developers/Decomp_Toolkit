import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import vc6_suffix


def coff(names):
    """An object with one .bss section and one four-byte variable per name."""
    table, strings = b'', b''
    for index, name in enumerate(names):
        raw = name.encode()
        if len(raw) > 8:
            field = struct.pack('<II', 0, 4 + len(strings))
            strings += raw + b'\0'
        else:
            field = raw.ljust(8, b'\0')
        table += field + struct.pack('<IhHBB', 4 * index, 1, 0, 2, 0)
    section = b'.bss\0\0\0\0' + struct.pack('<IIIIIIHHI', 0, 0, 4 * len(names), 0, 0, 0, 0, 0, 0xC0300080)
    header = struct.pack('<HHIIIHH', 0x14C, 1, 0, 60, len(names), 0, 0)
    return header + section + table + struct.pack('<I', 4 + len(strings)) + strings


class SuffixTests(unittest.TestCase):
    def test_strip_restores_every_kind_of_name(self):
        plain = ['_a', '?BuddyList@@3HA', '_?buffer@?1??Draw@@YIXXZ@4PADA', '_LongEnoughName']
        used = ['_a_zzAB', '?BuddyList_zz0Yx@@3HA', '_?buffer_zzAB@?1??Draw@@YIXXZ@4PADA', '_LongEnoughName_zzQQ']
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'a.obj'
            path.write_bytes(coff(used))
            self.assertEqual(vc6_suffix.strip_object(path), 4)
            self.assertEqual(vc6_suffix.bss_symbols(path), plain)
            self.assertEqual(vc6_suffix.strip_object(path), 0)

    def test_hash_keys(self):
        self.assertEqual(vc6_suffix.hashed_name('?Map@@3VMapClass@@A'), 'Map')
        self.assertEqual(vc6_suffix.hashed_name('_CELL_LEPTON_DIAG'), 'CELL_LEPTON_DIAG')
        self.assertEqual(vc6_suffix.hashed_name('?Count@Thing@@2HA'), '?Count@Thing@@2HA')
        self.assertEqual(vc6_suffix.identifier('_?buffer@?1??Draw@@YIXXZ@4PADA'), 'buffer')

    def test_solve_gives_rising_buckets_in_the_given_order(self):
        names = [f'?Variable{i}@@3HA' for i in range(40)]
        found, missed = vc6_suffix.solve(names, {})
        self.assertFalse(missed)
        order = [vc6_suffix.bucket(f'Variable{i}' + found.get(f'Variable{i}', '')) for i in range(40)]
        self.assertEqual(order, sorted(set(order)))

    def test_fixed_constants_stay(self):
        constant = '_CELL_LEPTON_DIAG'
        names = ['?First@@3HA', constant, '?Last@@3HA']
        found, missed = vc6_suffix.solve(names, {constant: 500})
        self.assertFalse(missed)
        self.assertNotIn('CELL_LEPTON_DIAG', found)
        self.assertLess(vc6_suffix.bucket('First' + found.get('First', '')), 500)
        self.assertGreater(vc6_suffix.bucket('Last' + found.get('Last', '')), 500)

    def test_a_name_shared_with_a_class_is_left_alone(self):
        names = [f'?{name}@@3HA' for name in ('List', 'Queue', 'Alpha', 'Bravo', 'Count', 'Table')]
        names.sort(key=lambda n: -vc6_suffix.bucket(vc6_suffix.hashed_name(n)))
        found, _ = vc6_suffix.solve(names, {}, {'List'})
        self.assertNotIn('List', found)
        self.assertTrue(found)

    def test_a_variable_without_a_symbol_keeps_its_entry(self):
        entries = {'first': '_zzAA', 'gone': '_zzAB', 'removed': '_zzAC'}
        kept = vc6_suffix.nameless(entries, ['_first'], 'static int first;\nstatic int gone;\n')
        self.assertEqual(kept, {'gone': '_zzAB'})

    def test_compiler_variables_get_no_suffix(self):
        for guard in ('_$S199', '_?$S66@?1??Draw@@YIXXZ@4EA'):
            names = sorted(['?Alpha@@3HA', guard, '?Bravo@@3HA', '?Count@@3HA'], key=lambda n: -vc6_suffix.bucket(vc6_suffix.hashed_name(n)))
            found, _ = vc6_suffix.solve(names, {})
            self.assertTrue(found)
            self.assertFalse([name for name in found if '$' in name])


if __name__ == '__main__':
    unittest.main()
