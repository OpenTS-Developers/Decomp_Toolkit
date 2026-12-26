"""Exercise symbol permutations on small, synthetic i386 COFF inputs."""
from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import vc6_relink as relink


class Relink(unittest.TestCase):
    def setUp(self):
        # Two sections. References to the first import recur in both sections.
        data = bytearray(100)
        struct.pack_into('<HHIIIHH', data, 0, 332, 2, 0, 150, 4, 0, 0)
        struct.pack_into('<IIH', data, 44, 100, 0, 3)
        struct.pack_into('<IIH', data, 84, 130, 0, 2)
        for offset, index in enumerate((0, 2, 0, 0, 3)):
            data.extend(struct.pack('<IIH', offset * 4, index, 6))
        for name in (struct.pack('<II', 0, 4), b'_other', b'_B@4', b'_C@4'):
            data.extend(struct.pack('<8sIhHBB', name, 0, 0, 0, 2, 0))
        data.extend(struct.pack('<I', 15) + b'__imp__A@4\0')
        self.data = data
        self.imports = {b'_A@4', b'_B@4', b'_C@4'}

    def targets(self):
        names = dict(relink.undefined(self.data))
        return [names[struct.unpack_from('<I', self.data, pos)[0]] for pos in range(104, 150, 10)]

    def test_move_symbols_with_relocations(self):
        before = self.targets()
        order = [b'_C@4', b'_A@4', b'_B@4']
        relink.reorder_imports(self.data, order, self.imports)
        self.assertEqual(list(relink.undefined(self.data)), [(0, b'_C@4'), (1, b'_other'), (2, b'_A@4'), (3, b'_B@4')])
        self.assertEqual(before, self.targets())
        once = bytes(self.data)
        relink.reorder_imports(self.data, order, self.imports)
        self.assertEqual(once, self.data)

    def test_section_order(self):
        self.assertEqual(list(relink.section_imports(self.data, self.imports)), [b'_B@4', b'_A@4', b'_C@4'])

    def test_startup_layout(self):
        names = dict(enumerate(('.CRT$XCA', '.CRT$XCU', '.CRT$XCZ', '.CRT$XTZ', '.data')))
        self.assertEqual(relink.startup_layout({'relink': {}}, names), ({}, []))
        game = {'relink': {'native_crt_sections': True}}
        labels, options = relink.startup_layout(game, names)
        self.assertEqual(labels, {i: names[i] for i in range(4)})
        self.assertEqual(options, ['/merge:.CRT=.data'])
        with self.assertRaises(ValueError):
            relink.startup_layout(game, {1: '.CRT$XCU'})

    def test_initializer_targets(self):
        data = bytearray(140)
        struct.pack_into('<HHIIIHH', data, 0, 332, 3, 0, 182, 2, 0, 0)
        data[20:28] = b'.CRT$XCU'
        struct.pack_into('<IIIIH', data, 36, 12, 140, 152, 0, 3)
        data.extend(bytes(12))
        for field, index in ((0, 0), (4, 1), (8, 0)):
            data.extend(struct.pack('<IIH', field, index, 6))
        for section in (2, 3):
            data.extend(struct.pack('<8sIhHBB', b'_init%d' % section, 0, section, 32, 3, 0))
        data.extend(struct.pack('<I', 4))
        self.assertEqual(relink.initializer_part(data, 1, {2: 'late', 3: 'late'}), 'late')
        for parts in ({2: 'early', 3: 'late'}, {2: 'late'}):
            with self.assertRaises(ValueError):
                relink.initializer_part(data, 1, parts)
        struct.pack_into('<I', data, 162, 0)
        with self.assertRaises(ValueError):
            relink.initializer_part(data, 1, {2: 'late', 3: 'late'})

    def test_no_runtime_replacements(self):
        relink.restore_runtime({}, None, {})
