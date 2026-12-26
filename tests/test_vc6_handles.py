"""Synthetic checks of VC6 decoder classification and remap constraints."""
from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import vc6_handles as handles


class Handles(unittest.TestCase):
    def setUp(self):
        # The same integer is a handle and an unrelated field at different decoder returns.
        self.rows = [(1, 0), (1, 76), (1, 213), (2, 213), (3, 65540), (3, 213), (1, 213)]
        self.shifted = [(1, 0), (1, 76), (1, 226), (2, 213), (3, 65553), (3, 226), (1, 226)]
        self.cal = handles.calibrate(self.rows, self.shifted, 65541, 13)

    def test_sites_and_mixed_fields(self):
        self.assertEqual(self.cal['sites'], [1, 3])
        self.assertEqual(self.cal['ids'], [213, 65540])
        shift = handles.plan(self.cal, 65541, 13)
        self.assertEqual(handles.translated(self.rows, shift), self.shifted)
        self.assertEqual(shift['high'], 65554)

    def test_reject_incomplete_or_conflicting_witness(self):
        for bad in (self.shifted[:-1], self.shifted[:-1]+[(9, 226)], self.shifted[:-1]+[(1, 213)],
                    self.shifted[:-1]+[(1, 227)], self.rows):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                handles.calibrate(self.rows, bad, 65541, 13)

    def test_order_and_exclusive_limit(self):
        swapped = self.shifted.copy()
        swapped[4], swapped[5] = swapped[5], swapped[4]
        with self.assertRaises(ValueError):
            handles.calibrate(self.rows, swapped, 65541, 13)
        with self.assertRaises(ValueError):
            handles.calibrate(self.rows, self.shifted, 65540, 13)

    def test_divergence(self):
        before = [(1, 76), (3, 300), (4, 7), (3, 301), (5, 9)]
        after = [(1, 76), (3, 330), (3, 314), (4, 7), (5, 9)]
        found = handles.divergence(before, after, 13)
        self.assertEqual((found['first']['index'], found['first_order']['index'], found['reordered']), (1, 2, True))
        text = handles.explain(handles.ORDER_CHANGED, found)
        for part in (handles.ORDER_CHANGED, '1 of 5', '0x3 value 300 became 0x3 value 330', 'another order', 'ws shift'):
            self.assertIn(part, text)
        found = handles.divergence(self.rows, self.shifted[:-1], 13)
        self.assertEqual((found['first']['index'], found['first']['after'], found['reordered']), (6, None, False))
        self.assertNotIn('another order', handles.explain('Different decoder coverage', found))
        self.assertIsNone(handles.divergence(self.rows, self.shifted, 13)['first'])

    def test_positions(self):
        after = [(k, v+1 if v >= 65540 else v) for k,v in self.rows]
        cal = handles.calibrate(self.rows, after, 65541, 1)
        self.assertEqual(cal['ids'], [65540])
        self.assertEqual(handles.translated(self.rows, handles.plan(cal, 65541, 1)), after)

    def test_only(self):
        shift = handles.plan(self.cal, 65541, 33, [213])
        self.assertGreater(shift['ids'][213], 65541)
        self.assertEqual(shift['ids'][213] % 64, (213+33) % 64)
        self.assertNotIn(65540, shift['ids'])
        for bad in ([], [0], [76], [65541]):
            with self.assertRaises(ValueError):
                handles.plan(self.cal, 65541, 33, bad)

    def test_explicit(self):
        for pairs in ([], [(213, 0)], [(213, 213)], [(213, 65540)], [(76, 65542)],
                      [(213, 65542), (213, 65543)], [(213, 65542), (65540, 65542)], [(213, 0x80000000)]):
            with self.subTest(pairs=pairs), self.assertRaises(ValueError):
                handles.explicit(self.cal, 65541, pairs)
        swap = handles.explicit(self.cal, 65541, [(213, 65540), (65540, 213)])
        self.assertEqual(handles.translated(self.rows, swap)[2:5], [(1, 65540), (2, 213), (3, 213)])
        moved = handles.explicit(self.cal, 65541, [(213, 65543)])
        self.assertEqual(moved['high'], 65544)

    def test_gl(self):
        magic = bytes.fromhex('11860396ba3001')
        self.assertEqual(handles.highwater(magic+struct.pack('<I', 89918)), 89918)
        for data in [magic, bytes(11), magic+bytes(4), magic+struct.pack('<I', 0x400000)]:
            with self.assertRaises(ValueError):
                handles.highwater(data)
