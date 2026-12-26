"""Conservative stack and CodeView relationship tests."""
import unittest
from unittest.mock import patch
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import vc6_frame_model as frames
import vc6_codeview as cv
from vc6_probes import compare_code, disasm
from vc6_flow import summarize


class TestFrames(unittest.TestCase):
    def test_return_extent(self):
        self.assertEqual(frames.exits(bytes.fromhex('7403c21000c21000'))['popped'], 16)
        with self.assertRaisesRegex(ValueError, 'Relocated'):
            frames.exits(bytes.fromhex('e900000000c3'), [1])
        for payload in ('7403c21000c21400', 'ffe0', '7401c2', 'ebfe'):
            with self.assertRaises(ValueError):
                frames.exits(bytes.fromhex(payload))

    def test_sidecar(self):
        p = dict(name='?f', target=dict(extent=5, storage=2))
        ref = dict(kind='rel32', name='n', addend=-4, binding=(32, 2, False, 0))
        control = (p, b'hello', {1: ref})
        compare_code(control, control)
        for variation in ((p, b'hello', {1: dict(ref, binding=(32, 3, True, None))}),
                          (p, b'hallo', {1: ref}), (p, b'hello', {1: dict(ref, addend=0)}),
                          (p, b'hello', {1: dict(ref, name='q')})):
            with self.assertRaises(ValueError):
                compare_code(control, variation)
        with patch.object(cv, 'sha', side_effect=['x', 'old']):
            with self.assertRaisesRegex(ValueError, 'Stale'):
                cv.load(None, None, dict(object='x', pdb='new'), '?f')

    def test_bounds_and_types(self):
        self.assertEqual(cv.describe({}, 0x74)['width'], 4)
        for blob in (b'!', b'\x08\0\x01\0', b'\x01\0\0\0'):
            with self.assertRaises(ValueError):
                list(cv.records(blob, 0))
        with self.assertRaisesRegex(ValueError, 'outside'):
            cv.describe({}, 4096)

    def test_alias_or_join(self):
        def reads(hexstr):
            ins = disasm(bytes.fromhex(hexstr), {})
            state = summarize(ins)
            return frames.direct_ranges(ins, state)[0]
        self.assertEqual(reads('8904248b1424c3')['reads'], [3])
        self.assertEqual(reads('890424668b1424c3')['reason'], 'overlap')
        self.assertEqual(reads('89042489018b1424c3')['reason'], 'indirect memory')
        self.assertFalse(reads('8904247401908b1424c3')['reads'])
        body = bytes.fromhex('8904248d4424018b1424c3')
        proc = dict(flags=0, unsupported=[], fpo=None, variables=[])
        view = frames.observed_slots(proc, body, summarize(disasm(body, {}))['stack'])
        self.assertTrue(view['slots'][0]['address_taken'])

    def test_stack_unknown(self):
        self.assertIsNone(frames.origin(dict(unsupported=[], flags=1), b'\x90'))
        body = bytes.fromhex('558bec83e4f0890424c3')
        m = disasm(body, {})
        self.assertEqual(summarize(m)['stack'][0]['entry_relative'], None)
        m = disasm(bytes.fromhex('83ec10890424c3'), {})
        with self.assertRaises(ValueError):
            frames.walk(m, normal_returns={3: 16})
