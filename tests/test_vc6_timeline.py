"""Joint root and phase evidence checks without a compiler."""
import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from vc6_timeline import chronology


class Timeline(unittest.TestCase):
    def test_orders(self):
        flags = dict(depth=1, limit=8, running=100, budget=1000, remaining=1, flags=106, args_ok=True)
        expanded = dict(flags, handle=2, name='callee', parent=None, cost=10, occurrence=1, decision='expanded')
        caller = dict(root_handle=1, root='caller', cost=100, sites=[expanded])
        helper = dict(root_handle=2, root='callee', cost=10, sites=[])
        seq = [dict(kind='root', function=[2, 'callee'], cost=10, phase=0),
               dict(kind='begin', function=[2, 'callee'], phase=0),
               dict(kind='end', function=[2, 'callee'], phase=1),
               dict(kind='root', function=[1, 'caller'], cost=100, phase=1),
               dict(flags, kind='gate', function=[1, 'caller'], callee=[2, 'callee'], phase=1)]
        self.assertTrue(chronology(seq, seq, [helper, caller])['visits'][1][0]['optimized_before'])
        for changes in (seq[::-1], seq[:-1], [*seq[:4], dict(seq[-1], depth=2)], seq[:1]+seq[3:],
                        seq[:1]+seq[3:]+seq[1:3], seq[:1]+seq[1:3]*2+seq[3:]):
            with self.assertRaises(ValueError):
                chronology(seq, changes, [helper, caller])
            with self.assertRaises(ValueError):
                chronology(changes, changes, [helper, caller])
