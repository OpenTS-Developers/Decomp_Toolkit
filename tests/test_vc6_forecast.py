"""Bounded predictor tests with constructed EX fragments."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from vc6_forecast import compatible, predict, assess


class Forecast(unittest.TestCase):
    def test_change_and_transitive_caller(self):
        def bodies(value, info=1):
            return {1: dict(name='a', ops=[(3, 5, 0x4f, info, [1]), (5, 9, 0x33, None, [(0x2041, value)])]),
                    2: dict(name='b', ops=[(9, 12, 0x26, None, [1])]),
                    3: dict(name='c', ops=[(12, 15, 0x26, None, [2])])}, []
        self.assertEqual(compatible(bodies('01'), bodies('02')), dict(changed=[1], affected=[1, 2, 3]))
        self.assertIsNone(compatible(bodies('01'), bodies('02', 3)))

    def test_unknown_and_false_agreement(self):
        a = dict(functions=dict(one=dict(code='a'), two=dict(code='b')))
        b = dict(functions=dict(one=dict(code='c'), two=dict(code='b')))
        combined = predict([a], [(a, []), (b, [])])
        self.assertEqual(combined['one']['effect'], 'unknown')
        guesses = predict([a], [(b, [])])
        truth = dict(one=dict(code='d'), two=dict(code='q'))
        result = assess(guesses, truth)
        self.assertEqual(result['true_positive'], ['one'])
        self.assertEqual(result['false_negative'], ['two'])
        self.assertEqual(result['wrong_output'], ['one', 'two'])
        self.assertEqual(assess(predict([a], []), truth)['unsupported'], ['one', 'two'])
