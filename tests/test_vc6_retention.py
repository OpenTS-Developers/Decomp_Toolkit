"""Intervention scope and path checks without a compiler."""
import sys
import unittest
from pathlib import Path
from copy import deepcopy

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from vc6_retention import at_site, prefix_matches


class Retention(unittest.TestCase):
    def setUp(self):
        self.site = dict(depth=2, limit=8, args_ok=True, running=100, flags=0, context_path=False, budget=90,
                         name='callee', handle=7, cost=30)
        ancestor = dict(self.site, depth=1, name='outer', handle=3, after_charge=190)
        self.trace = dict(root='caller', cost=50, root_handle=4, terminals=[],
                          sites=[dict(ancestor, parent=None, decision='expanded', after_children=145),
                                 dict(self.site, parent=0, decision='expanded', after_charge=90, after_children=45)])
        self.prior = [ancestor]

    def test_strict_selection(self):
        from vc6_retention import selections, validate_request
        self.trace['sites'][0]['occurrence'] = self.trace['sites'][1]['occurrence'] = 1
        unit = dict(game='g', module_id='m', args=['probe.cpp'], pins={}, inputs={'probe.cpp': 'a'}, preflight=dict(fingerprint='fp'))
        place = dict(owner=4, ordinal=0, call=dict(call=27, source='probe.cpp'))
        view = dict(unit=unit, runs=dict(capture=dict(streams=dict.fromkeys(('ex', 'gl', 'sy', 'in'), 'digest'))),
                    inline=self.trace, association=dict(placements=[place, dict(place, owner=3)]), normalized='hash')
        request = selections(view)[1]
        self.assertEqual(validate_request(request, selections(view)), 1)
        damaged = deepcopy(request)
        damaged['path'][0][1] = True
        with self.assertRaises(ValueError):
            validate_request(damaged, selections(view))
        for obj, field in [(place, 'ordinal'), (place['call'], 'call'), (unit['inputs'], 'probe.cpp')]:
            old = obj[field]
            obj[field] = 9
            with self.assertRaises(ValueError):
                validate_request(request, selections(view))
            obj[field] = old

    def test_candidate(self):
        probe = (self.trace, 1, False)
        self.assertTrue(at_site(probe, [('caller', 50)], 4, self.prior, self.site, False, []))
        for bad in (dict(handle=10), dict(cost=31), dict(depth=3)):
            with self.assertRaises(ValueError):
                at_site(probe, [('caller', 50)], 4, self.prior, dict(self.site, **bad), False, [])
        with self.assertRaises(ValueError):
            at_site(probe, [('caller', 50)], 4, [dict(self.prior[0], after_children=30)], self.site, False, [])
        with self.assertRaises(ValueError):
            at_site(probe, [('caller', 50)], 4, self.prior, self.site, True, [])

    def test_changed_prefix(self):
        altered = deepcopy(self.trace)
        altered['sites'][0]['after_children'] += 10
        self.assertTrue(prefix_matches(self.trace, altered, 1))
        altered['sites'][0]['budget'] += 10
        self.assertFalse(prefix_matches(self.trace, altered, 1))
