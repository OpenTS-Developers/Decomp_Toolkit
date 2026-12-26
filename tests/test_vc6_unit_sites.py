"""Cross-check independent list, terminal and visit evidence."""
import unittest
from pathlib import Path
import sys
import copy

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from vc6_unit_sites import combine_unit
from vc6_targets import summarize
from vc6_callmap import validate_identity


def runs():
    a = dict(root='name', root_handle=1, cost=10, sites=[], lists=[], finish=None, terminals=[])
    b = dict(a, finish=[0, 10])
    c = dict(b, lists=[0])
    return [dict(roots=[copy.deepcopy(r)], events=i+1) for i, r in enumerate([a, b, c])]


class UnitVisits(unittest.TestCase):
    def test_empty_and_missing(self):
        trial = runs()
        trial[2]['events'] += 1
        with self.assertRaises(ValueError):
            combine_unit(trial)
        combined = combine_unit(runs())
        self.assertTrue(combined['roots'][0]['empty_enumeration'])
        for key, value in (('root_handle', 2), ('finish', [1, 10]), ('lists', []), ('lists', [128])):
            trial = runs()
            trial[2]['roots'][0][key] = value
            with self.assertRaises(ValueError):
                combine_unit(trial)

    def test_initializers(self):
        record = dict(name='$E25', cost=19)
        validate_identity(record, '_$E25', 19)
        for name in ('_$E20', '$E20', '__$E25'):
            with self.assertRaises(ValueError):
                validate_identity(record, name, 19)

    def test_repeated_and_ambiguous_transfers(self):
        target = dict(verified=True, kind='rel32', addend=0, name='fn')
        call = dict(kind='call', direct=True, target=target)
        entry = dict(transfer=call, offset=3, raw='e800000000', block=0, preceding_context=[], following=[])
        def row(i, **opts):
            return dict(row=i, base=None, target=dict(entry, offset=5*i, transfer=dict(call, **opts)))
        rows = [row(0), row(1), row(2, direct=False), row(3, target=dict(target, shared_address=True)),
                row(4, kind='external jump or indirect dispatch'), row(5, target=dict(target, addend=4))]
        result = summarize(dict(sites=[]), rows)
        self.assertEqual(len(result['unresolved']), 4)
        self.assertEqual(result['by_name']['fn']['review'], 'repeated occurrences')
        self.assertEqual(len(result['by_name']['fn']['retail']), 2)
        collision = [row(i, target=dict(target, symbol_id=str(i))) for i in [1, 2]]
        self.assertEqual(summarize(dict(sites=[]), collision)['by_name']['fn']['review'], 'conflicting symbol identities')
