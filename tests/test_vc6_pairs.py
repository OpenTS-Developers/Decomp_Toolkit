"""Private matrix, publication and probe controls."""
import json
from pathlib import Path
import sys
import struct
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import vc6_pairs as pairs
from vc6_expect import evaluate
from test_vc6_capture import synthetic


class Pairs(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()

    def test_interrupted(self):
        spec = dict(cases=[1, 2])

        def abort(index, case):
            if index:
                raise KeyboardInterrupt
            return case

        with self.assertRaises(KeyboardInterrupt):
            pairs.publish_batch(self.root, spec, abort)
        self.assertFalse((self.root/'pairs.json').exists())
        attempt = json.loads((self.root/'attempt.json').read_bytes())
        self.assertEqual(attempt['completed'], [1])
        self.assertEqual(attempt['failed']['kind'], 'KeyboardInterrupt')
        with self.assertRaises(ValueError):
            pairs.publish_batch(self.root, spec, abort)

    def test_immutable_receipt(self):
        spec = dict(cases=[1])
        pairs.publish_batch(self.root, spec, lambda i, case: case)
        path = self.root/'pairs.json'
        before = path.read_bytes()
        with self.assertRaises(ValueError):
            pairs.publish_batch(self.root, dict(cases=[2]), lambda i, case: case)
        self.assertEqual(before, path.read_bytes())

    def test_junction(self):
        original = self.root/'original'
        original.mkdir()
        (original/'unit.cpp').write_text('protected')
        scratch = self.root/'scratch'
        scratch.mkdir()
        link = scratch/'source'
        if sys.platform == 'win32':
            import _winapi
            _winapi.CreateJunction(str(original), str(link))
            self.addCleanup(link.rmdir)
        else:
            link.symlink_to(original, target_is_directory=True)
            self.addCleanup(link.unlink)
        with self.assertRaises(ValueError):
            pairs.private(scratch, link/'unit.cpp').write_text('changed')
        self.assertEqual((original/'unit.cpp').read_text(), 'protected')
        with self.assertRaises(ValueError):
            pairs.private(scratch, scratch/'..'/'original'/'unit.cpp')

    def test_same_score_is_insufficient(self):
        row = dict(name='_caller', base_name='_caller', kind='code', extent_confirmed=True, analysis_complete=True,
                   pairing_rule='exact linkage name', base_bytes=9, strict_percent=99)
        before = pairs.protected_body(synthetic(), row)
        for change in (dict(operand=1), dict(alignment=0), dict(addend=-4), dict(target=b'_other')):
            self.assertNotEqual(before, pairs.protected_body(synthetic(**change), row))
        with self.assertRaises(ValueError):
            pairs.protected_body(synthetic(extent=6), row)

        with self.assertRaises(ValueError):
            pairs.coff_body(synthetic(), '_caller', 9, None)
        changed = bytearray(synthetic())
        changed[79+16] = 3
        self.assertNotEqual(before['storage'], pairs.protected_body(changed, row)['storage'])
        data = bytearray(synthetic())
        struct.pack_into('<IhHBB', data, 79+18*2+8, 1, 1, 0, 3, 0)
        self.assertNotEqual(before['fields'], pairs.protected_body(data, row)['fields'])

    def test_unchanged_control_and_foreign_input(self):
        def bad(index, case):
            return dict(changes={}, same_unit=False)
        with self.assertRaisesRegex(ValueError, 'different controls'):
            pairs.publish_batch(self.root, dict(cases=[{}]), bad, pairs.recheck)
        self.assertFalse((self.root/'pairs.json').exists())
        foreign = self.root/'sibling.h'
        foreign.write_text('other')
        record = dict(unit=dict(source=str(self.root/'code'), preflight=dict(sdk=str(self.root/'sdk')),
                                inputs={str(foreign): pairs.sha(foreign)}))
        with self.assertRaisesRegex(ValueError, 'Foreign'):
            pairs.source_inputs(record)

    def test_replaced_artifact(self):
        ordinary = self.root/'ordinary'
        ordinary.mkdir()
        obj = ordinary/'unit.obj'
        obj.write_bytes(synthetic())
        entry = dict(ordinary=dict(object=pairs.sha(obj)))
        path = self.root/'evidence.json'
        path.write_text(json.dumps(entry))
        obj.write_bytes(synthetic(operand=1))
        with self.assertRaisesRegex(ValueError, 'artifact replaced'):
            pairs.recheck(dict(path=str(self.root), evidence=pairs.sha(path)))

    def test_exact_input_set(self):
        pairs.verify_changes({'x': 1}, {'x': 2}, {'x': [1, 2]})
        with self.assertRaises(ValueError):
            pairs.verify_changes({'x': 1}, {'x': 2, 'header': 1}, {'x': [1, 2]})

    def test_expectations(self):
        spec = dict(schema='vc6-expect.v1', checks=[
            dict(subject='a', kind='same', other='b'), dict(subject='a', kind='different', other='c'),
            dict(subject='a', kind='operation', key='call', count=0), dict(subject='a', kind='cost', key='file:line', count=17),
            dict(subject='c', kind='abstain', reason='unknown target')])
        facts = dict(a=dict(body='one', operations=['push'], operations_complete=True, costs={'file:line': 17}, costs_complete=True),
                     b=dict(body='one'), c=dict(body='other', abstention='unknown target'))
        self.assertTrue(evaluate(spec, facts)['passed'])
        malformed = dict(spec, checks=[dict(subject='a', kind='operation', key=None, count=0)])
        with self.assertRaises(ValueError):
            evaluate(malformed, facts)
        facts['a']['operations'].append('call')
        self.assertFalse(evaluate(spec, facts)['passed'])
        facts['a']['operations_complete'] = False
        with self.assertRaises(ValueError):
            evaluate(spec, facts)
