"""Portable evidence checks, independent of game files and installed compilers."""
from pathlib import Path
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import vc6_diagnose as diag
import vc6_sites as sites
from test_vc6_capture import synthetic


def aligned(*lengths):
    offset = 0
    rows = []
    for length in lengths:
        rows.append(dict(target_offset=offset, base_offset=offset, target_length=length, base_length=length,
                         target='target', base='base', causes=[], change=0))
        offset += length
    return rows


class Evidence(unittest.TestCase):
    def setUp(self):
        self.module = dict(id='u', name='unit', object_path='a.obj')
        self.snapshot = dict(reference=dict(mapping_digest='m', image_sha256='i'), image_base=1)
        self.row = dict(name='f', kind='code', count_symbol=True, disposition='included', unit_id='u', state='exact', id='s')
        summary = dict(analysis_complete=True, dispositions={'included': 1}, states={'exact': 1}, logical_symbols=1)
        unit = dict(**self.module, module_id='u', object_sha256='a', comparison_input_identity='a', summary=summary, diagnostics=[])
        self.report = dict(schema='diffzilla.diff-report', schema_version=5, mode='unit', score_basis='raw',
                           units=[unit], symbols=[self.row], image=dict(base=1, sha256='i'), project=dict(mapping_digest='m', project_digest='p'),
                           settings_sha256='cfg', build_sha256='b', comparison_complete=True, action_required=[], summary=summary)

    def test_partial_or_stale(self):
        diag.validate_unit(self.report, self.module, self.snapshot, 'a')
        for change in (dict(symbols=[]), dict(symbols=[self.row, self.row]), dict(image=dict(base=1, sha256='x')),
                       dict(symbols=[dict(self.row, state='target-only')]), dict(symbols=[dict(self.row, unit_id='other')])):
            with self.assertRaises(ValueError):
                diag.validate_unit(dict(self.report, **change), self.module, self.snapshot, 'a')
        with self.assertRaises(ValueError):
            diag.validate_unit(self.report, self.module, self.snapshot, 'changed')

    def test_project_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            (p / 'project.toml').write_text('v1')
            before = diag.project_hash(p)
            (p / 'project.toml').write_text('v2')
            self.assertNotEqual(before, diag.project_hash(p))

    def test_ambiguous_linkage(self):
        with self.assertRaises(ValueError):
            diag.select_row([self.row, self.row], 'f')

    def test_operand_and_addend(self):
        a, refs, info = sites.coff_body(synthetic(addend=-4), '_caller', 9, 0)
        b, _, _ = sites.coff_body(synthetic(operand=52, addend=-4), '_caller', 9, 0)
        self.assertEqual((refs[4]['addend'], info['auxiliary_size']), (-4, 9))
        self.assertNotEqual(a, b)
        record = dict(id='x', target='s', source='0x104', kind='rel32', observed_target='0x180', state='accepted', addend='-4')
        symbols = {'s': dict(name='callee', rva='0x184')}
        value = sites.binding(bytes(4)+struct.pack('<i', 0x78), 0x401100, 4, record, symbols, {0x401180+4: 1})
        self.assertTrue(value['verified'])
        for key, wrong in [('target', 'missing'), ('addend', '4'), ('observed_target', '0x181'), ('state', 'unbound')]:
            observed = sites.binding(bytes(4)+struct.pack('<i', 0x78), 0x401100, 4, dict(record, **{key: wrong}), symbols, {0x401184: 1})
            self.assertFalse(observed['verified'])

    def test_direct_transfer_and_branch(self):
        rows = aligned(2, 1, 1)
        a, _ = sites.decode(bytes.fromhex('750190c3'), 0, {}, rows, 'target')
        b, _ = sites.decode(bytes.fromhex('750090c3'), 0, {}, rows, 'base')
        changes, _ = sites.compare(a, b, rows)
        self.assertIn('branch destinations differ or unresolved', changes[0]['reasons'])
        _, issues = sites.decode(bytes.fromhex('e8f5000000'), 0, {}, aligned(5), 'target')
        self.assertTrue(any('unbound' in finding for finding in issues))

    def test_simultaneous_losses(self):
        old = [dict(self.row, id='a', state='size-diff'), dict(self.row, id='b'), dict(self.row, id='d', kind='data')]
        new = [dict(self.row, id='a'), dict(self.row, id='b', state='value-diff')]
        result = diag.delta(old, new)
        self.assertEqual(result['exact_lost'], ['b', 'd'])
        self.assertEqual(result['exact_gained'], ['a'])
        self.assertEqual(len(result['changes']), 3)

    def test_polarity(self):
        rows = aligned(2, 1, 1)
        a, _ = sites.decode(bytes.fromhex('750190c3'), 0, {}, rows, 'target')
        b, _ = sites.decode(bytes.fromhex('740190c3'), 0, {}, rows, 'base')
        changes, _ = sites.compare(a, b, rows)
        self.assertIn('branch opcode differs', changes[0]['reasons'])

    def test_basis_and_object(self):
        for basis, digest in [('padding', 'a'), ('raw', 'old')]:
            detail = dict(score_basis=basis, mask_binding=dict(base_input_sha256=digest))
            with self.assertRaisesRegex(ValueError, 'basis or mask'):
                diag.validate_detail(detail, dict(padding_applied=False), 'a', {}, {})

    def test_repeat(self):
        rows = aligned(2, 2)
        a, _ = sites.decode(bytes.fromhex('ffd0ffd0'), 0, {}, rows, 'target')
        b, _ = sites.decode(bytes.fromhex('ffd0ffd0'), 0, {}, rows, 'base')
        _, calls = sites.compare(a, b, rows)
        self.assertEqual([x['repeated'] for x in calls], [True, True])

    def test_placeholders_cannot_hide_target_or_constant(self):
        rows = aligned(3, 5, 1)
        body, refs, _ = sites.coff_body(synthetic(), '_caller', 9, 0)
        changed, other, _ = sites.coff_body(synthetic(operand=52, target=b'_wrong'), '_caller', 9, 0)
        a, _ = sites.decode(body, 0, refs, rows, 'target')
        b, _ = sites.decode(changed, 0, other, rows, 'base')
        changes, _ = sites.compare(a, b, rows)
        self.assertEqual([x['row'] for x in changes], [0, 1])
        self.assertIn('relocation fields, targets or addends differ', changes[1]['reasons'])

    def test_padding_and_view(self):
        rows = [self.row, dict(self.row, id='p', count_symbol=False, kind='padding'),
                dict(self.row, id='v', kind='data', disposition='view', state='target-only')]
        self.report['summary']['dispositions'] = {'included': 2, 'view': 1}
        self.report.update(symbols=rows, score_basis='padding')
        self.assertEqual(diag.validate_unit(self.report, self.module, self.snapshot, 'a')['physical_rows'], 3)
        rows.pop(1)
        with self.assertRaises(ValueError):
            diag.validate_unit(self.report, self.module, self.snapshot, 'a')
