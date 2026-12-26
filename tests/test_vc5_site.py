from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import vc5_site as D


def row(va, name='test'):
    return dict(name=name,base_name=name,kind='code',count_symbol=True,unit_id='a',source_module_id='a',state='exact',
                pairing_rule='exact linkage name',target_va=va,disposition='included',mapping_causes=0,
                base_bytes=4,target_bytes=4,extent_confirmed=True)


class VC5SiteTests(unittest.TestCase):
    def test_control_selection(self):
        rows = [row(100),row(90,'second'),row(110),row(90,'first'),dict(row(99),extent_confirmed=False)]
        self.assertEqual(D.nearby(rows,rows[0])['name'],'first')
        with self.assertRaises(ValueError):
            D.nearby(rows[:1],rows[0])
        with self.assertRaises(ValueError):
            D.select_row(rows,'test')

    def test_wrong_owner_and_extent(self):
        D.confirm(row(1),dict(id='a'),'a')
        D.confirm(dict(row(1),unit_id='split'),dict(id='a'),'split')
        for change in (dict(unit_id='other'),dict(source_module_id='other'),dict(member_id='folded'),dict(extent_confirmed=False),dict(base_name='alias'),dict(mapping_causes=1)):
            with self.assertRaises(ValueError):
                D.confirm(dict(row(1),**change),dict(id='a'),'a')

    def test_missing_binding_or_control(self):
        site = dict(changes=[],target_refs={},base_refs={})
        ok = dict(row=row(1),issues=[],changed_rows=[],site=site)
        self.assertFalse(D.finish(dict(caller=ok,control=ok)))
        self.assertTrue(D.finish(dict(caller=dict(ok,issues=['ambiguous']),control=ok)))
        self.assertTrue(D.finish(dict(caller=ok,control=dict(ok,changed_rows=[{}]))))

        ref = dict(name='field',kind='dir32',addend=1)
        for change in (dict(changes=[1]),dict(target_refs={0:ref}),dict(target_refs={0:ref},base_refs={0:dict(ref,addend=2)})):
            self.assertTrue(D.finish(dict(caller=ok,control=dict(ok,site=dict(site,**change)))))

    def test_recursive_branch_and_embedded_bytes(self):
        r = D.context(bytes.fromhex('eb029090c3'),[dict(base_offset=i) for i in [0,2,4]],'base')
        self.assertEqual(r[0]['successors'],[4])
        self.assertTrue(r[1]['unknown'])
        self.assertEqual(r[2]['mnemonic'],'ret')

    def test_stale_detail(self):
        with self.assertRaisesRegex(ValueError,'mask input'):
            D.validate_detail(dict(score_basis='raw',mask_binding=dict(base_input_sha256='old')),
                              dict(padding_applied=False),'new',{}, {})
