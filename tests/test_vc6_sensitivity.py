import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import vc6_sensitivity as S


class SensitivityTests(unittest.TestCase):
    def test_baseline_required(self):
        for replay in (False,True):
            self.assertRegex(S.assess(dict(replay=replay),False),'^stop: .*ws shift')
        self.assertRegex(S.assess(dict(replay=False),True),'^stop: .*ws shift')
        self.assertIn('verified',S.assess(dict(replay=True),True))

    def test_caller_independent_of_unit(self):
        a = dict(state='value-diff',confirmed=True,fields=[],first=[1],issues=[])
        b = dict(a,state='exact',first=[])
        self.assertFalse(S.compare(b'a',b'a',a,a)['changed'])
        self.assertIn('reaches exact',S.compare(b'a',b'b',a,b)['status'])
        self.assertIn('unresolved',S.compare(b'a',b'b',a,dict(b,confirmed=False))['status'])
        self.assertIn('unresolved',S.compare(b'a',b'b',a,dict(b,issues=['alias']))['status'])
        r = S.compare(b'a',b'a',a,dict(a,fields=[[0,'other','rel32',-1]]))
        self.assertTrue(r['changed'] and r['fields_changed'])
        self.assertEqual(S.compare(b'abc',b'ax',a,a)['different_bytes'],2)

    def test_local_identity(self):
        import struct
        data = bytearray(38)
        struct.pack_into('<II',data,8,20,1)
        struct.pack_into('<IhHB',data,28,102,4,0,6)
        ref = dict(symbol_index=0,name='$L8',kind='dir32',addend=0)
        def field():
            return S.field_identity(data,{1:ref},4,100,10)
        before = field()
        ref['name'] = '$L9'
        self.assertEqual(field(),before)
        struct.pack_into('<I',data,28,104)
        self.assertNotEqual(field(),before)
        struct.pack_into('<I',data,28,110)
        self.assertTrue(field()[1])

    def test_stale_trace_and_missing_witness(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d).resolve()
            with self.assertRaises(FileNotFoundError):
                S.ordinary(root,'witness',33,{})
            (root/'trace.json').write_text('{"object":"bad"}')
            (root/'trace.obj').write_bytes(b'changed')
            with self.assertRaisesRegex(ValueError,'Changed decoder'):
                S.observation(root)

    def test_only_archived_intervention_allowed(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d).resolve()
            h = root/'saved.h'
            h.write_bytes(b'typedef int DiagnosticHandle0; ')
            p = dict(game='ra2',module='code/example',module_id='x',source='src',preflight={},pins={},inputs={'a':'1'},args=['/Fo','source'])
            key = str(root/'prefix.h')
            q = dict(p,args=['/FI'+key,*p['args']],inputs={'a':'1',key:S.sha(h)})
            S.intervention(q,p,h,root,1)
            for bad in [dict(q,module='other'),dict(q,args=p['args']),dict(q,inputs={'a':'2',key:S.sha(h)})]:
                with self.assertRaises(ValueError):
                    S.intervention(bad,p,h,root,1)
            h.write_bytes(b'')
            with self.assertRaises(ValueError):
                S.intervention(q,p,h,root,1)
