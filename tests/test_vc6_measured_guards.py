import tempfile
import unittest
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))

from vc6_seed import check_seed
from vc6_measured import clean_capture,validate_front,decoration_sources
from vc6_derive import classify,refinement


class Seals(unittest.TestCase):
    def test_seed(self):
        with tempfile.TemporaryDirectory() as d:
            seed=Path(d)/'a123in'
            log=f"fatal error C1083: Cannot open compiler intermediate file: '{seed}': No such file or directory"
            raw=[dict(event='open',path=str(seed)),dict(event='return',result=0)]
            check_seed(log,Path(d),raw)
            for s,p in [(log,raw[:1]), (log,raw+raw), (log,[raw[0],dict(event='return',result=123)]),
                        (log.replace('a123','a456'),raw),(log+' found',raw),('C1083',raw)]:
                with self.assertRaises(ValueError):
                    check_seed(s,Path(d),p)
            seed.write_bytes(b'old')
            with self.assertRaises(ValueError):
                check_seed(log,Path(d),raw)

    def test_import_sources_follow_recipe(self):
        with tempfile.TemporaryDirectory() as d:
            source = Path(d) / 'code'
            recipe = source.parent / 'build.vc6.toml'
            before, after = Path(d) / 'before', Path(d) / 'after'
            before.mkdir()
            after.mkdir()
            def generated():
                return decoration_sources(source, before, after)
            recipe.write_text('game = []\n')
            self.assertEqual(generated(), [])
            recipe.write_text('import_libraries = ["dll/example.def"]\n')
            with self.assertRaisesRegex(ValueError, 'inventory'):
                generated()
            for f in (before, after):
                (f / 'example_decoration.c').write_bytes(b'control')
            self.assertEqual(generated(), ['example_decoration.c'])
            (after / 'example_decoration.c').write_bytes(b'edited')
            with self.assertRaisesRegex(ValueError, 'changed'):
                generated()
            recipe.write_text('game = []')
            with self.assertRaisesRegex(ValueError, 'inventory'):
                generated()
            for bad in ['["test.def","TEST.def"]', '["../bad.def"]', '["wrong.obj"]', '"bad"']:
                recipe.write_text('import_libraries = ' + bad)
                with self.assertRaises(ValueError):
                    generated()

    def test_stray_listing(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)
            (p/'code').mkdir()
            (p/'attempt.json').touch()
            (p/'seal.json').touch()
            spec=dict(probe=True,units=[])
            clean_capture(p,p/'code',{},spec)
            (p/'leak.asm').touch()
            with self.assertRaisesRegex(ValueError,'Unexpected file'):
                clean_capture(p,p/'code',{},spec)

    def test_unknown_nested_field(self):
        b=dict(name='x',handle=10,unique=True,cost=20,formals=0,flags=64,ex=[1,2],count=20,sy=[0,1],
               sy_hash='a',ops='b',opcodes='c',calls=[],lines=[])
        front=dict(schema='vc6-front.v1',streams=dict.fromkeys(('in','ex','gl','sy'),'a'),bodies=[b],
                   framing=dict(observed=False,kinds={'14':1},embedded=[],records=1),total=1,unobserved=0,prelude='d')
        front['streams']=dict.fromkeys(front['streams'],'0'*64)
        front['prelude']='1'*64
        b.update(ops='2'*64,opcodes='3'*64,sy_hash='4'*64)
        validate_front(front)
        for k,bad in [('prelude',{'outcome':True}),('streams',dict(front['streams'],ex=['edited']))]:
            with self.assertRaises(ValueError):
                validate_front(dict(front,**{k:bad}))
        b['edited_decision']='expanded'
        with self.assertRaises(ValueError):
            validate_front(front)

    def test_lexical_traps(self):
        for before,after in [('return leaf(v,p);','returnleaf(v,p)+leaf(v,p);'),
                             ('(a + b) * 2','a + (b * 2)'),('return x;', 'return x + MACRO(v);')]:
            with self.assertRaises(ValueError):
                classify(before,after)
