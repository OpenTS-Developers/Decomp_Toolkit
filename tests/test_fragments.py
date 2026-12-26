from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import fragments as F
import fragment_extract as E
import helper_search as S
import helper_tree as H


def unit(file, definitions):
    functions = []
    for line, (name, body) in enumerate(definitions, 1):
        tree = ('{}', '', *body)
        f = H.Function(name, name, '', file, line, line, 'FUNCTION_DECL', False, False, False, [], 'int', tree,
                       f'{file}:{line}:usr:{name}')
        functions.append(dict(vars(f), spans=[[line,line+1,line,line] for _ in S.walk(tree)]))
    return dict(module=file, functions=functions, rejected=[], extra=[], diagnostics=[], source=' abcdefghi', nodes=20, different=[])


class FragmentTests(unittest.TestCase):
    def test_vc5_temp_budget(self):
        base = Path.cwd()
        with patch.object(E.ws_paths,'temp_base',return_value=base), patch.object(E.ws_paths,'TEMP_BUDGET',len(str(base/'hs'))+16):
            worker = 'longworkerabcdef'
            self.assertEqual(E.vc5_temp(worker),base/('hs'+worker))
            self.assertNotEqual(E.vc5_temp(worker),E.vc5_temp(worker[:-1]+'g'))
            with self.assertRaisesRegex(ValueError,'shorter --worker'):
                E.vc5_temp(worker+'x')

    def test_profiles(self):
        for profile, version in [('ra2','12.00'),('dune2000','11.00')]:
            args = E.options(profile, ['/Gr','/DWIN32','/Ione','/Itwo','/GX'], Path('base'), ['sdk'])
            self.assertIn('-fms-compatibility-version='+version,args)
            self.assertIn('-fdefault-calling-conv=fastcall',args)
            self.assertNotIn('-fno-exceptions',args)
            self.assertIn('-DWIN32',args)
            self.assertEqual([x for x in args if x.startswith('-I')], ['-I'+str(Path('base')/x) for x in ['one','two']]+['-Isdk'])
            self.assertNotEqual(args,E.options(profile,['/DOTHER'],Path('base'),['sdk']))
            with self.assertRaises(ValueError):
                E.options(profile,['/Zp1'],Path('base'),[])

    def test_dependencies(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            files = [root/x for x in ('a.i','a.cpp','a.h','recipe.toml','sdk.h')]
            for p in files:
                p.write_bytes(b'old')
            receipt = dict(stream=str(files[0]),digest=E.sha(files[0]),lookup=E.directory_keys([root]),
                           files={str(p):E.sha(p) for p in files[1:]})
            E.check_files(receipt)
            for p in files:
                p.write_bytes(b'new')
                with self.assertRaises(ValueError):
                    E.check_files(receipt)
                p.write_bytes(b'old')
            (root/'earlier.h').touch()
            with self.assertRaisesRegex(ValueError,'lookup'):
                E.check_files(receipt)

    def test_parser(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root/'clang').mkdir()
            dll, binding = root/'analysis', root/'clang/cindex.py'
            dll.write_bytes(b'library')
            binding.write_bytes(b'binding')
            packet = dict(library=str(dll),binding_dir=d,llvm=E.sha(dll),binding=E.sha(binding))
            with patch.object(E,'LLVM',packet['llvm']), patch.dict(E.BINDINGS,{'cindex.py':packet['binding']}):
                F.verify_parser(packet)
                for p in dll,binding:
                    old = p.read_bytes()
                    p.write_bytes(b'replaced')
                    with self.assertRaises(ValueError):
                        F.verify_parser(packet)
                    p.write_bytes(old)

    def test_overload_and_call(self):
        x = ('operator','!|bool',('type','int',('p','0')))
        helper = ('ready',[('return','',x)])
        caller = ('caller',[('call','usr:ready|bool'),('if','',x,('call','work'))])
        a,b = unit('a.cpp',[helper]),unit('b.cpp',[helper,caller])
        pack = dict(game='ra2',units=[a,b])
        with self.assertRaisesRegex(ValueError,'one definition'):
            F.query(pack,'ready')
        result = F.query(pack,'ready','a.cpp:1')
        self.assertEqual(len(result['explicit']),1)
        self.assertEqual(len(result['results']),1)
        self.assertEqual(result['results'][0]['sites'][0]['values']['P0'],('p','0'))
        with self.assertRaisesRegex(ValueError,'Duplicate'):
            F.query(dict(game='ra2',units=[a,a]))

    def test_receiver_and_unknown_parent(self):
        def read(name):
            return ('.','Base::value',('type','receiver:'+name,H.THIS_OBJ))
        self.assertIsNone(S.bind([H.to_pattern(read('Base'))],[read('Derived')]))
        pair = ('operator','+',read('Base'),read('Base'))
        x = ('operator','+',pair,pair)
        owners = unit('a.cpp',[(n,[('?', 'lost', x)]) for n in 'abc'])
        result = F.query(dict(game='ra2',units=[owners]))
        self.assertEqual(len(result['unknown']),3)
        self.assertEqual(result['results'][0]['owners'],3)
        with patch.object(S,'MAX_NODES',20), self.assertRaisesRegex(ValueError,'size'):
            F.query(dict(game='ra2',units=[owners]))
