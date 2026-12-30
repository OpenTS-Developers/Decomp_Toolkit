"""Regression checks for the Dune build inventory and archive-link input validation."""
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import dune_build
import dune_nmake as nm
import ws_paths
from dune_source_layout import build_sources,reviewed_secondary_providers

class NativeBuildTests(unittest.TestCase):
    def setUp(self):
        self.output=(nm.ROOT/'local/scratch/test-native-contract').resolve()
        spec = nm.description()
        description = patch.object(dune_build, 'description', return_value=spec)
        description.start()
        self.addCleanup(description.stop)
        self.game=[str(self.output/'objects'/obj) for obj in nm.objects('GAME_OBJECTS')]
        self.vqa = str(self.output/'VQALib.lib')
        self.codecs = str(self.output/'VQM.lib')
        self.args = nm.dxguid_link_flags() + self.game + [
            str(lib) for lib in dune_build.libraries(spec, self.output)]

    def test_native_inventory(self):
        providers=nm.inventory()
        by={p['object']:p for p in providers}
        # Every source file of the game makes one object.
        game={path.relative_to(nm.SRC).as_posix() for folder,kind in (('code','*.cpp'),('asm','*.asm')) for path in (nm.SRC/folder).rglob(kind)}
        self.assertEqual(sorted(p['source'] for p in providers if not p['source'].startswith('../')),sorted(game))
        self.assertEqual(len([p for p in providers if p['source'].startswith('../')]),15)
        self.assertEqual(by['code/moviecode/clear.obj']['source'],'asm/moviecode/clear.asm')
        self.assertEqual(by['code/moviecode/scale.obj']['tool'],'tasm')
        self.assertEqual(by['code/vqalib/unvqbuff.obj']['tool'],'ml')
        self.assertEqual(by['code/vqm/vqasos.obj']['group'], 'VQALib')
        self.assertEqual(by['code/vqalib/config.obj']['tool'],'cl6')
        self.assertEqual(by['code/vqalib/config.obj']['source'],'../../libs/vqalib/code/config.cpp')
        self.assertEqual(len(nm.objects('VQA_ARCHIVE_OBJECTS')),15)

    def test_ordered_archives(self):
        groups = nm.archive_groups(nm.SRC)
        self.assertEqual(groups['volcheck'], ['code/volcheck.obj'])
        self.assertEqual(groups['VQALib'][0], 'code/vqalib/unvqbuff.obj')
        self.assertEqual(groups['VQALib'][-1], 'code/vqalib/vertag.obj')
        self.assertEqual(groups['VQM'], ['code/vqm/vqasos.obj', 'code/vqm/vqlcwunc.obj', 'code/vqm/vqaudunz.obj'])
        self.assertEqual(self.args[-2:], [self.vqa, self.codecs])
        self.assertNotIn('code/vqalib/vertag.obj', nm.objects('ORDERED_OBJECTS'))
        self.assertEqual(nm.validate_link_inputs(self.args,self.output),nm.objects('GAME_OBJECTS'))

    def test_missing_or_misplaced_codecs_rejected(self):
        for args in (self.args[:-1], self.args + [self.codecs], self.args[:-2] + [self.codecs, self.vqa]):
            with self.assertRaises(ValueError):
                nm.validate_link_inputs(args, self.output)

    def test_import_order_and_provider_checked(self):
        args = self.args[:]
        wsock = args.index('wsock32.lib')
        dplay = args.index('dplayx.lib')
        self.assertLess(wsock, dplay)
        args[wsock], args[dplay] = args[dplay], args[wsock]
        with self.assertRaises(ValueError):
            nm.validate_link_inputs(args, self.output)
        with self.assertRaises(ValueError):
            nm.validate_link_inputs(self.args + ['dplay.lib'], self.output)

    def test_swapped_game_rejected(self):
        args = self.args[:]
        first = args.index(self.game[0])
        args[first:first+2] = [self.game[1], self.game[0]]
        with self.assertRaises(ValueError):nm.validate_link_inputs(args,self.output)

    def test_direct_vqa_rejected(self):
        args=self.args+[str(self.output/'objects/code/vqalib/config.obj')]
        with self.assertRaises(ValueError):nm.validate_link_inputs(args,self.output)

    def test_external_vqa_object_rejected(self):
        with self.assertRaises(ValueError):nm.validate_link_inputs(self.args+[str(nm.ROOT/'local/scratch/old/config.obj')],self.output)

    def test_external_vqa_archive_rejected(self):
        with self.assertRaises(ValueError):nm.validate_link_inputs(self.args+[str(nm.ROOT/'local/scratch/old/VQALib.lib')],self.output)

    def test_missing_duplicate_or_misplaced_archive_rejected(self):
        without_vqa = [arg for arg in self.args if arg != self.vqa]
        for args in (without_vqa, self.args+[self.vqa], [self.vqa]+without_vqa):
            with self.subTest(args=args):
                with self.assertRaises(ValueError):nm.validate_link_inputs(args,self.output)

    def test_forced_extraction_rejected(self):
        for args in (self.args+['/INCLUDE:_VQAVersion'], self.args[1:]):
            with self.subTest(args=args):
                with self.assertRaises(ValueError):
                    nm.validate_link_inputs(args, self.output)

    def test_duplicate_object_rejected(self):
        spec = dune_build.description(nm.SRC)
        spec['link']['game'].append(spec['link']['game'][0])
        with self.assertRaises(SystemExit):dune_build.providers(nm.SRC, spec)

    def test_reviewed_secondary_provider_transition(self):
        if not ws_paths.source_map().is_file(): self.skipTest('needs the generated source map')
        _,by=build_sources()
        providers=reviewed_secondary_providers(by)
        self.assertTrue(any(row[2]=='code/error.cpp' for row in providers))

    def test_table_decoder_has_separate_native_modules(self):
        from dune_source_layout import providers,primary_provider,source_memberships
        exact,by=build_sources()
        cpp={'id':'9c6d4d89-3dd5-661b-e54e-f6c21654ba8d','name':'moviecode/unvqtblc'}
        asm={'id':'d3df5a3d-34cf-59e1-83c5-ceecc94bc0b6','name':'moviecode/unvqtbla'}
        self.assertEqual(providers(cpp,{},by,exact),['code/moviecode/unvqtblc.cpp'])
        self.assertEqual(providers(asm,{},by,exact),['asm/moviecode/unvqtbla.asm'])
        self.assertEqual(primary_provider(asm,providers(asm,{},by,exact),{}),'asm/moviecode/unvqtbla.asm')
        membership=source_memberships([cpp,asm])
        self.assertEqual(membership['asm/moviecode/unvqtbla.asm'],{asm['id']})
        self.assertEqual(membership['code/moviecode/unvqtblc.cpp'],{cpp['id']})

    def test_all_selected_assembly_has_durable_mapping(self):
        from dune_source_layout import layout
        selected={p['source'] for p in nm.inventory() if p['source'].endswith('.asm')}
        mapped={p for record in layout()['modules'].values() for p in record.get('providers',[])}
        self.assertFalse(selected-mapped)

if __name__=='__main__':unittest.main()
