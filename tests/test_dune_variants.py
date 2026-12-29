"""Dune patch adapters share source and keep the build and mapping local to the target."""
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import dune_build
import ws_paths


class DuneVariants(unittest.TestCase):
    def test_patch_paths(self):
        target = 'dune2000-103'
        if target not in ws_paths.checked_out():
            self.skipTest('1.03 is not checked out')
        self.assertEqual(ws_paths.source(target), ws_paths.source())
        for path in (ws_paths.build_root, ws_paths.project, ws_paths.image, ws_paths.reference_root, ws_paths.baseline_root):
            self.assertNotEqual(path(target), path())
        for key in ('module_layout', 'reference_selector'):
            self.assertTrue(ws_paths.config(key, target).is_relative_to(ws_paths.project(target).parent))
        with patch.object(dune_build, 'GAME', target):
            spec = dune_build.description(ws_paths.source(target))
        self.assertIn('/DDUNE_PATCH=103', spec['game_flags'])
        self.assertIn('/DDUNE_PATCH=103', spec['import_libraries'][0]['hint_flags'])
        self.assertEqual(ws_paths.project_module('moviecode/vqa', target)['object_path'], 'code/moviecode/vqa.obj')
        items = {item['object']: item for item in dune_build.providers(ws_paths.source(target), spec)}
        self.assertEqual(items['code/vqalib/task.obj']['tool'], 'cl')
        self.assertEqual(items['code/vqalib/unvqbuff.obj']['tool'], 'tasm')
        self.assertEqual(items['code/moviecode/soscodec.obj']['group'], 'VQM')
        self.assertNotIn('/m', spec['sources']['asm/moviecode/soscodec.asm']['tasm_flags'])
        default = dune_build.description(ws_paths.source())['game_flags']
        self.assertIn('/DDUNE_PATCH=106', default)
        self.assertNotIn('/DDUNE_PATCH=103', default)

    def test_august_releases(self):
        for target in ('dune2000-102i', 'dune2000-102'):
            if target not in ws_paths.checked_out():
                self.skipTest('August targets are not checked out')
            with patch.object(dune_build, 'GAME', target):
                spec = dune_build.description(ws_paths.source(target))
            self.assertIn('/DDUNE_PATCH=102', spec['game_flags'])
            self.assertEqual('/DDUNE_US' in spec['game_flags'], target == 'dune2000-102')
            self.assertEqual(spec.get('linker'), 'link5sp3' if target == 'dune2000-102' else None)
            names = [Path(name).stem for name in spec['link']['game']]
            self.assertFalse(set(names) & {'connect', 'ipaddr', 'packets'})
            self.assertEqual(names.index('ai') < names.index('assert'), target == 'dune2000-102')

    def test_recorded_paths_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'code').mkdir()
            item = {'source': 'code/sample.cpp', 'group': 'Game', 'tool': 'cl'}
            source = root / item['source']
            data = b'#line 57 "C:\\\\old\\\\Sample.cpp"\r\nchar path[] = "C:\\\\old\\\\file";\r\n'
            source.write_bytes(data)
            rewrite = dune_build.recorded_source
            self.assertEqual(rewrite(root, root / 'out', item, {}), item['source'])
            copy = rewrite(root, root / 'out', item, {'C:\\old\\': 'D:\\new\\'})
            self.assertEqual((root / copy).read_bytes(), data.replace(b'C:\\\\old', b'D:\\\\new', 1))
            self.assertEqual(source.read_bytes(), data)

    def test_multiple_defines_and_link_order(self):
        spec = dune_build.recipe(ws_paths.source())
        objects = sorted(spec['link']['game'], key=lambda p: Path(p).stem)
        libs = spec['libraries'][:]
        libs[1], libs[2] = libs[2], libs[1]
        variant = {'define': ['DUNE_PATCH=102', 'DUNE_US'], 'link': {'game': objects, 'libraries': libs, 'linker': 'link5sp3'}}
        dune_build.apply_variant(spec, variant)
        for key in ('game_flags', 'vqa_flags', 'tasm_flags', 'masm_flags'):
            self.assertEqual(spec[key][-2:], ['/DDUNE_PATCH=102', '/DDUNE_US'])
        self.assertEqual(spec['sources']['asm/moviecode/clear.asm']['tasm_flags'][-1], '/DDUNE_US')
        self.assertEqual(spec['resource_flags'][-4:], ['/d', 'DUNE_PATCH=102', '/d', 'DUNE_US'])
        self.assertEqual(spec['linker'], 'link5sp3')
        self.assertEqual([x['source'] for x in dune_build.providers(ws_paths.source(), spec) if x['group'] == 'Game'], objects)
        self.assertEqual([x.stem for x in dune_build.libraries(spec, Path('out'))], libs)

    def test_archive_members_are_independent_of_table_order(self):
        spec = dune_build.recipe(ws_paths.source())
        member = 'asm/moviecode/soscodec.asm'
        dune_build.apply_variant(spec, {'link': {'archive_sources': {member: 'vqm'}, 'vqm': ['vqlcwunc.asm']}})
        self.assertEqual(spec['link']['vqm'], [member, 'vqlcwunc.asm'])
        self.assertNotIn(member, spec['link']['game'])

    def test_reject_unknown_compiler(self):
        with self.assertRaises(ValueError):
            dune_build.apply_variant({}, {'vqa_compiler': 'unknown'})

    def test_reject_unknown_link_settings(self):
        with self.assertRaises(ValueError):
            dune_build.apply_variant({'link': {}}, {'link': {'linker': 'other'}})
