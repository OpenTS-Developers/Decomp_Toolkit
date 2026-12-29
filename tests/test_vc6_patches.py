"""Exercise the VC6 target layout and generated commands without running any build tools."""
import json
from pathlib import Path
import runpy
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import vc6_suffix
import ws_paths


@unittest.skipUnless(sys.platform == 'win32', 'the VC6 build uses Windows file locking')
class PatchTargets(unittest.TestCase):
    def setUp(self):
        import vc6_build
        self.build = vc6_build
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.enterContext(patch.multiple(ws_paths, ROOT=self.root, LOCAL=self.root / 'local'))
        ws_paths._game.cache_clear()
        self.addCleanup(ws_paths._game.cache_clear)
        self.family = self.root / 'games/ts1'
        self.target = self.family / 'patches/117'
        self.source = self.family / 'code'
        self.target.mkdir(parents=True)
        self.source.mkdir()
        for name in ('unit.cpp', 'video.c', 'codec.asm', 'sun.rc'):
            (self.source / name).touch()
        self.enterContext(patch.dict(vc6_build.LIBRARY, {'vqa': (self.source, 'vqalib'), 'vqm': (self.source, 'vqm')}))
        (self.root / 'workspace.toml').write_text('[games]\ntibsun="games/tibsun/game.toml"\nts1="games/ts1/game.toml"\n'
                                                  'ts1-117="games/ts1/patches/117/game.toml"\n')
        (self.family / 'build.vc6.toml').write_text('define=["TS_PATCH=117","TS_117A"]\ngame=["unit.cpp"]\nassembly=[]\nvqa=["video.c"]\nvqm=["codec.asm"]\n'
                                                   'game_flags=["/Gr"]\nvqa_flags=["/D_LIB"]\nasm_flags=["/coff"]\n'
                                                   'resource="sun.rc"\nresource_flags=["/d","NDEBUG"]\nlink_flags=[]\nlibraries=[]\n'
                                                   'bss_suffixes="bss_suffixes.toml"\n')
        (self.family / 'bss_suffixes.toml').write_text('[unit]\nFamily="_zzAB"\n')
        for folder, gid, code in ((self.family, 'ts1', 'code'), (self.target, 'ts1-117', '../../code')):
            (folder / 'game.toml').write_text(f'id="{gid}"\nproject="project"\nsource="{code}"\n[toolchain]\nenvironment="vc6"\n'
                                              f'[adapters]\nbuild=["toolkit/vc6_build.py","build","{gid}"]\n'
                                              '[config]\nreference_selector="config/reference.json"\n[variant]\nbase="tibsun"\n'
                                              + ('define="TS_PATCH=117"\n' if folder == self.target else ''))

    def test_patch_flags_and_outputs(self):
        gid = 'ts1-117'
        self.assertEqual(ws_paths.source(gid), self.source)
        self.assertEqual(self.build.build_project(gid, self.source), self.target / 'project')
        default, original = self.build.prepare('ts1', self.source, 'public', ws_paths.native_root('ts1'))
        makefile, steps = self.build.prepare(gid, self.source, 'public', ws_paths.native_root(gid))
        for command in ('/Gr /DTS_PATCH=117 /DTS_117A', '/D_LIB /DTS_PATCH=117 /DTS_117A', 'rc /d NDEBUG /D TS_PATCH=117 /D TS_117A'):
            self.assertIn(command, default.read_text())
        self.assertNotIn('TS_117A', makefile.read_text())
        self.assertIn('@objects', default.read_text())
        self.assertNotIn('@objects', makefile.read_text())
        for command in ('/Gr /DTS_PATCH=117', '/D_LIB /DTS_PATCH=117', '/coff /DTS_PATCH=117', 'rc /d NDEBUG /D TS_PATCH=117'):
            self.assertIn(command, makefile.read_text())
        for obj, step in steps.items():
            self.assertNotEqual(step['digest'], original[obj]['digest'])
            if step['tool'] == 'cl':
                self.assertIn('/DTS_PATCH=117', step['args'])
        self.assertEqual(vc6_suffix.list_path(gid), self.target / 'bss_suffixes.toml')
        vc6_suffix.list_path(gid).write_text('[unit]\nPatch="_zzCD"\n')
        other = self.root / 'checkout'
        shutil.copytree(self.family, other)
        self.assertEqual(self.build.build_project(gid, other / 'code'), other / 'patches/117/project')
        worker = ws_paths.worker_root('one', gid)
        self.build.prepare(gid, other / 'code', 'public', worker)
        self.assertEqual((worker / 'objects/unit.rsp').read_text(), '/DPatch=Patch_zzCD\n')
        self.assertFalse((makefile.parent / 'objects/unit.rsp').exists())
        self.assertEqual((default.parent / 'objects/unit.rsp').read_text(), '/DFamily=Family_zzAB\n')

    def test_worker_comparison(self):
        modules = self.target / 'project/modules'
        modules.mkdir(parents=True)
        (modules / 'patch.toml').write_text('id="patch"\nname="unit"\nobject_path="unit.obj"\n')
        worker = ws_paths.worker_root('one', 'ts1-117')

        def compare(spec, project, objects, output, scope):
            self.assertEqual(project, worker / 'compare-project/project')
            self.assertTrue((project / 'modules/patch.toml').exists())
            self.assertEqual(objects, worker / 'objects')
            self.assertEqual(scope, ('--unit', 'patch'))
            output.write_text('{}')
            return 0, '', []

        with patch.object(self.build, 'build_target'), patch.object(self.build.ws, 'run_diff', compare), patch('builtins.print'):
            self.build.unit_main('ts1-117', ['code/unit', '--worker', 'one', '--compare'])
        self.assertTrue((worker / 'scores.json').exists())
        self.assertFalse(ws_paths.worker_root('one', 'ts1').exists())
        self.assertFalse(ws_paths.build_root('ts1-117').exists())

    def test_reference_selector(self):
        selector = ws_paths.config('reference_selector', 'ts1-117')
        selector.parent.mkdir()
        selector.write_text('{"export_path":"local/ref/ts1","export_id":"same","native_cli_sha256":"cli"}')
        refresh = runpy.run_path(str(ws_paths.TOOLKIT / 'refresh-reference.py'))
        refresh['write_selector'](selector, ws_paths.reference_root('ts1-117'), dict(export_id='same', mapping_digest='map', diffzilla_cli_sha256='cli'))
        self.assertEqual(json.loads(selector.read_text())['export_path'], 'local/ref/ts1-117')
        self.assertFalse(ws_paths.config('reference_selector', 'ts1').exists())

    def test_several_defines(self):
        path = self.target / 'game.toml'
        path.write_text(path.read_text().replace('define="TS_PATCH=117"', 'define=["TS_PATCH=115","_DEMO"]'))
        makefile, _ = self.build.prepare('ts1-117', self.source, 'public', ws_paths.native_root('ts1-117'))
        for command in ('/Gr /DTS_PATCH=115 /D_DEMO', '/coff /DTS_PATCH=115 /D_DEMO', 'rc /d NDEBUG /D TS_PATCH=115 /D _DEMO'):
            self.assertIn(command, makefile.read_text())

    def test_bad_variant_settings(self):
        path = self.target / 'game.toml'
        manifest = path.read_text()
        for before, after, error in [('"build","ts1-117"', '"build","ts1"', 'build adapter must end in ts1-117'),
                                     ('config/reference.json', '../../config/reference.json', 'reference_selector'),
                                     ('TS_PATCH=117', 'TS_PATCH=117 /DOTHER', 'variant.define'),
                                     ('"TS_PATCH=117"', '["TS_PATCH=117","TS_PATCH=115"]', 'without repeated names')]:
            with self.subTest(after=after):
                path.write_text(manifest.replace(before, after))
                with self.assertRaisesRegex(SystemExit, error):
                    ws_paths.game('ts1-117')
