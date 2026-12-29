"""Regression tests for the manifest consumed by diffzilla diff --mode linked."""
import hashlib
import json
import struct
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


@unittest.skipUnless(sys.platform == 'win32', 'the VC6 build uses Windows file locking')
class LinkInputs(unittest.TestCase):
    def test_checkout_module_and_archive(self):
        import vc6_build
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            project = root / 'project'
            (project / 'modules').mkdir(parents=True)
            (project / 'modules/x.toml').write_text('id="x"\nname="code/x"\nobject_path="x.obj"\n')
            (root / 'objects').mkdir()
            (root / 'objects/x.obj').touch()
            archive = dict(id='lib:y.obj', path='lib.lib', member=r'objects\y.obj', map_object='lib:y.obj')
            path = root / 'link-inputs.json'

            def generate(command, **kwargs):
                from subprocess import CompletedProcess
                self.assertEqual(command[2], str(project))
                self.assertEqual(command[command.index('--library-root') + 1], str(root))
                path.write_text(json.dumps(dict(schema='diffzilla.link-inputs', schema_version=1, inputs=[archive])))
                return CompletedProcess(command, 0, '', 'x.obj: several units have this object file name\n')

            with patch.object(vc6_build.subprocess, 'run', generate), patch.object(vc6_build.ws, 'diffzilla_exe', return_value=Path(__file__)):
                vc6_build.link_inputs('tibsun', root, 'Game.map', [root], project=project)
            manifest = json.loads(path.read_text())
            self.assertEqual(set(manifest), {'schema', 'schema_version', 'inputs'})
            self.assertEqual(manifest['inputs'][0], archive)
            self.assertEqual(manifest['inputs'][1]['unit'], 'x')

    def test_direct_objects_with_same_basename(self):
        import vc6_build
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            modules = []
            for folder, name in [('one', b'first'), ('two', b'second')]:
                path = root / folder / 'audio.obj'
                path.parent.mkdir()
                modules.append(dict(id=folder, object_path=folder + '/audio.obj'))
                data = bytearray(struct.pack('<HHIIIHH', 332, 1, 0, 60, 4, 0, 0)) + bytes(40)
                data.extend(struct.pack('<8sIhHBB', b'shared', 0, 1, 0, 3, 1) + bytes(18))
                data.extend(struct.pack('<8sIhHBB', b'first', 0, 0, 0, 2, 0))
                data.extend(struct.pack('<8sIhHBB', struct.pack('<II', 0, 4), 0, 1, 32, 2, 0))
                data.extend(struct.pack('<I', len(name) + 5) + name + b'\0')
                path.write_bytes(data)
            link_map = root / 'Game.map'
            link_map.write_text('Publics\n 0001:00000000 first 00401000 f audio.obj\n 0001:00000010 second 00401010 f audio.obj\n'
                                ' 0001:00000020 shared 00401020 audio.obj\n 0001:00000030 first 00401030 f other.obj\n')
            manifest = {'inputs': []}
            vc6_build.bind_map_lines(manifest, link_map, root, 'audio.obj', modules)
            self.assertEqual(manifest['map_sha256'], hashlib.sha256(link_map.read_bytes()).hexdigest())
            self.assertEqual({row['unit']: row['map_lines'] for row in manifest['inputs']}, {'one': [2], 'two': [3]})

    def test_input_order(self):
        import vc6_build
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / 'code'
            source.mkdir()
            for name in ('z.cpp', 'a.cpp', 'v.cpp', 'b.cpp', 'y.asm', 'x.asm', 'p.asm', 'c.asm', 'test.res'):
                (source / name).touch()
            config = ('game=["z.cpp","a.cpp"]\nvqa=["v.cpp","b.cpp","p.asm"]\nvqm=["c.asm"]\nassembly=["y.asm","x.asm"]\n'
                      'game_flags=[]\nvqa_flags=[]\nasm_flags=[]\nlink_flags=[]\nlibraries=[]\nresource="test.res"\n')
            game = {'path': root / 'game.toml', 'source': source, 'toolchain': {'environment': 'vc6'}}
            with patch.dict(vc6_build.LIBRARY, {'vqa': (source, 'vqalib'), 'vqm': (source, 'vqm')}), patch.object(vc6_build.ws_paths, 'game', return_value=game):
                (root / 'build.vc6.toml').write_text(config)
                makefile, _ = vc6_build.prepare('tibsun', source, 'public', root / 'out')
                files = [line for line in (root / 'out/link.rsp').read_text().splitlines() if line.rstrip('"').endswith(('.obj', '.lib', '.res'))]
                self.assertEqual(files, [r'objects\z.obj', r'objects\a.obj', r'objects\vqalib\v.obj', r'objects\vqalib\b.obj',
                                         f'"{source / "test.res"}"', r'objects\y.obj', r'objects\x.obj',
                                         r'objects\vqalib\p.obj', r'objects\vqm\c.obj'])
                self.assertNotIn('lib /nologo', makefile.read_text())
