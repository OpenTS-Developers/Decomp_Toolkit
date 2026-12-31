"""Workspace toolkit: game registry, game.toml resolution, ws command plumbing."""
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import ws  # noqa: E402
import ws_paths  # noqa: E402


class GameRegistry(unittest.TestCase):
    def test_every_game_resolves(self):
        for gid, path in ws_paths.checked_out().items():
            spec = ws_paths.game(gid)
            self.assertEqual(spec['id'], gid)
            self.assertEqual(spec['path'], path)
            self.assertTrue((spec['project'] / 'project.toml').is_file(), spec['project'])

    def test_missing_checkouts(self):
        from unittest import mock
        gone = pathlib.Path('no-such-folder/game.toml').resolve()
        with mock.patch.object(ws_paths, 'games', lambda: {'gone': gone}):
            self.assertEqual(ws_paths.checked_out(), {})
            self.assertEqual([p for p in ws_paths.projects() if p == 'gone'], [])
            with self.assertRaisesRegex(SystemExit, 'not checked out'):
                ws_paths._game('gone')

    def test_adapters_exist(self):
        for gid in ws_paths.checked_out():
            adapters = ws_paths.game(gid).get('adapters', {})
            scripts = [v for v in adapters.values() if isinstance(v, str)]
            scripts += [v[0] for v in adapters.values() if isinstance(v, list)]
            scripts += list(adapters.get('audit', {}).values())
            for script in scripts:
                self.assertTrue(ws_paths.adapter_script(script).is_file(), gid + ': ' + script)

    def test_unknown_game_is_rejected(self):
        with self.assertRaises(SystemExit):
            ws_paths.game('no-such-game')

    def test_layout_helpers(self):
        spec = ws_paths.game('dune2000')
        self.assertEqual(ws_paths.TOOLKIT, pathlib.Path(ws_paths.__file__).resolve().parent)
        self.assertEqual(ws_paths.ROOT, ws_paths.TOOLKIT.parent)
        self.assertEqual(ws_paths.source(), spec['source'])
        self.assertEqual(ws_paths.project(), spec['project'])
        for key, path in spec['config'].items():
            self.assertEqual(ws_paths.config(key), path)
        with self.assertRaises(KeyError):
            ws_paths.config('no-such-config')
        self.assertEqual(ws_paths.image().name, spec['image'])
        self.assertTrue(ws_paths.image().is_file())
        for spelling in ('toolkit/ws.py', 'toolkit\\ws.py'):
            self.assertEqual(ws_paths.adapter_script(spelling), ws_paths.TOOLKIT / 'ws.py')
        projects = ws_paths.projects()
        self.assertEqual(projects['dune2000'], ws_paths.project())
        self.assertEqual(list(projects)[0], 'dune2000')

    def test_dune_config_files_exist(self):
        spec = ws_paths.game('dune2000')
        for key, path in spec['config'].items():
            self.assertTrue(path.is_file(), key)
        self.assertEqual(spec['toolchain']['environment'], 'vc5')


class StablePathCheck(unittest.TestCase):
    def problems(self, value):
        return {label for text in ws.path_strings(value) for pattern, label in ws.PATH_SEGMENT_PROBLEMS
                if pattern.search(text)}

    def test_flags_unstable_paths(self):
        self.assertEqual(self.problems({'a': 'out/build-audit/x/y.obj'}), {'untracked output root'})
        self.assertEqual(self.problems({'a': ['local/cache/dbddc25479739c65/objects']}), {'hash-named folder'})
        self.assertEqual(self.problems({'a': 'reports/wave-20261009/x.json'}), {'date-named folder'})

    def test_accepts_stable_paths_and_provenance(self):
        self.assertEqual(self.problems({'a': '../local/build/dune2000/native/objects', 'id': 'dbddc25479739c65',
                                        'evidence': 'out/parallel/volcheck/build-manifest.json'}), set())


class CompareReports(unittest.TestCase):
    REPORT = {'measured': {'functions': 2}, 'summary': {'x': 1}, 'progress': {'symbols': 2},
              'symbols': [{'base_name': 'a', 'base_symbol_index': 1, 'percent': 100},
                          {'base_name': 'b', 'base_symbol_index': 2, 'percent': 50}]}

    def test_identical(self):
        self.assertTrue(ws.compare_reports(self.REPORT, self.REPORT)['identical'])

    def test_changed_symbol(self):
        other = dict(self.REPORT, symbols=[self.REPORT['symbols'][0], dict(self.REPORT['symbols'][1], percent=60)])
        result = ws.compare_reports(other, self.REPORT)
        self.assertFalse(result['identical'])
        self.assertEqual((result['symbols']['only_current'], result['symbols']['only_baseline']), (1, 1))
        self.assertEqual(result['changed_examples'], ['b'])


class ToolchainManifests(unittest.TestCase):
    def test_manifests_are_consistent(self):
        import ws_toolchain as tc
        owners = {}
        for cid in tc.components():
            data = tc.component(cid)
            self.assertTrue(data['files'], cid)
            for row in data['files']:
                self.assertRegex(row['sha256'], '^[0-9a-f]{64}$')
                key = (str(tc.toolchain_root(data)).casefold(), row['path'].casefold())
                self.assertNotIn(key, owners, cid + ' and ' + owners.get(key, '') + ' both install ' + row['path'])
                owners[key] = cid

    def test_period_linker_inputs_are_pack_files(self):
        import ws_toolchain as tc
        for component in ('vc5-period-qsort', 'vc6-period-qsort', 'vc6-rtm-period-qsort'):
            recipe = tc.component(component)
            pins = {}
            for cid in recipe['requires']:
                data = tc.component(cid)
                for row in data['files']:
                    pins[data['toolchain'] + '/' + row['path']] = row['sha256']
            for row in recipe['inputs']:
                self.assertEqual(pins[row['path']], row['sha256'])

    def test_vc6_compiler_pins_are_pack_files(self):
        import vc6_environment
        import ws_toolchain as tc
        for profile in vc6_environment.MANIFESTS:
            manifest, root = vc6_environment.configuration(profile)
            self.assertEqual(root.name, profile)
            rows = {row['path'].casefold(): row['sha256'] for row in tc.component(profile + '-compiler')['files']}
            self.assertEqual(rows, {row['path'].casefold(): row['sha256'] for row in manifest['components']})
            self.assertEqual(len(tc.component(profile + '-headers')['files']), manifest['headers']['files'])

    def test_vc6_release_selects_its_own_tools(self):
        from unittest.mock import patch
        import vc5_environment
        import vc6_environment
        import vc6_rtm_environment
        import vc6_sp4_environment
        for environment, folder in ((vc6_environment, 'vc6'), (vc6_rtm_environment, 'vc6-rtm'), (vc6_sp4_environment, 'vc6-sp4')):
            with patch.object(vc6_environment, 'environment', return_value={}) as prepared, \
                    patch.object(vc5_environment.subprocess, 'run') as run:
                run.return_value.returncode = 0
                environment.run_tool('cl', ['/c'], ambient={})
                self.assertEqual(prepared.call_args.kwargs['profile'], folder)
                self.assertEqual(pathlib.Path(run.call_args.args[0][0]), vc5_environment.TOOLCHAINS.resolve() / folder / 'VC98/Bin/CL.EXE')

    def test_linker_dispatch(self):
        from unittest.mock import patch
        import ws_toolchain as tc
        for environment in ('vc5', 'vc6', 'vc6-rtm', 'vc6-sp4'):
            with patch.object(tc, 'spec', return_value=(environment, {})), patch.object(tc, 'module') as module:
                self.assertEqual(tc.game_linker('test')['path'], 'link')
                run = module.return_value.run_tool
                with patch.object(tc, 'game_linker', return_value={'path': 'private/LINK.EXE'}):
                    for tool in ('cl', 'lib', 'cvtres', 'nmake'):
                        tc.run('test', tool, [], ambient={})
                        run.assert_called_with(tool, [], ambient={})
                    tc.run('test', 'LINK.EXE', [], ambient={})
                    run.assert_called_with('LINK.EXE', [], ambient={}, executable='private/LINK.EXE')

    def test_game_components_exist(self):
        import ws_toolchain as tc
        for gid in ws_paths.checked_out():
            for cid in tc.expand([gid]):
                tc.component(cid)


class NormalizedObjects(unittest.TestCase):
    @staticmethod
    def coff(file_name):
        """One .text section with a DIR32 relocation to the symbol that follows a .file record."""
        import struct
        aux = file_name.encode() + bytes(-len(file_name) % 18)
        naux = len(aux) // 18
        text = bytes([0xa1, 0, 0, 0, 0, 0xc3])
        symbols = (b'.file'.ljust(8, b'\x00') + struct.pack('<IhHBB', 0, -2, 0, 103, naux) + aux
                   + b'_x'.ljust(8, b'\x00') + struct.pack('<IhHBB', 0, 1, 0, 2, 0))
        rel = 20 + 40 + len(text)
        section = b'.text'.ljust(8, b'\x00') + struct.pack('<IIIIIIHHI', 0, 0, len(text), 60, rel, 0, 1, 0, 0x60000020)
        header = struct.pack('<HHIIIHH', 0x14c, 1, 0, rel + 10, 2 + naux, 0, 0)
        return header + section + text + struct.pack('<IIH', 1, 1 + naux, 6) + symbols + struct.pack('<I', 4)

    def test_file_records_do_not_count(self):
        import tempfile
        import normalized_objects
        with tempfile.TemporaryDirectory() as tmp:
            a, b = pathlib.Path(tmp, 'a.obj'), pathlib.Path(tmp, 'b.obj')
            a.write_bytes(self.coff('x.cpp'))
            b.write_bytes(self.coff('D:/a/much/longer/toolchain/install/path/atlconv.cpp'))
            self.assertNotEqual(a.read_bytes(), b.read_bytes())
            self.assertEqual(normalized_objects.digest(a), normalized_objects.digest(b))

    @staticmethod
    def omf(stamp, code):
        """THEADR, a Borland dependency COMENT with a file time/date, an LEDATA-like record, MODEND."""
        import struct

        def record(kind, data):
            body = data + bytes([(-(kind + len(data) + 1 + (len(data) + 1 >> 8) + sum(data))) & 0xff])
            return bytes([kind]) + struct.pack('<H', len(body)) + body
        return (record(0x80, b'\x05x.asm') + record(0x88, b'\x00\xe9' + stamp + b'\x05x.asm')
                + record(0xa0, b'\x01\x00\x00' + code) + record(0x8a, b'\x00'))

    def test_omf_dependency_times_do_not_count(self):
        import tempfile
        import normalized_objects
        with tempfile.TemporaryDirectory() as tmp:
            a, b, c = (pathlib.Path(tmp, n + '.obj') for n in 'abc')
            a.write_bytes(self.omf(b'\x01\x02\x03\x04', b'\xc3'))
            b.write_bytes(self.omf(b'\x09\x08\x07\x06', b'\xc3'))
            c.write_bytes(self.omf(b'\x01\x02\x03\x04', b'\x90'))
            self.assertNotEqual(a.read_bytes(), b.read_bytes())
            self.assertEqual(normalized_objects.digest(a), normalized_objects.digest(b))
            self.assertNotEqual(normalized_objects.digest(a), normalized_objects.digest(c))

    def test_code_changes_count(self):
        import tempfile
        import normalized_objects
        with tempfile.TemporaryDirectory() as tmp:
            a, b = pathlib.Path(tmp, 'a.obj'), pathlib.Path(tmp, 'b.obj')
            data = self.coff('x.cpp')
            a.write_bytes(data)
            b.write_bytes(data.replace(bytes([0xa1, 0, 0, 0, 0, 0xc3]), bytes([0xa1, 0, 0, 0, 0, 0x90])))
            self.assertNotEqual(normalized_objects.digest(a), normalized_objects.digest(b))


class InstructionChecks(unittest.TestCase):
    def test_links_and_dated_headings(self):
        import tempfile
        import ws_instructions
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / 'a').mkdir()
            (root / 'a' / 'b.md').write_text('x', encoding='utf-8')
            doc = root / 'doc.md'
            doc.write_text('[ok](a/b.md#part) [gone](a/c.md) [web](https://x.y/z) [self](#top)\n'
                           '`[code](nowhere.md)`\n```\n[fenced](nowhere.md)\n```\n', encoding='utf-8')
            self.assertEqual(ws_instructions.broken_links(doc), ['a/c.md'])
        self.assertTrue(ws_instructions.DATED_HEADING.search('## Wave gate 2026-10-18\n'))
        self.assertTrue(ws_instructions.DATED_HEADING.search('# Plan 20261122\n'))
        self.assertFalse(ws_instructions.DATED_HEADING.search('## Loops\nSeen on: VC5 (Dune 2000), 2026-10-18\n'))

    def test_skill_headers(self):
        import ws_instructions
        header = '---\nname: x\ndescription: {}\n---\n\n# X\n'
        for good in ('Load for a (module) pass.', '"Load it: always"', 'See a:b'):
            self.assertFalse(ws_instructions.bad_skill_header(header.format(good)), good)
        for bad in ('Load it: always', 'Load #1 or #2', 'Load it:', ''):
            self.assertTrue(ws_instructions.bad_skill_header(header.format(bad)), bad)
        self.assertTrue(ws_instructions.bad_skill_header('# No header\n'))


class Installing(unittest.TestCase):
    def setUp(self):
        import tempfile
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.root = pathlib.Path(self.folder.name)

    def test_one_error_class(self):
        import vc5_environment
        import ws_toolchain
        self.assertIs(ws_toolchain.ToolchainError, vc5_environment.ToolchainError)

    def test_original_is_found_under_the_games_own_name(self):
        import hashlib
        import ws_originals
        (self.root / 'other.exe').write_bytes(b'other')
        (self.root / 'gamemd.exe').write_bytes(b'right')
        binary = {'name': 'gamemd_1001.exe', 'size': 5, 'sha256': hashlib.sha256(b'right').hexdigest()}
        self.assertEqual(ws_originals.find_in_directory(self.root, binary), self.root / 'gamemd.exe')

    def test_stale_pack_is_fetched_again(self):
        from unittest import mock
        import ws_toolchain as tc
        (self.root / 'x.zip').write_bytes(b'')
        calls = []

        def source(data, refresh=False):
            calls.append(refresh)
            return self.root / 'x.zip'

        def install(data, path):
            if not calls[-1]:
                raise tc.ToolchainError('old release')
            return 'installed'

        packs = {'packs': {'toolchains': {'repo': 'r', 'tag': 't'}}}
        with mock.patch.multiple(tc, PACKS=self.root, component=lambda cid: {'id': cid}, default_source=source, install_from=install), \
                mock.patch.object(ws_paths, 'workspace', return_value=packs):
            self.assertEqual(tc.install('x'), 'installed')
        self.assertEqual(calls, [False, True])

    def test_flags_are_quoted_only_for_spaces(self):
        from dune_build import quoted
        self.assertEqual([quoted('/IC:/a/b'), quoted('/IC:/a b')], ['/IC:/a/b', '"/IC:/a b"'])


if __name__ == '__main__':
    unittest.main()
