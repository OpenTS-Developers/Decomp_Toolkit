"""Synthetic checks of the declaration-shift verdicts, the insertion and the private-copy handling."""
import argparse
import contextlib
import io
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import vc6_shift as shift


def coff(code, relocations, symbols):
    """One code section with a function at offset 0 and one data section. symbols: (name, value, section, type, storage)."""
    text, data = 100, 100+len(code)
    strings, payload = {}, b'hello\0world\0'
    rel = data+len(payload)
    table = rel+10*len(relocations)
    pool = b''
    rows = b''
    for i, (name, value, section, kind, storage) in enumerate(symbols):
        strings[name] = 4+len(pool)
        pool += name.encode()+b'\0'
        rows += struct.pack('<IIIhHBB', 0, strings[name], value, section, kind, storage, 1 if not i else 0)
        if not i:
            rows += struct.pack('<IIIIH', 0, len(code), 0, 0, 0)
    head = struct.pack('<HHIIIHH', 0x14c, 2, 0, table, len(symbols)+1, 0, 0)
    head += struct.pack('<8sIIIIIIHHI', b'.text', 0, 0, len(code), text, rel, 0, len(relocations), 0, 0x60000020)
    head += struct.pack('<8sIIIIIIHHI', b'.data', 0, 0, len(payload), data, 0, 0, 0, 0, 0xc0000040)
    relocs = b''.join(struct.pack('<IIH', pos, index, kind) for pos, index, kind in relocations)
    return head+code+payload+relocs+rows+struct.pack('<I', 4+len(pool))+pool


def case(code='90', differences=(), exact=False, score=100.0, **extra):
    return dict(dict(name='f', va=1, code=dict(code=code, fields=[]), differences=list(differences), exact=exact, state='exact' if exact else 'code-diff',
                     score=score, ruler={}, profile=[], inputs={'abstract.h': 'x', 'unit.cpp': 'u'}), **extra)


class Insertion(unittest.TestCase):
    text = b'#define A \\\r\n\tint a;\r\nclass C {\r\n\tint b;\r\n\tint b2;\r\n};\r\n'

    def test_same_line(self):
        index = shift.insertion_line(self.text, before='int b;')
        result = shift.shifted(self.text, index, 2)
        self.assertEqual(result.count(b'\n'), self.text.count(b'\n'))
        self.assertIn(b'{\r\ntypedef int DiagnosticShift0; typedef int DiagnosticShift1; \tint b;\r\n', result)
        self.assertEqual(shift.shifted(self.text, index, 0), self.text)
        self.assertEqual(shift.insertion_line(self.text, line=4), index)

    def test_refused_places(self):
        for place in (dict(before='missing'), dict(before='int b'), dict(line=0), dict(line=99), dict(line=1), dict(line=2)):
            with self.subTest(place=place), self.assertRaises(ValueError):
                shift.insertion_line(self.text, **place)

    def test_counts(self):
        self.assertEqual(shift.counts('4,1'), [0, 1, 4])
        self.assertEqual(shift.counts('0,2'), [0, 2])
        for bad in ('0', '1,1', '-1', '257', 'x', ''):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                shift.counts(bad)

    def test_invisible(self):
        unit = dict(args=['/nologo', '/c', '/Fd', '/O2', '/Foout', 'a.cpp'], game='ra2', cwd='.', temp='t')
        for output, valid in ((b'typedef int DiagnosticShift0; int b;', True), (b'int b;', False)):
            with patch.object(shift.ws_toolchain, 'run', return_value=argparse.Namespace(returncode=0, stdout=output)) as run:
                with contextlib.nullcontext() if valid else self.assertRaisesRegex(ValueError, 'never sees'):
                    shift.insertion_visible(unit)
                self.assertEqual(run.call_args.args[2], ['/nologo', '/E', '/O2', 'a.cpp'])


class Emitted(unittest.TestCase):
    code = b'\xa1'+bytes(4)+b'\xe8'+bytes(4)+b'\xc3'

    def body(self, guard='$S1', target='?g@@YAXXZ', kind=20, addend=0, code=None):
        code = bytearray(code or self.code)
        struct.pack_into('<i', code, 6, addend)
        data = coff(bytes(code), [(1, 2, 6), (6, 3, kind)], [('f', 0, 1, 32, 2), (guard, 0, 2, 0, 3), (target, 0, 0, 32, 2)])
        return shift.emitted(data, 'f', len(code), 0)

    def test_compiler_numbers_do_not_count(self):
        self.assertEqual(self.body('_?$S287@?1??f'), self.body('_?$S288@?1??f'))
        self.assertNotEqual(self.body('_?$S287@?1??f'), self.body('_?$S287@?1??g'))

    def test_real_differences_count(self):
        base = self.body()
        for other in (self.body(target='?h@@YAXXZ'), self.body(kind=6), self.body(addend=4), self.body(code=b'\xa3'+self.code[1:])):
            self.assertNotEqual(base, other)

    def test_strings_by_content(self):
        def text(name, value):
            data = coff(self.code, [(1, 2, 6)], [('f', 0, 1, 32, 2), (name, value, 2, 0, 3)])
            return shift.emitted(data, 'f', len(self.code), 0)
        self.assertEqual(text('$SG10', 0), text('$SG99', 0))
        self.assertNotEqual(text('$SG10', 0), text('$SG10', 6))

    def test_order_of_first_use(self):
        seen = {}
        self.assertEqual([shift.steady(x, seen) for x in ('$L7', '$T7', '$L9', '$L7', '?$TRect@H')], ['$L#1', '$T#1', '$L#2', '$L#1', '?$TRect@H'])


class Differences(unittest.TestCase):
    def site(self, name, reasons=shift.NAMES_ONLY, change=0):
        ref = dict(name=name, kind='dir32', addend=0)
        old = dict(ref, name='$S5')
        row = dict(change=change, reasons=reasons, target=dict(offset=0, text='mov $S5', raw='a100000000', refs={'1': old}),
                   base=dict(offset=0, text='mov '+name, raw='a100000000', refs={'1': ref}))
        return dict(changes=[row], target_refs={'1': old}, base_refs={'1': ref})

    def test_number_only_rows_are_dropped(self):
        self.assertEqual(shift.differences(self.site('$S6')), [])
        self.assertEqual(len(shift.differences(self.site('other'))), 1)
        self.assertEqual(len(shift.differences(self.site('$S6', change=1))), 1)
        self.assertEqual(shift.differences(self.site('$S6', change=1)), shift.differences(self.site('$S7', change=1)))

    def test_branches_are_listed_last(self):
        rows = [dict(retail=dict(text='00007e: jz 0x524'), built=dict(text='00007e: jz 0x51e')), dict(retail=dict(text='000100: push eax'), built=None)]
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            shift.show(dict(differences=rows), 'Code', 1)
        self.assertIn('2 differing rows\n  retail 000100: push eax | built -\n  ...', out.getvalue())

    def test_missing_side(self):
        site = self.site('$S6', change=1)
        site['changes'][0]['base'] = None
        self.assertIsNone(shift.differences(site)[0]['built'])


class Verdict(unittest.TestCase):
    exact = case(exact=True)
    lost = case('91', ['swap'], score=99.9)
    other = case('92', ['register'], score=99.9)

    def test_drift_needs_the_same_code(self):
        r = shift.assess({0: self.exact, 1: self.lost, 2: self.exact}, self.lost)
        self.assertEqual((r['verdict'], r['reproduced'], r['groups']), (shift.DRIFT, [1], [[0, 2], [1]]))
        r = shift.assess({0: self.exact, 1: self.other}, self.lost)  # equal scores
        self.assertEqual((r['verdict'], r['reproduced']), (shift.SENSITIVE, []))
        self.assertIn('No tested count reproduces', r['notes'][0])

    def test_sensitive(self):
        r = shift.assess({0: self.lost, 1: self.lost, 4: self.exact})
        self.assertEqual((r['verdict'], r['exact'], r['moved']), (shift.SENSITIVE, [4], [4]))
        self.assertEqual(shift.assess({0: self.exact, 1: self.lost})['verdict'], shift.SENSITIVE)

    def test_not_shown(self):
        for reference in (None, self.lost):
            r = shift.assess({0: self.exact, 1: self.exact}, reference)
            self.assertEqual((r['verdict'], r['moved']), (shift.NOT_SHOWN, []))
            self.assertIn('NOT evidence against drift', r['reason'])
        r = shift.assess({0: self.lost, 1: self.other})
        self.assertEqual((r['verdict'], r['moved']), (shift.NOT_SHOWN, [1]))
        self.assertIn('changed at K=1', r['reason'])

    def test_control_with_the_mismatch_shows_nothing(self):
        r = shift.assess({0: self.lost, 1: self.lost}, self.lost)
        self.assertEqual(r['verdict'], shift.NOT_SHOWN)
        self.assertIn('already has', r['notes'][0])

    def sweep(self, change=(), extra=(64,), base=None):
        cases = {k: base or self.exact for k in (*range(64), *extra)}
        return {**cases, **dict(change)}

    def test_full_sweep_excludes_only_with_a_checked_period(self):
        r = shift.assess(self.sweep(), self.lost)
        self.assertEqual((r['verdict'], r['repeats']), (shift.EXCLUDED, dict(equal=[0], different=[])))
        self.assertIn('another line', r['reason'])
        self.assertEqual(shift.assess(self.sweep(extra=()), self.lost)['verdict'], shift.NOT_SHOWN)
        self.assertEqual(shift.assess({k: v for k, v in self.sweep().items() if k != 40}, self.lost)['verdict'], shift.NOT_SHOWN)
        r = shift.assess(self.sweep(base=self.lost, change={64: self.other}))
        self.assertEqual((r['verdict'], r['repeats']['different']), (shift.NOT_SHOWN, [0]))
        self.assertIn('do not repeat', ' '.join(r['notes']))

    def test_full_sweep_keeps_the_other_verdicts(self):
        self.assertEqual(shift.assess(self.sweep({5: self.lost, 69: self.lost}), self.lost)['verdict'], shift.DRIFT)
        r = shift.assess(self.sweep({5: self.other, 69: self.other}), self.lost)
        self.assertEqual(r['verdict'], shift.SENSITIVE)
        self.assertIn('No count of typedefs on this line', ' '.join(r['notes']))

    def test_repeat_checks(self):
        self.assertEqual(shift.repeat_checks({0: self.exact, 1: self.lost, 2: self.exact, 3: self.other}), [64, 65, 67])

    def test_exact_reference(self):
        with self.assertRaisesRegex(ValueError, 'no mismatch to explain'):
            shift.assess({0: self.exact, 1: self.lost}, self.exact)

    def test_compatible(self):
        moved = case(inputs={'abstract.h': 'y', 'unit.cpp': 'u'})
        self.assertIsNone(shift.compatible({0: self.exact, 1: moved}, 'abstract.h', None))
        self.assertEqual(shift.compatible({0: self.exact, 1: moved}, 'abstract.h', case(inputs={'abstract.h': 'x', 'unit.cpp': 'z'})), ['unit.cpp'])
        inputs = moved['inputs']
        for bad in (self.exact, case(inputs=dict(inputs, **{'unit.cpp': 'z'})), case(name='g', inputs=inputs), case(profile=[1], inputs=inputs)):
            with self.assertRaises(ValueError):
                shift.compatible({0: self.exact, 1: bad}, 'abstract.h', None)
        with self.assertRaisesRegex(ValueError, 'not read'):
            shift.compatible({0: self.exact, 1: moved}, 'cell.h', None)


class Files(unittest.TestCase):
    def test_discard_keeps_linked_files(self):
        from vc6_build import junction
        with tempfile.TemporaryDirectory() as d:
            root = Path(d).resolve()
            (root/'real').mkdir()
            (root/'real/keep.cpp').write_text('x')
            (root/'tree/inner').mkdir(parents=True)
            junction(root/'real', root/'tree/inner/source')
            junction(root/'real', root/'link')
            shift.discard(root/'tree')
            shift.discard(root/'link')
            shift.discard(root/'missing')
            self.assertEqual([x.name for x in root.iterdir()], ['real'])
            self.assertTrue((root/'real/keep.cpp').is_file())

    def test_copy_leaves_the_source_alone(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d).resolve()
            (root/'game/code').mkdir(parents=True)
            (root/'game/code/a.h').write_bytes(b'int a;\r\n')
            (root/'game/build.vc6.toml').write_text('game = []')
            (root/'copy').mkdir()
            with patch('vc6_build.source_state', return_value=('abc', False)):
                copy, origin = shift.take_folder(root/'game/code', root/'copy')
            (copy/'a.h').write_bytes(b'changed')
            self.assertEqual((root/'game/code/a.h').read_bytes(), b'int a;\r\n')
            self.assertTrue((root/'copy/build.vc6.toml').is_file())
            self.assertEqual(origin['commit'], 'abc')

    def test_failed_build_gives_no_result(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d)/'original/code').mkdir(parents=True)
            (Path(d)/'project').mkdir()
            task = dict(root=str(Path(d)/'k1'), game='no-game', module='code/a', function='f', original=str(Path(d)/'original'), tree=str(Path(d)/'tree'),
                        code='code', project=str(Path(d)/'project'), count=0, visible=False)
            with patch.object(shift.diagnosis, 'diagnose', side_effect=SystemExit(2)), self.assertRaisesRegex(ValueError, 'build stopped'):
                shift.measure(task)
            self.assertFalse((Path(d)/'tree').exists())
            self.assertTrue((Path(d)/'project').is_dir())
            with self.assertRaises(FileExistsError):  # a used folder is never measured again
                shift.measure(task)

    def test_used_worker_is_refused(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d).resolve()
            (root/'attempt.json').write_text('{}')
            args = ['ra2', 'code/a', 'f', '--worker', 'old', '--file', 'a.h', '--line', '1']
            errors = io.StringIO()
            with patch.object(shift, 'worker', return_value=contextlib.nullcontext(root)), patch.object(shift, 'run') as run, \
                    contextlib.redirect_stderr(errors), self.assertRaises(SystemExit):
                shift.main(args)
            run.assert_not_called()
            self.assertIn('already has a run', errors.getvalue())


if __name__ == '__main__':
    unittest.main()
