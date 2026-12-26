"""Source manifest safety and joint outcome tests."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import vc6_manifest as manifest
from vc6_hypotheses import delta


class Source(unittest.TestCase):
    def test_exact_bytes(self):
        files = {'f.cpp': b'\x91\r\nabc\r\ndef\r\n'}
        edit = dict(file='f.cpp', find='abc\ndef', replace='// a\nreturn 1;')
        self.assertEqual(manifest.render(files, [edit])['f.cpp'], b'\x91\r\n// a\r\nreturn 1;\r\n')
        for change in (dict(file='../f.cpp'), dict(find='xyz'), dict(command='func'), dict(find='abc', replace='abc')):
            with self.assertRaises(ValueError):
                manifest.render(files, [dict(edit, **change)])
        with self.assertRaises(ValueError):
            manifest.render(files, [edit, dict(edit, find='bc')])
        with self.assertRaises(ValueError):
            manifest.render({'f.cpp': b'aaa'}, [dict(edit, find='aa')])

    def test_unsafe(self):
        for name in ('C:/a.cpp', '../a', 'a//file.h', 'sub/./file.h', 'NUL.cpp', 'a/b.', 'a.h:stream', '/out', 'a\\b'):
            with self.assertRaises(ValueError):
                manifest.relative(name)

    def test_directives(self):
        files = {'f.cpp': b'#pragma once\nreturn 1;', 'ok.h': b'\n'}
        for text in ('#pragma optimize("g",off)', '#include "../a.h"', '#include "x.h"', '#include MACRO',
                     '#line 1 "fake"', '#define X', '#/**/pragma once', '#if 1', '__pragma(optimize("g",off))'):
            with self.assertRaises(ValueError):
                manifest.render(files, [dict(file='f.cpp', find='return', replace=text+'\nreturn')])
        updated = manifest.render(files, [dict(file='f.cpp', find='return', replace='#include "ok.h"\nreturn')])
        self.assertIn(b'ok.h', updated['f.cpp'])
        files['ok.h'] = b'#include "../unknown.h"'
        with self.assertRaises(ValueError):
            manifest.render(files, [dict(file='f.cpp', find='return', replace='#include "ok.h"\nreturn')])

    def test_header_substitution(self):
        files = {'f.cpp': b'#include "old.h"\r\n', 'old.h': b'int x;', 'new.h': b'int y;'}
        edit = dict(file='f.cpp', find='old.h', replace='new.h')
        self.assertEqual(manifest.render(files, [edit])['f.cpp'], b'#include "new.h"\r\n')
        files['new.h'] = b'#pragma optimize("", on)'
        with self.assertRaises(ValueError):
            manifest.render(files, [edit])

    def test_stale_copy(self):
        from tempfile import TemporaryDirectory
        from vc6_hypotheses import check_copy
        with TemporaryDirectory() as folder:
            p = Path(folder)
            d = p/'code'
            d.mkdir()
            (d/'f.cpp').write_bytes(b'f')
            desc = p/'build.vc6.toml'
            desc.write_bytes(b'flags')
            args = (p, {'f.cpp': manifest.digest(b'f')}, b'flags')
            check_copy(*args)
            desc.write_bytes(b'/Od')
            with self.assertRaises(ValueError):
                check_copy(*args)
            desc.write_bytes(b'flags')
            (d/'shadow.h').write_bytes(b'')
            with self.assertRaises(ValueError):
                check_copy(*args)

    def test_equal_score_reference(self):
        def row(target):
            return dict(signatures={'guard': dict(digest='same', bindings=[target], placement=[1, 0])}, inputs={'x':'abc'}, storage='same', shape=target,
                        score=100, evidence=None)
        r = delta(row('first'), row('other'), dict(function='missing', protected=['guard']), None, None)
        self.assertEqual(r['protected_changes'], ['guard'])
        self.assertEqual(r['changed']['guard'], ['bindings'])
        self.assertEqual(r['unknown'], ['missing'])
