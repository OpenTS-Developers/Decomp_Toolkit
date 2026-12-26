"""Portable byte, boundary and attribution checks on constructed EX and GL records."""
import struct
import sys
import unittest
from unittest.mock import patch
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import vc6_tuples as il
import vc6_callmap as mapping
import vc6_inline as inline


def fixture(handle=214):
    ops, info = [b'']*185, [b'']*41
    ops[83] = ops[70] = b'\x0f'
    ops[84] = b'\x02\x0f'
    ops[38] = b'\x08'
    info[32] = b'\x15'
    info[31], info[2], info[1] = b'\x14', b'\x03', b'\x01'
    sym = il.symbol_bytes(handle)
    ex = b'\x5b\x80'+struct.pack('<I', 8)+bytes(2)+b'\x4f\x1f\x01\x4f\x20\x08\x4f\x02\x01\0\x4f\x01\x02'
    ex += b'\x53\x53\x26'+sym+b'\x46\x4f\x01\x04\x54\x01\x54\x00\x4d'
    gl = bytes.fromhex('11860396ba3001')+struct.pack('<I', handle+1)+bytes.fromhex('01020000000c00801821')+b'\x12\x01\0probe.cpp\0'
    gl += b'\x0e'+sym+b'\0name\0'+bytes.fromhex('010504240001080006400001')+b'\x0a\0\0\0'
    event = dict(name='name', handle=handle, ex=8, sy=0, cost=6, flags=64, formals=1)
    profile = dict(cwd=str(Path.cwd()), source=str(Path.cwd()), inputs={str(Path.cwd()/'probe.cpp'): 'unused'})
    return [ex, gl, 1, (ops, info), [event], profile, 'name']


@patch.object(Path, 'read_bytes', return_value=b'a\nb\nc\nd\n')
class Tuples(unittest.TestCase):
    def test_widths_and_signed_cost(self, read):
        for handle in (214, 32767, 32768, 65540):
            a = il.analyze(*fixture(handle))
            self.assertEqual(a['operations'], 6)
            self.assertEqual(a['bodies'][0]['costs'], {'1:2': 4, '1:4': 2})
        self.assertEqual([il.stored(n) for n in (32767, 32768, 65535, 65536)], [32767, -32768, -1, -1])

    def test_changed_location_same_total(self, read):
        f = fixture()
        f[0] = f[0].replace(b'\x4f\x01\x04', b'\x4f\x01\x63')
        self.assertEqual(il.analyze(*f)['bodies'][0]['costs'], {'1:2': 4, 'unassigned': 2})
        f[5]['inputs'] = {}
        self.assertEqual(il.analyze(*f)['bodies'][0]['costs'], {'unassigned': 6})

    def test_damage(self, read):
        ex, gl = fixture(65540)[:2]
        for stream in (ex[:-1], ex+b'\x00', ex[:6]+b'\x01'+ex[7:], ex[:8]+b'\xff'+ex[9:], ex[:-9]):
            f = fixture(65540)
            f[0] = stream
            with self.assertRaises(ValueError):
                il.analyze(*f)
        for stream in (gl[:-1], gl+gl, gl[:-4]+b'\x07'+gl[-3:]):
            f = fixture(65540)
            f[1] = stream
            with self.assertRaises(ValueError):
                il.analyze(*f)
        f = fixture()
        f[4][0]['cost'] += 1
        with self.assertRaises(ValueError):
            il.analyze(*f)

    def test_missing_event_and_end(self, read):
        f = fixture()
        f[0] = f[0].replace(b'\x46\x4f', b'\x2d\xff\x7f\x4f')
        f[3][0][45] = b'\x08'
        with self.assertRaisesRegex(ValueError, 'Out-of-range'):
            il.analyze(*f)
        f = fixture()
        f[4], f[6] = [], None
        with self.assertRaisesRegex(ValueError, 'missing GL'):
            il.analyze(*f)
        f = fixture()
        f[0] = f[0][:-2]+b'\x01\x4d'
        with self.assertRaisesRegex(ValueError, 'scope closure'):
            il.analyze(*f)

    def test_owner_conflicts_and_empty(self, read):
        f = fixture(65540)
        gl = f[1]
        cut = gl.index(b'\x0e'+il.symbol_bytes(65540))
        f[4], f[6] = [], None
        f[1] = gl[:cut]+gl[-4:]
        self.assertEqual(il.analyze(*f)['unrecorded'], 1)
        f[1] = gl[:cut]+b'\x08\0'+il.symbol_bytes(65540)+b'constant\0\x01\x01\0\x04\x02\x0d\0'+gl[-4:]
        with self.assertRaisesRegex(il.GLFailure, 'EX owner'):
            il.analyze(*f)
        f[0] = f[0][:2]+struct.pack('<I', 18)+bytes(12)+f[0][8:]
        f[1] = gl[:-10]+bytes.fromhex('120006414200')+gl[-4:]
        f[4] = [dict(fixture(65540)[4][0], ex=18, flags=0x4241, formals=0)]
        self.assertEqual(il.analyze(*f)['recorded'], 1)
        f[4] = []
        f[1] = f[1][:cut]+b'\x04'+f[1][cut+1:]
        with self.assertRaises(il.GLFailure):
            il.analyze(*f)

    def test_record_ownership(self, read):
        # The short function-like prefix is the middle of a long constant record.
        f = fixture(65540)
        actual = f[1][-4:]
        self.assertEqual(actual, b'\x0a\0\0\0')
        entry = b'\x08\0'+il.symbol_bytes(64270)+b'value\0\x01\x01\0\x04\x02\x0d\0'
        offset = len(f[1])-4
        f[1] = f[1][:-4]+entry+actual
        index = il.analyze(*f)['framing']
        hit, = [v for v in index['embedded'] if v['handle'] == 507]
        self.assertEqual(hit, dict(handle=507, offset=offset+2, start=offset, end=offset+len(entry), tag=8, owner=64270))
        self.assertEqual(index['records'], 4)
        for damaged in (entry[:-1], entry[:2]+b'\x00\x80\0\0'+entry[6:], entry[:-3]+b'\x09'+entry[-2:]):
            with self.assertRaises(il.GLFailure) as cm:
                il.gl_index(f[1][:offset]+damaged+actual, 1, f[4])
            self.assertIn('offset', cm.exception.detail)

    def test_no_prefix_rescue(self, read):
        f = fixture(507)
        gl = f[1]
        site = gl.index(b'\x0e'+il.symbol_bytes(507))
        # A true definition and a spurious prefix can coexist.
        gl = gl[:7]+struct.pack('<I', 70000)+gl[11:]
        extra = b'\x08\0'+il.symbol_bytes(64270)+b'other\0\x01\x01\0\x04\x02\x0d\0'
        real = gl[site:-4]
        self.assertEqual(len(il.gl_index(gl[:-4]+extra+gl[-4:], 1, f[4])[0]), 1)
        for bad in [real, real[:3]+b'\x01'+real[4:], b'\x0e\xaa\0'+real[3:], real+real, b'\xff'+real]:
            with self.assertRaises(il.GLFailure):
                il.gl_index(gl[:site]+bad+gl[-4:], 1, [])
        alt = b'\x0e'+il.symbol_bytes(506)+real[3:]
        for part in (real+alt+real, alt+real+alt, real+alt):
            with self.assertRaises(il.GLFailure):
                il.gl_index(gl[:site]+part+gl[-4:], 1, f[4])
        with self.assertRaises(il.GLFailure):
            il.gl_index(gl, 1, [dict(f[4][0], sy=1)])
        with self.assertRaises(il.GLFailure):
            il.gl_index(gl, 1, [dict(f[4][0], name='other')])

    def test_repeated_occurrences(self, read):
        self.assertEqual(mapping.unique_slots([2], [2, 1, 2]), [None])
        self.assertEqual(mapping.unique_slots([2, 2], [2, 1, 2]), [0, 2])
        self.assertEqual(mapping.unique_slots([2, 3], [3, 2]), [None, None])

    def test_validate_before_placement(self, read):
        def body(i, children):
            return dict(handle=i, record=dict(name='?f'+str(i), cost=i),
                        calls=[dict(handle=j, line=4, source='probe.cpp') for j in children])

        root = dict(body(1, [2, 2]), tuples=[])
        analysis = dict(bodies=[root, body(2, [3]), body(3, [])])
        sites = [dict(parent=p, handle=i, name='?f'+str(i), cost=i, decision='expanded', occurrence=1)
                 for p, i in [(None, 2), (0, 3)]]
        trace = dict(root='?f1', root_handle=1, cost=1, sites=sites)
        placed = mapping.associate(analysis, trace)
        self.assertEqual((placed['local'], placed['aligned']), (1, 0))
        for change in (dict(cost=3), dict(name='?f3')):
            with self.assertRaises(ValueError):
                mapping.associate(analysis, dict(trace, sites=[dict(sites[0], **change), sites[1]]))
        with self.assertRaises(ValueError):
            mapping.associate(analysis, dict(trace, root='?f2'))
        analysis['bodies'].pop()
        self.assertEqual(mapping.associate(analysis, trace)['missing_records'], [1])

    def test_empty_confirmation(self, read):
        trace = dict(root='a', root_handle=1, cost=10, sites=[], terminals=[], events=2, finish=[0, 10])
        inline.combine(dict(trace), dict(trace, lists=[0]))
        for counts in ([], [1], [0, 0]):
            with self.assertRaises(ValueError):
                inline.combine(dict(trace), dict(trace, lists=counts))
