"""Portable corruption and isolation controls for VC6 capture."""
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import vc6_capture as capture
import vc6_lab as lab


def synthetic(operand=44, alignment=0x00500000, target=b'_helper', addend=0, extent=9):
    body = b'\x83\xec' + bytes([operand]) + b'\xe8' + struct.pack('<i', addend) + b'\xc3'
    header = struct.pack('<HHIIIHH', 332, 1, 0, 79, 3, 0, 0)
    section = struct.pack('<8sIIIIIIHHI', b'.text', 0, 0, 9, 60, 69, 0, 1, 0, 0x60000020 | alignment)
    relocation = struct.pack('<IIH', 4, 2, 20)
    fn = struct.pack('<8sIhHBB', b'_caller', 0, 1, 32, 2, 1) + struct.pack('<II10x', 0, extent)
    symbol = struct.pack('<8sIhHBB', target, 0, 0, 0, 2, 0)
    return header + section + body + relocation + fn + symbol + struct.pack('<I', 4)


def streams(folder, signature):
    # Minimal active directory and an obsolete copy of the signature.
    folder.mkdir()
    data = bytearray(4096)
    data[:44] = b'Microsoft C/C++ program database 2.00\r\n\x1aJG\0\0'
    struct.pack_into('<IHHI4xH', data, 44, 1024, 1, 4, 22, 2)
    struct.pack_into('<Ii4xI4xH', data, 2048, 2, 0, 12, 3)
    data[1028:1036] = data[3076:3084] = signature
    (folder / 'compiler.pdb').write_bytes(data)
    (folder / 'in').write_bytes(b'\x09\x21\x01')
    (folder / 'sy').write_bytes(b'\x03\x01\x04\x04')
    (folder / 'gl').write_bytes(bytes.fromhex('11860396ba30010000'))
    (folder / 'ex').write_bytes(bytes.fromhex('5b80f403004d'))
    (folder / 'db').write_bytes(bytes(12) + b'\x16\0' + signature + b'\x0ccompiler.pdb')


class CaptureChecks(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.a, self.b = self.root / 'a', self.root / 'b'
        streams(self.a, struct.pack('<II', 137, 1))
        streams(self.b, struct.pack('<II', 138, 1))

    def test_control_reloads_same_path(self):
        path = self.root / 'one.obj'
        path.write_bytes(synthetic())
        first = lab.control(path)
        for key, value in dict(operand=52, alignment=0x00400000, target=b'_other', addend=-4, extent=8).items():
            with self.subTest(key=key):
                path.write_bytes(synthetic(**{key: value}))
                self.assertNotEqual(first, lab.control(path))

    def test_truncate_each_stream(self):
        capture.same_capture(self.a, self.b)
        for name in capture.STREAMS:
            with self.subTest(stream=name):
                path = self.b / name
                original = path.read_bytes()
                path.write_bytes(original[:-1])
                with self.assertRaises(ValueError):
                    capture.same_capture(self.a, self.b)
                path.write_bytes(original)

    def test_old_pdb_pages_are_not_identity(self):
        path = self.a / 'compiler.pdb'
        data = bytearray(path.read_bytes())
        data[3076] = 77
        path.write_bytes(data)
        with self.assertRaisesRegex(ValueError, 'signature'):
            capture.inventory(self.a)

    def test_stale_header(self):
        unit = object.__new__(lab.Unit)
        unit.inputs = {'header': 'first'}
        with patch.object(unit, 'current_inputs', return_value={'header': 'changed'}), self.assertRaisesRegex(ValueError, 'inputs'):
            unit.verify()

    def test_component_identity(self):
        (self.root / 'CL.EXE').write_bytes(b'wrong version')
        with self.assertRaisesRegex(ValueError, 'CL.EXE'):
            lab.check_pins(self.root)

    def test_validate_receipt(self):
        unit = SimpleNamespace(profile={'sdk': str(self.root)}, temp=self.root, args=['/c', 'sample.cpp'])
        command = [str(self.root / 'VC98/Bin/CL.EXE'), '/c', '/d2il' + str(self.root / 'z00000'), 'sample.cpp']
        good = dict(command=command, exit=0)
        capture.validate_invocation(good, unit, '/d2il')
        for bad in [dict(good, exit=1), dict(good, command=command[:-1] + ['different.cpp']),
                    dict(good, command=command[:2] + ['/d1il' + str(self.root / 'z00000'), 'sample.cpp'])]:
            with self.assertRaises(ValueError):
                capture.validate_invocation(bad, unit, '/d2il')

    def test_refuse_escape(self):
        with self.assertRaises(ValueError):
            lab.child(self.root, '../outside')

    def test_capture_failure_is_specific(self):
        temp = r'D:\temp'
        message = r"fatal error C1083: Cannot open compiler intermediate file: 'D:\temp\a12450in': No such file"
        capture.validate_capture_error(2, message, temp)
        for code, text in [(0, message), (2, message.replace('a12450in', 'input.h')), (2, message + '\nerror C1001')]:
            with self.assertRaises(ValueError):
                capture.validate_capture_error(code, text, temp)


if __name__ == '__main__':
    unittest.main()
