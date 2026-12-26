"""Tests of the COFF and archive readers."""
from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import dune_binary_providers as bp  # noqa: E402


def coff(sections=None, symbols=None):
    sections = sections or [dict(name='.text', payload=b'\xc3', flags=0x60000020, relocs=[])]
    symbols = symbols or [('function', 0, 1, 32, 2, [])]
    data = bytearray(20 + 40 * len(sections))
    for i, section in enumerate(sections):
        payload = section['payload']; relocations = section.get('relocs', [])
        raw = len(data) if payload else 0
        data.extend(payload)
        reloc = len(data) if relocations else 0
        for entry in relocations: data.extend(struct.pack('<IIH', *entry))
        struct.pack_into('<8sIIIIIIHHI', data, 20 + 40 * i, section['name'].encode(), 0, 0,
                         section.get('size', len(payload)), raw, reloc, 0, len(relocations), 0, section['flags'])
    pointer = len(data); strings = bytearray(b'\0' * 4); count = 0
    for name, value, section, typ, storage, aux in symbols:
        encoded = name.encode()
        if len(encoded) <= 8:
            rawname = encoded.ljust(8, b'\0')
        else:
            rawname = struct.pack('<II', 0, len(strings)); strings.extend(encoded + b'\0')
        data.extend(rawname + struct.pack('<IhHBB', value, section, typ, storage, len(aux)))
        for row in aux: data.extend(row)
        count += 1 + len(aux)
    struct.pack_into('<I', strings, 0, len(strings)); data.extend(strings)
    struct.pack_into('<HHIIIHH', data, 0, 0x14c, len(sections), 0, pointer, count, 0, 0)
    return bytes(data)


def archive(members):
    data = bytearray(b'!<arch>\n')
    for label, payload in members:
        header = (label.ljust(16) + '0'.ljust(12) + '0'.ljust(6) + '0'.ljust(6) + '100666'.ljust(8)
                  + str(len(payload)).ljust(10) + '`\n').encode('ascii')
        assert len(header) == 60
        data.extend(header); data.extend(payload)
        if len(payload) & 1: data.extend(b'\n')
    return bytes(data)


class ParserTests(unittest.TestCase):
    def refused(self, code, call, *args):
        with self.assertRaises(bp.Refusal) as caught: call(*args)
        self.assertEqual(caught.exception.code, code)

    def test_archive_exact_offset_duplicate_labels(self):
        data = archive([('DLL.dll/', coff()), ('DLL.dll/', coff())])
        members = bp.parse_archive(data)
        self.assertEqual(len(members), 2)
        self.assertEqual(members[0].label, members[1].label)
        self.assertGreater(members[1].header_offset, members[0].header_offset)

    def test_archive_longname_label_is_never_a_path(self):
        members = bp.parse_archive(archive([('//', b'..\\malicious\\object.obj\0'), ('/0', coff())]))
        self.assertEqual(members[1].label, '..\\malicious\\object.obj')
        self.assertEqual(members[1].payload, coff())
        gnu = bp.parse_archive(archive([('//', b'../other.obj/\n'), ('/0', coff())]))
        self.assertEqual(gnu[1].label, '../other.obj')

    def test_archive_malformed_headers_truncation_padding(self):
        good = archive([('x.obj/', b'x')])
        cases = [good[:7], good[:-1], good + b'x', good[:66] + b'xx' + good[68:]]
        bad = bytearray(good); bad[56:66] = b'-1        '; cases.append(bytes(bad))
        bad = bytearray(good); bad[-1] = 0; cases.append(bytes(bad))
        for data in cases:
            with self.subTest(data=data): self.refused('archive', bp.parse_archive, data)

    def test_archive_longname_bounds_termination_ambiguity(self):
        for members in ([('/0', coff())], [('//', b'name\0'), ('/1', coff())],
                        [('//', b'not-terminated'), ('/0', coff())], [('//', b'a\0'), ('//', b'b\0')]):
            with self.subTest(members=members): self.refused('archive', bp.parse_archive, archive(members))

    def test_real_defined_function_not_undefined_data_or_iat(self):
        for section, typ, storage, flags in ((0, 32, 2, 0x60000020), (1, 0, 2, 0x60000020),
                                             (1, 32, 2, 0xc0000040), (1, 32, 103, 0x60000020)):
            obj = bp.Coff(coff([dict(name='.text', payload=b'\xc3', flags=flags)], [('target', 0, section, typ, storage, [])]))
            self.refused('not-function', obj.exact_symbol, bp.raw_fact(obj, obj.symbols[0]), True)
        obj = bp.Coff(coff()); self.assertEqual(obj.exact_symbol(bp.raw_fact(obj, obj.symbols[0]), True).type, 32)

    def test_duplicate_raw_names_are_not_identity(self):
        obj = bp.Coff(coff(symbols=[('f', 0, 1, 32, 2, []), ('f', 0, 1, 32, 2, [])]))
        self.refused('raw-symbol', obj.exact_symbol, bp.raw_fact(obj, obj.symbols[0]), True)

    def test_coff_table_string_aux_and_raw_bounds(self):
        raw = coff(symbols=[('very_long_raw_function', 0, 1, 32, 2, [])])
        cases = [raw[:19], raw[:-1]]
        pointer = struct.unpack_from('<I', raw, 8)[0]
        bad = bytearray(raw); struct.pack_into('<I', bad, pointer + 4, 0xffffffff); cases.append(bytes(bad))
        bad = bytearray(raw); bad[pointer + 17] = 5; cases.append(bytes(bad))
        bad = bytearray(raw); struct.pack_into('<I', bad, 40, pointer); cases.append(bytes(bad))
        bad = bytearray(raw); bad[-1] = 65; cases.append(bytes(bad))
        for data in cases:
            with self.subTest(data=data): self.refused('coff', bp.Coff, data)

    def test_coff_relocation_missing_index_aux_overlap_and_boundary(self):
        for reloc in ([(1, 99, 6)], [(4, 0, 6)], [(0, 0, 6), (2, 0, 6)]):
            raw = coff([dict(name='.text', payload=b'\0' * 6, flags=0x60000020, relocs=reloc)])
            self.refused('coff-relocation', bp.Coff, raw)
        raw = coff([dict(name='.text', payload=b'\0' * 6, flags=0x60000020, relocs=[(0, 1, 6)])],
                   [('f', 0, 1, 32, 2, [b'\0' * 18])])
        self.refused('coff-relocation', bp.Coff, raw)

    def test_section_aux_geometry_and_truncated_reloc_table(self):
        raw = coff(symbols=[('.text', 0, 1, 0, 3, [b'\0' * 18])])
        self.refused('coff', bp.Coff, raw)
        raw = bytearray(coff([dict(name='.text', payload=b'\0' * 6, flags=0x60000020, relocs=[(0, 0, 6)])]))
        struct.pack_into('<H', raw, 52, 100)
        self.refused('coff', bp.Coff, bytes(raw))

    def test_function_auxiliary_index_and_extent_bounds(self):
        for aux in (struct.pack('<IIIIH', 999, 0, 0, 0, 0), struct.pack('<IIIIH', 0, 100, 0, 0, 0),
                    struct.pack('<IIIIH', 0, 0, 0, 999, 0)):
            with self.subTest(aux=aux):
                self.refused('coff', bp.Coff, coff(symbols=[('f', 0, 1, 32, 2, [aux])]))

    def test_unsupported_type7_debugS_but_existing_debugF_supported(self):
        for section, accepted in (('.debug$S', False), ('.debug$F', True)):
            obj = bp.Coff(coff([dict(name=section, payload=b'\0' * 4, flags=0x42000040, relocs=[(0, 0, 7)])],
                               [('x', 0, 1, 0, 3, [])]))
            if accepted: obj.consumer_supported()
            else: self.refused('unsupported-reader', obj.consumer_supported)
        self.refused('unsupported-relocation', bp.Coff,
                     coff([dict(name='.text', payload=b'\0' * 4, flags=0x60000020, relocs=[(0, 0, 99)])]))


if __name__ == '__main__':
    unittest.main()
