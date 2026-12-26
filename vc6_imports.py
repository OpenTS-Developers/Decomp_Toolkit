"""Read PE32 imports and VC6 MAP publics."""
from collections import defaultdict
import re
import struct


class Image:
    def __init__(self, data):
        self.data = data
        pe = self.word(0x3c)
        if data[pe:pe + 6] != b'PE\0\0\x4c\x01' or self.half(pe + 24) != 0x10b:
            raise ValueError('Import inspection requires an i386 PE32 image')
        self.base = self.word(pe + 52)
        self.imports_rva = self.word(pe + 128)
        self.imports_size = self.word(pe + 132)
        table = pe + 24 + self.half(pe + 20)
        self.sections = [
            struct.unpack_from('<8sIIII12xI', data, table + index * 40) for index in range(self.half(pe + 6))
        ]
        self.slots = dict(self.imports()) if self.imports_rva else {}

    def half(self, offset):
        return struct.unpack_from('<H', self.data, offset)[0]

    def word(self, offset):
        return struct.unpack_from('<I', self.data, offset)[0]

    def offset(self, rva, length=1):
        for _, size, start, raw_size, raw, _ in self.sections:
            if start <= rva and rva + length <= start + min(size or raw_size, raw_size):
                return raw + rva - start
        raise ValueError(f'RVA 0x{rva:x} is not backed by the linked image')

    def string(self, rva):
        offset = self.offset(rva)
        return self.data[offset:self.data.index(b'\0', offset)].decode('ascii')

    def imports(self):
        for rva in range(self.imports_rva, self.imports_rva + self.imports_size - 19, 20):
            lookup, stamp, chain, name, first = struct.unpack_from('<IIIII', self.data, self.offset(rva, 20))
            if not any((lookup, stamp, chain, name, first)):
                return
            dll = self.string(name).lower()
            slot = first
            source = lookup or first
            while key := self.word(self.offset(source, 4)):
                entry = f'#{key & 0xffff}' if key & 0x80000000 else self.string(key + 2)
                yield slot, (dll, entry)
                source += 4
                slot += 4
        raise ValueError('The linked import directory has no terminator')


def map_publics(path, base):
    publics = defaultdict(list)
    location = re.compile(r'[0-9a-f]{4}:[0-9a-f]{8}', re.IGNORECASE)
    for line in path.read_text(encoding='latin1').splitlines():
        fields = line.split()
        if len(fields) < 4 or not location.fullmatch(fields[0]):
            continue
        _, name, address, *flags, origin = fields
        if not re.fullmatch(r'[0-9a-f]{8}', address, re.IGNORECASE) or ':' not in origin:
            continue
        dll = origin.rsplit(':', 1)[1].lower()
        if dll.endswith('.dll'):
            publics[dll].append((int(address, 16) - base, name, 'f' in flags))
    return publics
