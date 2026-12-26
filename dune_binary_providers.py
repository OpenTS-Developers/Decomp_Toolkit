"""Strict readers for COFF objects and archives."""
from __future__ import annotations

import hashlib
import re
import struct
from dataclasses import dataclass

MAX_FILE = 256 * 1024 * 1024
MAX_OBJECT = 16 * 1024 * 1024


class Refusal(ValueError):
    def __init__(self, code, detail):
        self.code = code
        super().__init__(code + ': ' + detail)


def require(condition, code, detail):
    if not condition:
        raise Refusal(code, detail)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def fields(value, names, where):
    require(type(value) is dict and set(value) == set(names.split()), 'schema', 'Closed fields required: ' + where)


def uint(value, maximum=0xffffffff, minimum=0):
    require(type(value) is int and minimum <= value <= maximum, 'schema', 'Integer out of bounds')


def text(value, maximum=4096):
    require(type(value) is str and 0 < len(value) <= maximum and not any(ord(c) < 32 for c in value),
            'schema', 'Invalid text')


@dataclass(frozen=True)
class ArchiveMember:
    header_offset: int
    label: str
    payload: bytes

    @property
    def sha256(self):
        return digest(self.payload)


def parse_archive(data):
    require(8 <= len(data) <= MAX_FILE and data[:8] == b'!<arch>\n', 'archive', 'Invalid archive magic/size')
    rows = []
    longs = None
    offset = 8
    while offset < len(data):
        require(len(rows) < 10000 and offset + 60 <= len(data), 'archive', 'Truncated/excessive archive headers')
        header = data[offset:offset + 60]
        require(header[58:60] == b'`\n', 'archive', 'Invalid member trailer')
        for begin, end, pattern in ((16, 28, rb'[0-9]*'), (28, 34, rb'[0-9]*'),
                                    (34, 40, rb'[0-9]*'), (40, 48, rb'[0-7]*'), (48, 58, rb'[0-9]+')):
            require(re.fullmatch(pattern, header[begin:end].strip()) is not None, 'archive', 'Invalid header number')
        size = int(header[48:58].strip())
        require(size <= MAX_OBJECT and offset + 60 + size + (size & 1) <= len(data), 'archive', 'Member exceeds archive/limit')
        label_bytes = header[:16].rstrip(b' ')
        require(label_bytes and all(32 <= c < 127 for c in label_bytes), 'archive', 'Invalid member label')
        label = label_bytes.decode('ascii')
        body = data[offset + 60:offset + 60 + size]
        if size & 1:
            require(data[offset + 60 + size:offset + 61 + size] == b'\n', 'archive', 'Invalid even-byte padding')
        if label == '//':
            require(longs is None, 'archive', 'Duplicate longname table')
            longs = body
        rows.append((offset, label, body))
        offset += 60 + size + (size & 1)
    names = {}
    if longs is not None:
        pos = 0
        while pos < len(longs):
            # Microsoft uses NUL; GNU uses / followed by LF. Both require an entry start.
            nul, lf = longs.find(b'\0', pos), longs.find(b'/\n', pos)
            ends = [(n, width) for n, width in ((nul, 1), (lf, 2)) if n >= pos]
            require(ends, 'archive', 'Unterminated longname')
            end, width = min(ends)
            require(end > pos, 'archive', 'Empty longname')
            try:
                names[pos] = longs[pos:end].decode('utf-8')
            except UnicodeError as exc:
                raise Refusal('archive', 'Invalid longname encoding') from exc
            require(not any(ord(c) < 32 for c in names[pos]), 'archive', 'Control character in longname')
            pos = end + width
    result = []
    for offset, label, body in rows:
        if label not in ('/', '//') and label.startswith('/'):
            require(label[1:].isdigit() and int(label[1:]) in names, 'archive', 'Invalid longname reference')
            label = names[int(label[1:])]
        result.append(ArchiveMember(offset, label, body))
    return tuple(result)


@dataclass(frozen=True)
class CoffSymbol:
    index: int
    name: str
    value: int
    section: int
    type: int
    storage: int
    aux: tuple[bytes, ...]


@dataclass(frozen=True)
class Relocation:
    offset: int
    symbol_index: int
    kind: int


@dataclass(frozen=True)
class CoffSection:
    name: str
    size: int
    flags: int
    payload: bytes
    relocations: tuple[Relocation, ...]


class Coff:
    """Bounded ordinary i386 COFF reader, not a linker or a library loader."""
    def __init__(self, data, descriptor=False):
        require(20 <= len(data) <= MAX_OBJECT, 'coff', 'COFF size out of bounds')
        machine, count, stamp, pointer, number, optional, flags = struct.unpack_from('<HHIIIHH', data)
        require(machine == 0x14c and optional in ((0, 224) if descriptor else (0,)) and 1 <= count <= 256 and 1 <= number <= 100000,
                'coff', 'Unsupported architecture/header/table counts')
        if optional:
            require(len(data) >= 244 and data[20:22] == b'\x0b\x01', 'coff', 'Invalid old import descriptor optional header')
        header_end = 20 + optional + 40 * count
        strings = pointer + number * 18
        require(header_end <= pointer and strings + 4 <= len(data), 'coff', 'Symbol/section table exceeds file')
        length = struct.unpack_from('<I', data, strings)[0]
        require(4 <= length <= MAX_OBJECT and strings + length == len(data), 'coff', 'Invalid complete string-table extent')
        occupied = [(0, header_end), (pointer, strings + length)]
        def region(at, size):
            require(at >= header_end and at + size <= pointer, 'coff', 'Table/payload bounds')
            require(not any(at < end and start < at + size for start, end in occupied), 'coff', 'Overlapping COFF regions')
            occupied.append((at, at + size))
            return data[at:at + size]
        def string(at):
            require(4 <= at < length, 'coff', 'String offset outside table')
            end = data.find(b'\0', strings + at, strings + length)
            require(end != -1 and 0 < end - strings - at <= 4096, 'coff', 'Unterminated/oversize COFF name')
            try:
                return data[strings + at:end].decode('utf-8')
            except UnicodeError as exc:
                raise Refusal('coff', 'Invalid raw symbol encoding') from exc
        def short(raw):
            value, _, tail = raw.partition(b'\0')
            require(not any(tail), 'coff', 'Invalid short-name padding')
            try:
                return value.decode('ascii')
            except UnicodeError as exc:
                raise Refusal('coff', 'Invalid short-name encoding') from exc
        self.symbols = {}
        index = 0
        while index < number:
            at = pointer + 18 * index
            raw = data[at:at + 8]
            name = string(struct.unpack_from('<I', raw, 4)[0]) if raw[:4] == b'\0' * 4 else short(raw)
            value, section, typ, storage, aux = struct.unpack_from('<IhHBB', data, at + 8)
            require(-2 <= section <= count and index + aux < number and name, 'coff', 'Invalid symbol/auxiliary extent')
            self.symbols[index] = CoffSymbol(index, name, value, section, typ, storage,
                                            tuple(data[at + 18 * (i + 1):at + 18 * (i + 2)] for i in range(aux)))
            index += 1 + aux
        sections = []
        for i in range(count):
            raw, virtual, va, size, payload, relocs, lines, nreloc, nline, flags = struct.unpack_from('<8sIIIIIIHHI', data, 20 + optional + i * 40)
            name = short(raw)
            if name.startswith('/'):
                require(name[1:].isdigit(), 'coff', 'Invalid long section name')
                name = string(int(name[1:]))
            require(va == 0 and virtual <= MAX_OBJECT and size <= MAX_OBJECT and not flags & 0x01000000,
                    'coff', 'Unsupported virtual-address/overflow section')
            if flags & 0x80:
                require(payload == 0 and nreloc == 0, 'coff', 'BSS has initialized backing or relocations')
                body = b''
            else:
                body = region(payload, size) if size else b''
            rr = region(relocs, nreloc * 10) if nreloc else b''
            if nline:
                region(lines, nline * 6)
            result = []
            ranges = []
            for j in range(nreloc):
                off, target, kind = struct.unpack_from('<IIH', rr, j * 10)
                require(kind in (6, 7, 10, 11, 20), 'unsupported-relocation', 'Unsupported COFF relocation kind')
                width = 2 if kind == 10 else 4
                require(off + width <= size and target in self.symbols, 'coff-relocation', 'Relocation crosses section or targets aux/missing symbol')
                require(not any(off < end and start < off + width for start, end in ranges), 'coff-relocation', 'Overlapping relocation fields')
                ranges.append((off, off + width)); result.append(Relocation(off, target, kind))
            sections.append(CoffSection(name, size, flags, body, tuple(result)))
        self.sections = tuple(sections)
        for symbol in self.symbols.values():
            if symbol.type == 32 and symbol.aux:
                require(len(symbol.aux) == 1 and symbol.section > 0, 'coff', 'Unsupported function auxiliaries')
                tag, extent, line_pointer, next_function, tv = struct.unpack('<IIIIH', symbol.aux[0])
                require((tag == 0 or tag in self.symbols) and (next_function == 0 or next_function in self.symbols)
                        and (line_pointer == 0 or header_end <= line_pointer < pointer)
                        and symbol.value + extent <= self.sections[symbol.section - 1].size,
                        'coff', 'Function auxiliary index/extent outside COFF tables')
            if symbol.section > 0:
                section = self.sections[symbol.section - 1]
                old_section_record = (descriptor and symbol.storage == 104 and symbol.type == 0 and symbol.name == section.name
                                      and symbol.value == section.flags & ~0x00f00000 and not symbol.aux)
                require(old_section_record or symbol.value <= section.size, 'coff', 'Definition outside section')
                if symbol.storage == 3 and symbol.type == 0 and symbol.value == 0 and symbol.name == section.name and symbol.aux:
                    require(len(symbol.aux) == 1 and struct.unpack_from('<I', symbol.aux[0])[0] == section.size
                            and struct.unpack_from('<H', symbol.aux[0], 4)[0] == len(section.relocations), 'coff', 'Invalid section auxiliary geometry')

    def consumer_supported(self):
        for section in self.sections:
            for relocation in section.relocations:
                if section.name == '.debug$F':
                    require(relocation.kind == 7, 'unsupported-relocation', 'Unsupported FPO relocation')
                elif section.name == '.debug$S':
                    require(relocation.kind in (10, 11), 'unsupported-reader', 'Unchanged consumer does not support .debug$S relocation type7')
                else:
                    require(relocation.kind in (6, 20), 'unsupported-relocation', 'Unsupported nondebug relocation')

    def exact_symbol(self, pin, function=False):
        raw_schema(pin)
        symbol = self.symbols.get(pin['index'])
        require(symbol is not None and raw_fact(self, symbol) == pin, 'raw-symbol', 'Actual raw COFF symbol facts differ')
        require(len([s for s in self.symbols.values() if s.name == symbol.name]) == 1, 'raw-symbol', 'Ambiguous raw symbol name')
        if function:
            require(symbol.section > 0 and symbol.type == 32 and symbol.storage in (2, 3)
                    and self.sections[symbol.section - 1].flags & 0x20000020 == 0x20000020
                    and symbol.value < self.sections[symbol.section - 1].size, 'not-function', 'Actual defined executable function required')
        return symbol

    def span(self, symbol):
        section = self.sections[symbol.section - 1]
        end = min([s.value for s in self.symbols.values() if s.section == symbol.section and s.type == 32 and s.value > symbol.value]
                  + [section.size])
        return end - symbol.value


def raw_fact(obj, symbol):
    section = obj.sections[symbol.section - 1] if symbol.section > 0 else None
    return dict(index=symbol.index, name=symbol.name, section=symbol.section, value=symbol.value,
                type=symbol.type, storage=symbol.storage, section_name=section.name if section else None,
                section_flags=section.flags if section else None)


def raw_schema(value):
    fields(value, 'index name section value type storage section_name section_flags', 'raw COFF symbol')
    uint(value['index'], 100000); text(value['name']); uint(value['value']); uint(value['type'], 65535); uint(value['storage'], 255)
    require(type(value['section']) is int and -2 <= value['section'] <= 256, 'schema', 'Invalid COFF section')
    if value['section'] > 0:
        text(value['section_name']); uint(value['section_flags'])
    else:
        require(value['section_name'] is value['section_flags'] is None, 'schema', 'Undefined symbol has section facts')
