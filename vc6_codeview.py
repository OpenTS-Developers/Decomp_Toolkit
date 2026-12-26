"""Bounded CodeView and type-server records for pinned native VC6 C++ compiler evidence."""
from collections import Counter
import struct
from vc6_capture import obj_identity, pdb_identity
from vc6_lab import check, sha
from vc6_sites import coff_body

U = struct.unpack_from


def tpi(data):
    """Read the active stream 2, ignoring unallocated and historical directory pages."""
    pdb_identity(data)
    size, _, count, length = U('<IHHI', data, 44)

    def read(index, start, n):
        check(0 < n <= len(data) and start + 2*((n+size-1)//size) <= len(index), 'Out-of-range MSF stream')
        pages = [U('<H', index, start+2*i)[0] for i in range((n+size-1)//size)]
        check(len(set(pages)) == len(pages) and all(0 < i < count for i in pages), 'Invalid type server pages')
        return b''.join(data[i*size:i*size+size] for i in pages)[:n]

    directory = read(data[:size], 60, length)
    streams = U('<I', directory)[0]
    check(3 <= streams <= (length-4)//8, 'Invalid stream table')
    sizes = [U('<i', directory, 4+i*8)[0] for i in range(3)]
    pos = 4+streams*8+2*sum((max(0, n)+size-1)//size for n in sizes[:2])
    table = read(directory, pos, sizes[2])
    version, start, low, high, n = U('<5I', table)
    check(version == 19961031 and start == 56 and low == 4096 and high >= low and start+n == len(table), 'Unknown TPI header')
    return type_records(table, start, low, high)


def records(data, offset):
    while offset < len(data):
        check(offset+4 <= len(data), 'Truncated CodeView record')
        size, tag = U('<HH', data, offset)
        end = offset+2+size
        check(size >= 2 and end <= len(data), 'Invalid CodeView size')
        yield offset, tag, data[offset:end]
        offset = end


def type_records(table, start, low=4096, high=None):
    result = {}
    for i, (_, tag, raw) in enumerate(records(table, start), low):
        check(len(raw) % 4 == 0, 'Unaligned type')
        result[i] = (tag, raw)
    check(high is None or high-low == len(result), 'Wrong TPI count')
    return result


def short_string(data, offset):
    check(0 <= offset < len(data) and offset+1+data[offset] <= len(data), 'Short CodeView name')
    return data[offset+1:offset+1+data[offset]].decode('latin1')


def describe(types, index):
    primitive = {0x10: 1, 0x11: 2, 0x12: 4, 0x20: 1, 0x21: 2, 0x22: 4, 0x30: 1, 0x40: 4, 0x41: 8,
                 0x70: 1, 0x71: 2, 0x72: 2, 0x73: 2, 0x74: 4, 0x75: 4}
    if index < 4096:
        return dict(index=index, width=4 if index >> 8 == 4 else primitive.get(index), leaf=None)
    check(index in types, 'Type outside matching stream')
    tag, raw = types[index]
    width = None
    label = None
    if tag in (0x1004, 0x1005):
        attrs = U('<H', raw, 6)[0]
        size = U('<H', raw, 20)[0]
        if size < 0x8000:
            label = short_string(raw, 22)
            if not attrs & 0x80 and size > 0:
                width = size
    elif tag == 0x1003:
        size = U('<H', raw, 12)[0]
        if 0 < size < 0x8000:
            width = size
    elif tag == 0x1002:
        if U('<I', raw, 8)[0] & 31 == 10:
            width = 4
    return dict(index=index, leaf=tag, width=width, label=label)


def debug_sections(obj):
    machine, count, _, symbols, _, opt = U('<HHIIIH', obj)
    check(machine == 0x14c and not opt and 20+40*count <= symbols <= len(obj), 'Expected i386 COFF')
    for i in range(count):
        name, size, pos, rel, _, nr = U('<8s8xIIIIH', obj, 20+40*i)
        if name not in (b'.debug$T', b'.debug$S', b'.debug$F'):
            continue
        check(20+40*count <= pos <= symbols-size and (not nr or 0 < rel <= symbols-10*nr), 'Invalid debug section')
        refs = {}
        for j in range(nr):
            offset, index, kind = U('<IIH', obj, rel+10*j)
            check(offset < size and offset not in refs, 'Invalid or duplicate debug relocation')
            refs[offset] = (index, kind)
        yield name, obj[pos:pos+size], refs


def symbol(obj, name):
    """COFF relocations use the physical index. The comparison uses the ordinal excluding auxiliary entries."""
    table, count = U('<II', obj, 8)
    strings = table+18*count
    end = strings+U('<I', obj, strings)[0]
    check(strings < end <= len(obj), 'Invalid strings')
    matches = []
    i = ordinal = 0
    while i < count:
        pos = table+18*i
        key, value, section, kind, _, aux = U('<8sIhHBB', obj, pos)
        check(i+aux < count, 'Truncated COFF symbol')
        if key[:4] == bytes(4):
            start = strings+int.from_bytes(key[4:], 'little')
            check(strings+4 <= start < end, 'Invalid string offset')
            key = obj[start:obj.index(b'\0', start, end)]
        if kind == 32 and section > 0 and key.rstrip(b'\0').decode('latin1') == name:
            check(aux, 'Missing procedure extent')
            size = U('<I', obj, pos+22)[0]
            matches.append(dict(index=i, ordinal=ordinal, offset=value, section=section, extent=size))
        ordinal += 1
        i += aux+1
    check(len(matches) == 1, 'Expected one bounded procedure')
    return matches[0]

def locate(obj, name, types):
    target = symbol(obj, name)
    index = target['index']
    data, fields, info = coff_body(obj, name, target['extent'], target['offset'])
    check(info['section'] == target['section'], 'Conflicting COFF procedure binding')
    fpo = None
    proc = None
    for kind, blob, refs in debug_sections(obj):
        if kind == b'.debug$F':
            check(len(blob) % 16 == 0, 'Invalid FPO table size')
            for pos, ref in refs.items():
                if ref[0] != index:
                    continue
                check(fpo is None and pos % 16 == 0 and ref[1] == 7, 'Bad FPO relocation')
                addend, size, locals_, params, flags = U('<IIIHH', blob, pos)
                check(not addend and size == len(data), 'Wrong FPO extent')
                fpo = dict(locals=locals_*4, parameters=params*4, saved=(flags>>8)&7, frame=flags>>14, flags=flags)
        if kind != b'.debug$S':
            continue
        selected = False
        for pos, tag, raw in records(blob, 4 if blob[:4] == b'\x02\0\0\0' else 0):
            if tag in (0x100a, 0x100b):
                check(not selected, 'Unclosed procedure')
                if refs.get(pos+32) != (index, 11):
                    continue
                check(not proc and refs.get(pos+36) == (index, 10), 'Bad procedure segment')
                size, begin, end, tp, addend, seg = U('<5IH', raw, 16)
                check(not seg and not addend and size == len(data) and begin <= end <= size, 'Wrong procedure span')
                proc = dict(target=target, name=name, display=short_string(raw, 39), type=describe(types, tp),
                            debug_span=[begin, end], flags=raw[38], variables=[], unsupported=[])
                selected = True
            elif selected:
                if tag == 6:
                    selected = False
                elif tag == 0x1006:
                    offset, tp = U('<iI', raw, 4)
                    proc['variables'].append(dict(name=short_string(raw, 12), displacement=offset, type=describe(types, tp)))
                elif tag == 0x1001:
                    tp, reg = U('<IH', raw, 4)
                    proc['variables'].append(dict(name=short_string(raw, 10), register=reg, type=describe(types, tp)))
                else:
                    proc['unsupported'].append([pos, tag])
        check(not selected, 'Procedure end missing')
    check(proc, 'Procedure record not bound by raw index')
    proc.update(fpo=fpo, collisions=sorted(k for k, n in Counter(x['displacement'] for x in proc['variables'] if 'displacement' in x).items() if n > 1))
    return proc, data, fields


def load(obj, pdb, expected, name):
    check(sha(obj) == expected['object'] and sha(pdb) == expected['pdb'], 'Stale procedure or type server')
    binary, server = obj.read_bytes(), pdb.read_bytes()
    check(obj_identity(binary) == pdb_identity(server), 'Mismatched type server')
    return locate(binary, name, tpi(server))
