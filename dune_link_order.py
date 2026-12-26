"""Read the original PE image and the COFF records of the Dune objects, converting TASM OMF modules first."""
import hashlib
import pathlib
import struct

import ws_paths

ROOT = pathlib.Path(__file__).resolve().parents[1]
SRC = ws_paths.source()


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class Image:
    def __init__(self, path):
        self.path = pathlib.Path(path)
        self.data = self.path.read_bytes()
        pe = struct.unpack_from('<I', self.data, 0x3c)[0]
        if self.data[:2] != b'MZ' or self.data[pe:pe + 4] != b'PE\0\0':
            raise ValueError('Expected original PE image')
        machine, count = struct.unpack_from('<HH', self.data, pe + 4)
        optional_size = struct.unpack_from('<H', self.data, pe + 20)[0]
        opt = pe + 24
        if machine != 0x14c or struct.unpack_from('<H', self.data, opt)[0] != 0x10b:
            raise ValueError('Expected i386 PE32')
        self.base = struct.unpack_from('<I', self.data, opt + 28)[0]
        self.sections = []
        for i in range(count):
            off = opt + optional_size + i * 40
            name, vs, va, size, raw = struct.unpack_from('<8sIIII', self.data, off)
            flags = struct.unpack_from('<I', self.data, off + 36)[0]
            self.sections.append((name.rstrip(b'\0').decode('ascii'), va, vs, raw, size, flags))

    def at(self, rva, size):
        matches = [s for s in self.sections if s[1] <= rva and rva + size <= s[1] + s[4]]
        if len(matches) != 1:
            raise ValueError('Original range has no unique file backing: ' + hex(rva))
        s = matches[0]
        off = s[3] + rva - s[1]
        if off + size > len(self.data):
            raise ValueError('Truncated original range')
        return self.data[off:off + size], off, bool(s[5] & 0x20000000)


def coff(path):
    data = path.read_bytes()
    machine, count, _, symptr, symbols, optional, _ = struct.unpack_from('<HHIIIHH', data)
    if machine != 0x14c or optional or symptr + symbols * 18 + 4 > len(data):
        raise ValueError('Invalid i386 COFF: ' + str(path))
    sections = []
    for i in range(count):
        off = 20 + 40 * i
        name, _, _, size, raw = struct.unpack_from('<8sIIII', data, off)
        flags = struct.unpack_from('<I', data, off + 36)[0]
        sections.append({'name': name.rstrip(b'\0').decode('ascii'), 'size': size, 'raw': raw, 'flags': flags,
                         'reloc': struct.unpack_from('<I', data, off + 24)[0], 'reloc_count': struct.unpack_from('<H', data, off + 32)[0]})
    strings = data[symptr + symbols * 18:]
    result = []
    i = 0
    while i < symbols:
        off = symptr + i * 18
        n = data[off:off + 8]
        if n[:4] == b'\0' * 4:
            start = int.from_bytes(n[4:], 'little')
            name = strings[start:strings.index(b'\0', start)].decode('ascii')
        else:
            name = n.rstrip(b'\0').decode('ascii')
        value, section, typ, storage, aux = struct.unpack_from('<IhHBB', data, off + 8)
        if section > 0:
            result.append({'name': name, 'value': value, 'section': section, 'type': typ, 'storage': storage})
        i += 1 + aux
    return sections, result


def map_coff_object(source, destination, *, producer_contract=None):
    """Inspect a native OMF input through checked VC5 LIB conversion; retain the input."""
    data = source.read_bytes()
    if producer_contract is not None:
        if data[:2] != b"\x4c\x01":
            raise ValueError("MASM producer contract requires an ordinary i386 COFF input")
        from masm_function_extents import enrich_coff
        return enrich_coff(source, destination, producer_contract)
    if data[:2] == b"\x4c\x01":
        return source, None
    if not data or data[0] != 0x80:
        raise ValueError("Expected i386 COFF or a TASM OMF module: " + str(source))
    cursor = records = 0
    while cursor < len(data):
        if cursor + 3 > len(data):
            raise ValueError("Truncated OMF record")
        size = int.from_bytes(data[cursor + 1:cursor + 3], "little")
        end = cursor + 3 + size
        if not size or end > len(data) or sum(data[cursor:end]) & 255:
            raise ValueError("Invalid OMF record/checksum")
        cursor = end
        records += 1
    from vc5_environment import run_tool
    destination.parent.mkdir(parents=True, exist_ok=True)
    library = destination.with_suffix(".lib")
    result = run_tool("lib", ["/nologo", "/machine:I386", "/out:" + str(library), str(source)],
                      cwd=destination.parent, capture_output=True, text=True, errors="replace", timeout=60)
    destination.with_suffix(".log").write_text(result.stdout + result.stderr, encoding="utf-8")
    if result.returncode:
        raise ValueError("Native OMF conversion failed: " + result.stdout + result.stderr)
    archive = library.read_bytes()
    if archive[:8] != b"!<arch>\n":
        raise ValueError("Native conversion did not produce a COFF archive")
    cursor = 8
    objects = []
    while cursor < len(archive):
        header = archive[cursor:cursor + 60]
        if len(header) != 60 or header[58:60] != b"`\n":
            raise ValueError("Invalid native COFF archive header")
        size = int(header[48:58])
        member = archive[cursor + 60:cursor + 60 + size]
        if len(member) != size:
            raise ValueError("Truncated native COFF archive member")
        if member[:2] == b"\x4c\x01":
            objects.append(member)
        cursor += 60 + size + (size & 1)
    if len(objects) != 1:
        raise ValueError("Expected exactly one native converted COFF member")
    destination.write_bytes(objects[0])
    coff(destination)
    return destination, {"source": str(source), "source_sha256": sha(source), "format": "TASM OMF",
                         "omf_records_checked": records, "coff": str(destination), "coff_sha256": sha(destination),
                         "conversion": "checked VC5 LIB, without modifying the build input"}
