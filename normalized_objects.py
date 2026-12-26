"""Normalized COFF digest for build-invariant checks.

Ignored, because they depend only on the output path, the toolchain install path and file layout, not on generated
code or data:
- the header timestamp;
- .debug$* section contents and sizes (they embed the output path and PDB name);
- auxiliary records of .debug$* section symbols (their lengths);
- auxiliary records of function, .bf, .ef and .lf symbols (line-number file offsets shift with debug section sizes);
- .file symbols and their auxiliary records (absolute source paths, including toolchain headers whose inline code is
  compiled into the object). Symbol indices in relocations and weak-external auxiliaries are renumbered as if the
  .file records were absent, because a longer path takes more auxiliary records and shifts every later index.
OMF objects (TASM) ignore the time and date of Borland dependency comments (COMENT class 0xE9: the source and include files'
modification times, which a fresh checkout changes) and every record checksum (which covers those bytes).
Everything else is hashed: all other section headers' names/sizes, contents and relocations, every other primary symbol
record, section-definition auxiliaries of non-debug sections (length, relocation count, checksum, COMDAT selection) and
the string table.
"""
import hashlib, json, pathlib, struct, sys

FILE, WEAK_EXTERNAL = 103, 105


def omf(b):
    """OMF bytes with dependency-comment timestamps and record checksums zeroed, or None if b is not a well-formed OMF file."""
    out, i = bytearray(b), 0
    while i + 3 <= len(b):
        kind, length = b[i], struct.unpack_from('<H', b, i + 1)[0]
        end = i + 3 + length
        if length == 0 or end > len(b):
            return None
        if kind == 0x88 and length >= 7 and b[i + 4] == 0xE9:   # COMENT: type, class 0xE9, time, date, name
            out[i + 5:i + 9] = bytes(4)
        out[end - 1] = 0
        i = end
        if kind in (0x8A, 0x8B):   # MODEND: anything after it is padding
            return bytes(out)
    return bytes(out) if i == len(b) else None


def digest(p):
    b = pathlib.Path(p).read_bytes(); h = hashlib.sha256()
    if b[:1] == bytes([0x80]) and omf(b) is not None:
        h.update(omf(b)); return h.hexdigest()
    if struct.unpack_from('<H', b, 0)[0] != 0x14c:
        h.update(b); return h.hexdigest()
    n, _, symptr, nsym = struct.unpack_from('<HIII', b, 2)
    # Symbol index map that skips .file records and their auxiliaries.
    renumber, kept, i = {}, 0, 0
    while i < nsym:
        storage, naux = struct.unpack_from('<BB', b, symptr + 18 * i + 16)
        if storage != FILE:
            for k in range(1 + naux):
                renumber[i + k] = kept + k
            kept += 1 + naux
        i += 1 + naux
    index = lambda value: struct.pack('<i', renumber.get(value, -1))
    debug = set()
    for i in range(n):
        o = 20 + 40 * i; name = b[o:o + 8]; sz, ptr, rel, _, nrel = struct.unpack_from('<IIIIH', b, o + 16)
        if name.startswith(b'.debug'):
            debug.add(i + 1); h.update(name); continue
        h.update(name); h.update(struct.pack('<I', sz))
        h.update(b[ptr:ptr + sz] if ptr else b'')
        for r in range(nrel if rel else 0):
            va, symbol, kind = struct.unpack_from('<IIH', b, rel + 10 * r)
            h.update(struct.pack('<I', va) + index(symbol) + struct.pack('<H', kind))
    i = 0
    while i < nsym:
        rec = b[symptr + 18 * i:symptr + 18 * i + 18]
        name = rec[:8]; value, section, typ, storage, naux = struct.unpack_from('<IhHBB', rec, 8)
        if storage == FILE:
            i += 1 + naux; continue
        h.update(rec)
        skip = (storage == 3 and value == 0 and section in debug) or (typ >> 4) == 2 or name.rstrip(b'\0') in (b'.bf', b'.ef', b'.lf')
        for k in range(naux):
            aux = b[symptr + 18 * (i + 1 + k):symptr + 18 * (i + 2 + k)]
            if storage == WEAK_EXTERNAL and not skip:
                aux = index(struct.unpack_from('<I', aux, 0)[0]) + aux[4:]
            h.update(b'\0' * 18 if skip else aux)
        i += 1 + naux
    h.update(b[symptr + 18 * nsym:])  # string table
    return h.hexdigest()

def tree(root):
    r = pathlib.Path(root); return {p.relative_to(r).as_posix(): digest(p) for p in sorted(r.rglob('*.obj'))}

if __name__ == '__main__':
    a = tree(sys.argv[1])
    if len(sys.argv) > 2:
        b = tree(sys.argv[2]); d = sorted(k for k in set(a) | set(b) if a.get(k) != b.get(k)); print(len(a), 'objects; differing:', d)
    else:
        print(json.dumps(a, indent=1))
