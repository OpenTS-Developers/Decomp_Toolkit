"""Read Windows resource payloads and verify that LINK retained a compiled .res input."""
import hashlib
import pathlib
import struct


def _record(keys, payload):
    return {'ids': list(keys), 'size': len(payload), 'sha256': hashlib.sha256(payload).hexdigest()}


def compiled_resources(path):
    data = pathlib.Path(path).read_bytes()
    records = []
    pos = 0
    while pos < len(data):
        size, header = struct.unpack_from('<II', data, pos)
        if header < 24 or pos + header + size > len(data):
            raise ValueError('Invalid resource record: ' + str(path))
        cursor = pos + 8
        keys = []
        for _ in range(2):
            word = struct.unpack_from('<H', data, cursor)[0]
            cursor += 2
            if word == 0xffff:
                key = struct.unpack_from('<H', data, cursor)[0]
                cursor += 2
            else:
                start = cursor - 2
                while word:
                    word = struct.unpack_from('<H', data, cursor)[0]
                    cursor += 2
                key = data[start:cursor-2].decode('utf-16le')
            keys.append(key)
        cursor = (cursor + 3) & ~3
        language = struct.unpack_from('<H', data, cursor + 6)[0]
        if size:
            records.append(_record(keys + [language], data[pos+header:pos+header+size]))
        pos = (pos + header + size + 3) & ~3
    return records


def image_resources(path):
    data = pathlib.Path(path).read_bytes()
    if data[:2] != b'MZ':
        raise ValueError('Not a PE image: ' + str(path))
    pe = struct.unpack_from('<I', data, 60)[0]
    if data[pe:pe+4] != b'PE\0\0' or struct.unpack_from('<H', data, pe+24)[0] != 0x10b:
        raise ValueError('Not a PE32 image: ' + str(path))
    count = struct.unpack_from('<H', data, pe+6)[0]
    optional_size = struct.unpack_from('<H', data, pe+20)[0]
    sections = [struct.unpack_from('<8sIIII', data, pe+24+optional_size+40*i) for i in range(count)]

    def offset(rva, size=1):
        for _, virtual_size, va, raw_size, raw in sections:
            if va <= rva and rva + size <= va + raw_size and raw + rva - va + size <= len(data):
                return raw + rva - va
        raise ValueError('Resource RVA outside image file: ' + hex(rva))

    rva, size = struct.unpack_from('<II', data, pe+24+112)
    records = []
    if not rva or not size:
        return records
    base = offset(rva, size)
    visited = set()

    def walk(relative, keys):
        if relative in visited or len(keys) >= 3:
            raise ValueError('Invalid resource directory')
        visited.add(relative)
        named, numbered = struct.unpack_from('<HH', data, base+relative+12)
        for i in range(named + numbered):
            name, child = struct.unpack_from('<II', data, base+relative+16+8*i)
            if name & 0x80000000:
                start = base + (name & 0x7fffffff)
                length = struct.unpack_from('<H', data, start)[0]
                name = data[start+2:start+2+length*2].decode('utf-16le')
            if child & 0x80000000:
                walk(child & 0x7fffffff, keys + [name])
            else:
                payload_rva, payload_size = struct.unpack_from('<II', data, base+child)
                start = offset(payload_rva, payload_size)
                records.append(_record(keys + [name], data[start:start+payload_size]))
    walk(0, [])
    return records


def verify_resources(image, resource):
    expected = compiled_resources(resource)
    actual = image_resources(image)
    key = lambda item: repr(item['ids'])
    if not expected or sorted(expected, key=key) != sorted(actual, key=key):
        raise ValueError('Linked Windows resources differ from compiled resource input')
    return {'status': 'passed', 'entries': len(actual), 'payload_bytes': sum(item['size'] for item in actual), 'resources': actual}


if __name__ == '__main__':
    import argparse
    import json
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image', required=True, type=pathlib.Path)
    parser.add_argument('--compiled', required=True, type=pathlib.Path)
    parser.add_argument('--original', required=True, type=pathlib.Path)
    parser.add_argument('--out', type=pathlib.Path)
    args = parser.parse_args()
    receipt = verify_resources(args.image, args.compiled)
    original = image_resources(args.original)
    key = lambda item: repr(item['ids'])
    if sorted(original, key=key) != sorted(receipt['resources'], key=key):
        raise SystemExit('Linked Windows resources differ from the original image')
    receipt['original_payloads_identical'] = True
    receipt['files'] = {name: {'path': str(path), 'sha256': hashlib.sha256(path.read_bytes()).hexdigest()}
                        for name, path in [('image', args.image), ('compiled', args.compiled), ('original', args.original)]}
    output = json.dumps(receipt, indent=2) + '\n'
    if args.out:
        args.out.write_text(output, encoding='utf-8')
    print(json.dumps({name: receipt[name] for name in ('status', 'entries', 'payload_bytes', 'original_payloads_identical')}))
