"""Checked front-end evidence for offline VC6 call forecasts. Never invoke C2 here."""
from collections import Counter
import json
from pathlib import Path
import struct

from vc6_callmap import assignment_order, calls
from vc6_capture import inventory
from vc6_lab import check, child, sha
from vc6_manifest import digest
from vc6_tuples import gl_index, inspect_body, split, tables, file_map


def fingerprint(rows):
    return digest(json.dumps(rows, sort_keys=True, separators=(',', ':')).encode())


def read_front(folder, unit, expected, *, probe=False):
    """Derive body identities from C1 alone. SY span ends are bounds, not decoded object lifetimes."""
    check(inventory(folder) == expected, 'Front-end stream changed')
    streams = {k: child(folder, k).read_bytes() for k in ('gl', 'ex', 'sy', 'in')}
    gl, ex, sy = [streams[k] for k in ('gl', 'ex', 'sy')]
    owners = {}
    records, paths, framing = gl_index(gl, len(sy), owners=owners)
    names = {r['handle']: r['name'] for r in records.values()}
    name_counts = Counter(names.values())
    offsets = sorted(r['sy'] for r in records.values())
    check(len(set(offsets)) == len(offsets), 'SY owners share a start')
    ends = dict(zip(offsets, offsets[1:]+[len(sy)]))
    resolved = file_map(paths, paths, unit)
    files = {}
    for key, row in resolved.items():
        name = row['source']
        if name:
            path = Path(name)
            if probe and path.name == 'probe.cpp':
                files[key] = 'probe.cpp'
            elif path.is_relative_to(Path(unit['source'])):
                files[key] = path.relative_to(unit['source']).as_posix()
    high = struct.unpack_from('<I', gl, 7)[0]
    formats = tables(Path(unit['preflight']['sdk'])/'VC98/Bin/C1XX.DLL')
    bodies, seen, prelude = [], set(), []
    for events in split(ex, formats, prelude, high):
        record = records.pop(events[0][0], None)
        body = inspect_body(events, record, {}, False)
        handle = body['handle']
        check(0 < handle < high and handle not in seen, 'Invalid EX identity')
        seen.add(handle)
        if not record:
            check(handle not in owners, 'Conflicting EX ownership')
            continue
        file_id = line = None
        coordinates = set()
        ops = []
        for start, end, op, sub, args in events:
            if sub == 2:
                file_id, line = args[0], None
            if sub == 1:
                line = args[0]
            if sub is None:
                if file_id in files and line and 0 < line <= resolved[file_id]['lines']:
                    coordinates.add((files[file_id], line))
                ops.append([op, args])
        tokens = assignment_order(events, calls(events, names, resolved), names)
        children = None if tokens is None else [
            dict(name=names.get(c['handle']), line=c['line'], file=files.get(c['file']), signature=c['signature'],
                 address=c['address'], call=c['call'], end=c['end'], nested=c['nested']) for c in tokens]
        sy_start = record['sy']
        bodies.append(dict(name=record['name'], handle=handle, unique=name_counts[record['name']] == 1, cost=record['cost'],
                           formals=record['formals'], flags=record['flags'], ex=[body['start'], body['end']], count=body['count'],
                           sy=[sy_start, ends[sy_start]], sy_hash=digest(sy[sy_start:ends[sy_start]]), ops=fingerprint(ops),
                           opcodes=fingerprint([op for op, _ in ops]), calls=children, lines=sorted(coordinates)))
    check(not records and inventory(folder) == expected, 'C1 body coverage or streams changed')
    return dict(schema='vc6-front.v1', streams={k: expected[k] for k in streams}, framing=framing,
                bodies=bodies, total=len(seen), unobserved=len(seen)-len(bodies), prelude=fingerprint(prelude))
