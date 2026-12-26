"""Read the pinned C1XX EX tuple grammar from a checked native capture."""
from collections import Counter
import struct
import re
from pathlib import Path

from vc6_lab import check, sha, PINS


def tables(dll):
    import pefile

    check(sha(dll) == PINS['C1XX.DLL'], 'Unsupported C1XX')
    with pefile.PE(str(dll), fast_load=True) as image:
        base = image.OPTIONAL_HEADER.ImageBase
        data = image.get_memory_mapped_image()
    def read(offset, size):
        result = []
        for index in range(size):
            address, _ = struct.unpack_from('<II', data, offset+8*index)
            if not address:
                result.append(b'')
                continue
            start = address-base
            check(0 < start < len(data), 'Invalid format pointer')
            result.append(data[start:data.index(0, start, start+32)])
        return result
    return read(0xbeaac, 185), read(0xbd9e8, 41)


class Cursor:
    def __init__(self, data, start=0, high=None):
        self.high = high
        self.data = data
        self.offset = start

    def take(self, n):
        pos = self.offset
        check(n >= 0 and 0 <= pos <= pos+n <= len(self.data), f'Bad operand length {n} at {pos:#x}')
        self.offset += n
        return self.data[pos:pos+n]

    def u8(self):
        return self.take(1)[0]

    def number(self, width):
        b = self.take(1)
        return int.from_bytes(self.take(width) if b == b'\x80' else b, 'little', signed=True)

    def symbol(self):
        low = int.from_bytes(self.take(2), 'little')
        value = low if low < 32768 else (int.from_bytes(self.take(2), 'little') << 15) + (low & 32767)
        check(self.high is None or value < self.high, f'Out-of-range EX symbol {value}')
        return value

    def type_code(self):
        first = self.u8()
        code = ((first & 127) << 8) + self.u8() if first >= 128 else first
        size = (code >> 4) & 255
        if code & 15 == 6 and not size:
            size = self.number(4)
        return code, size

    def constant(self):
        code, size = self.type_code()
        kind = code & 15
        if kind in (1, 2):
            data = self.take(1)
            if data == b'\x80':
                data += self.take(max(4, size//4*4))
            return code, data.hex()
        if kind in (5, 10):
            return code, self.take(12).hex()
        if kind in (3, 6, 7):
            return code, self.number(4)
        check(kind == 0, f'Unknown constant kind {kind} at {self.offset:#x}')
        return code, None

    def info(self, category, encoding):
        if category == 35:
            values = []
            while True:
                warning = self.number(2)
                if warning == -1:
                    return values
                values.append((warning+700, self.u8()))
        result = []
        for field in encoding:
            if field == 20:
                result.append(self.number(4))
            elif field in (1, 2, 14, 21):
                result.append(self.number(2))
            elif field == 3:
                result.append(self.symbol())
            elif field == 13:
                result.append(self.u8())
            elif field == 12:
                result.append(self.take(self.number(2)).hex())
            else:
                raise ValueError(f'Unsupported info format {field:#x} at {self.offset:#x}')
        return result

    def operands(self, encoding):
        values = []
        for field in encoding:
            if field in (1, 3, 7, 13, 14):
                values.append(self.u8())
            elif field in (2, 20, 22):
                values.append(self.number(4))
            elif field == 6:
                values.append(self.type_code())
            elif field in (8, 17):
                values.append(self.symbol())
            elif field == 11:
                values.append(self.constant())
            elif field == 21:
                values.append((self.symbol(), self.symbol(), self.number(2)))
            elif field not in (4, 5, 9, 12, 15, 16, 18, 19, 25, 27, 112):
                raise ValueError(f'Unsupported tuple format {field:#x} at {self.offset:#x}')
        return values


NO_FIELDS = frozenset((2, 3, 4, 5, 6, 8, 9, 10, 11, 12, 13, 14, 26, 27, 28, 31, 32, 33, 34, 35, 36, 55, 66, 67, 68, 89))


def decode(data, formats, high=None):
    ops, info = formats
    r = Cursor(data, high=high)
    check(r.take(2) == b'\x5b\x80', 'Wrong EX magic')
    first = int.from_bytes(r.take(4), 'little')
    check(not any(r.take(first-r.offset)), 'Unknown preamble')
    while r.offset < len(data):
        start = r.offset
        op = r.u8()
        if op == 0x4d:
            check(r.offset == len(data), 'Bytes after EX terminator')
            return
        check(op < len(ops), f'Unknown opcode {op:#x} at {start:#x}')
        # A null type descriptor is also used for some operand-free operations.
        if not ops[op] and op != 0x4f:
            check(op in NO_FIELDS, f'Unvalidated operand-free opcode {op:#x} at {start:#x}')
        sub = None
        if op == 0x4f:
            sub = r.u8()
            check(sub < len(info), f'Unknown info opcode at {start:#x}')
            check(info[sub] or sub in (17, 18, 25, 26), f'Unsupported empty info descriptor {sub:#x}')
            args = r.info(sub, info[sub])
        else:
            args = r.operands(ops[op])
        yield start, r.offset, op, sub, args
    raise ValueError('Missing EX terminator')

def symbol_bytes(handle):
    if handle < 0x8000:
        return struct.pack('<H', handle)
    return struct.pack('<HH', 0x8000 | (handle & 0x7fff), handle >> 15)


class GLFailure(ValueError):
    """Stop at the first unframed record. Subsequent offsets cannot be trusted."""
    def __init__(self, offset, tag, reason):
        self.detail = dict(offset=offset, tag=tag, reason=reason)
        super().__init__(f'GL at {offset:#x} (tag {tag}): {reason}')


def _string(r):
    end = r.data.index(0, r.offset, r.offset+2078)
    return r.take(end-r.offset+1)[:-1].decode('latin1')


def _attributes(r):
    r.number(4)
    attr = r.symbol()
    if attr & 0x200:
        r.symbol()
    r.number(4)
    return attr


def _function_prefix(r, kind):
    handle = r.symbol()
    check(r.u8() == 0, 'Unknown scope prefix')
    name = _string(r)
    check(name, 'Empty function name')
    if r.u8() & 128:
        r.u8()
    storage = r.u8()
    allowed = {4: (4, 10), 14: (3, 5), 16: (5,)}
    check(storage in allowed[kind], 'Unsupported function storage class')
    attr = _attributes(r)
    if attr & 12 == 12:
        r.u8()
        r.number(4)
        r.number(4)
    return handle, name


def _definition(r):
    handle, name = _function_prefix(r, 14)
    anchor = r.offset
    ex, sy = r.number(4), r.number(4)
    cost = r.number(2)
    flags = r.symbol()
    formals = r.number(2)
    return dict(name=name, handle=handle, ex=ex, sy=sy, cost=cost, flags=flags, formals=formals), anchor, r.offset


def read_function(gl, offset):
    r = Cursor(gl, offset)
    check(r.u8() == 14, 'Not a function definition')
    return _definition(r)


def gl_records(gl):
    """Walk the checked C++ profile sequentially. Unsupported kinds never trigger a resynchronizing scan."""
    if len(gl) < 21 or gl[:7] != bytes.fromhex('11860396ba3001') or gl[11:21] != bytes.fromhex('01020000000c00801821'):
        raise GLFailure(0, None, 'Unknown GL header')
    high = struct.unpack_from('<I', gl, 7)[0]
    seen = set()
    r = Cursor(gl, 21)
    # Pinned C2 dispatch RVA 1ce35. Each branch consumes a complete record including its leading tag.
    while r.offset < len(gl):
        start = r.offset
        kind = r.u8()
        handle = name = definition = anchor = None
        try:
            if kind == 18:  # file
                handle = r.symbol()
                name = _string(r)
                check(name and all(ord(c) >= 32 for c in name), 'Invalid file record')
            elif kind == 14:  # observed definition
                definition, anchor, _ = _definition(r)
                handle = definition['handle']
                name = definition['name']
            elif kind in (4, 16):
                handle, name = _function_prefix(r, kind)
                if kind == 16:
                    r.symbol()
            elif kind == 9:
                handle = r.symbol()
                _string(r)
                r.u8()
                _string(r)
            elif kind in (1, 2, 8, 11):
                check(r.u8() == 0, 'Unsupported symbol prefix')
                handle = r.symbol()
                if kind in (1, 2):
                    check(r.u8() in (0, 36), 'Unsupported data scope')
                name = _string(r)
                if kind == 8:  # length-delimited constant, including a possible long handle before the name
                    r.number(4)
                    check(r.u8() == 1 and r.u8() == 0 and r.number(4) == 4, 'Unsupported constant type')
                    size = r.u8()
                    check(size in (2, 4), 'Unsupported constant width')
                    r.take(size)
                elif kind == 11:
                    r.u8()
                    r.number(4)
                else:
                    if r.u8() & 128:
                        r.u8()
                    r.take(3)
                    _attributes(r)
                    if kind == 2:
                        r.number(4)
            elif kind == 10:
                r.number(4)
                _string(r)
                count = r.number(4)
                check(0 <= count <= len(gl)-r.offset, 'Bad trailer count')
                for _ in range(count):
                    r.u8()
                    _string(r)
                check(r.offset == len(gl), 'Trailing GL data')
            else:
                raise ValueError('Unsupported record kind')
            if handle is not None:
                check(0 < handle < high and handle not in seen, f'Invalid or duplicate GL handle {handle}')
                field = start + (2 if kind in (1, 2, 8, 11) else 1)
                encoded = symbol_bytes(handle)
                check(gl[field:field+len(encoded)] == encoded, 'Noncanonical GL handle')
                seen.add(handle)
        except ValueError as exc:
            raise GLFailure(start, kind, str(exc)) from exc
        yield start, r.offset, kind, handle, name, definition, anchor
        if kind == 10:
            return
    raise GLFailure(len(gl), None, 'Missing GL terminator')


def gl_index(gl, sy_size, observed=None, *, owners=None):
    """Front-end records, optionally checked one for one against the independent compiler observation."""
    records, paths, hits = {}, {}, []
    counts = Counter()
    for start, end, kind, handle, name, definition, anchor in gl_records(gl):
        counts[kind] += 1
        if handle is not None and owners is not None:
            owners[handle] = (start, kind)
        if kind == 18:
            paths[handle] = name
        if definition is not None:
            pos = len(records)
            ex = definition['ex']
            reason = None
            if observed is not None and pos >= len(observed):
                reason = 'Possible missing GL observation'
            elif observed is not None and definition != observed[pos]:
                reason = f'GL definition differs from C2 observation {pos}'
            elif ex < 0 or ex in records or not 0 <= definition['sy'] < sy_size:
                reason = 'Invalid EX or SY position'
            if reason:
                raise GLFailure(start, kind, reason+f' for {handle}')
            records[ex] = dict(**definition, gl_start=start, gl_end=end, ex_field=anchor, saved=bool(definition['flags'] & 64))
        # Diagnostic only. Raw prefixes inside a framed field cannot establish another definition.
        for match in re.finditer(b'\x0e', gl[start+1:end]):
            offset = start+1+match.start()
            raw = Cursor(gl, offset+1)
            if raw.offset+2 > len(gl):
                continue
            if gl[raw.offset+1] & 128 and raw.offset+4 > len(gl):
                continue
            candidate = raw.symbol()
            if raw.offset < len(gl) and gl[raw.offset] == 0:
                hits.append(dict(offset=offset, handle=candidate, start=start, end=end, tag=kind, owner=handle))
    if observed is not None and len(observed) != len(records):
        raise GLFailure(len(gl), None, 'Unexpected extra compiler observation')
    return records, paths, dict(records=sum(counts.values()), kinds=dict(counts), embedded=hits, observed=observed is not None)


def index_functions(gl, sy_size, observed):
    return gl_index(gl, sy_size, observed)[0]


def file_map(paths, files, profile):
    result = {}
    actual = {Path(p) for p in profile['inputs']}
    for handle in sorted(files):
        name = paths.get(handle)
        if not name or any(ord(c) < 32 for c in name):
            result[handle] = dict(name=None, source=None)
            continue
        # Do not open a path supplied by a stream or #line directive.
        key = Path(name)
        root = Path(profile['cwd'])
        if key.parts and not key.is_absolute() and not key.drive and not key.anchor and '..' not in key.parts:
            if key.parts[0].lower() == 'source':
                key = Path(profile['source']).joinpath(*key.parts[1:])
            else:
                key = root.resolve()/key
        source = str(key) if key in actual else None
        result[handle] = dict(name=name, source=source, lines=len(key.read_bytes().splitlines()) if source else 0)
    return result


def stored(count):
    value = min(count, 65535)
    return value-65536 if value > 32767 else value


def split(ex, formats, prelude, high=None):
    active = None
    for event in decode(ex, formats, high):
        if event[3] == 31:
            if active:
                yield active
            active = []
        if active is None:
            check(event[3] is not None, 'Operation before any body')
            prelude.append(event)
        else:
            active.append(event)
    check(active is not None, 'No EX bodies')
    yield active


def inspect_body(events, record, files, detail):
    counted = [x for x in events if x[3] is None]
    ops = [e[2] for e in counted[:4]]
    if ops[:3] == [83, 83, 38]:
        definition = 2
    elif ops[:3] == [83, 38, 70]:
        definition = 1
    else:
        raise ValueError(f'Unsupported EX body header at {events[0][0]:#x}')
    handle, = counted[definition][4]
    check(events[0][3] == 31 and len(events) > 1 and events[1][3] == 32, 'Missing body prologue')
    depth = 0
    for start, _, op, _, args in counted:
        if op == 0x53:
            depth += 1
        elif op == 0x54:
            depth -= 1
            check(depth >= 0 and args == [depth], f'Invalid scope closure at {start:#x}')
            check(depth or start == counted[-1][0], 'Early end of body')
    check(not depth and counted[-1][2] == 0x54, f'Missing close at {events[-1][1]:#x}')
    if record:
        check(record['handle'] == handle and record['cost'] == stored(len(counted)), f'EX identity or cost disagreement for {handle}')
    body = dict(start=events[0][0], end=events[-1][1], handle=handle, count=len(counted), record=record,
                header='short' if definition == 1 else 'ordinary', info=len(events)-len(counted))
    if detail:
        fields = []
        costs = Counter()
        file_id = line = None
        for start, end, op, sub, args in events:
            if sub == 2:
                file_id, line = args[0], None
            if sub == 1:
                line = args[0]
            key = None
            if sub is None:
                if file_id is not None and files[file_id]['source'] and line and 0 < line <= files[file_id]['lines']:
                    key = f'{file_id}:{line}'
                costs[key or 'unassigned'] += 1
            fields.append(dict(start=start, end=end, op=op, info=sub, operands=args, file=file_id, line=line, coordinate=key))
        check(sum(costs.values()) == len(counted), 'Line costs do not sum to body cost')
        body.update(costs=dict(costs), tuples=fields)
    return body


def analyze(ex, gl, sy_size, formats, observed, profile, query=None):
    from vc6_callmap import assignment_order, calls
    owners = {}
    records, paths, framing = gl_index(gl, sy_size, observed, owners=owners)
    definitions = {r['handle'] for r in observed}
    names = {r['handle']: r['name'] for r in observed}
    check(len(definitions) == len(observed), 'Duplicate observed GL handle')
    seen = set()
    high = struct.unpack_from('<I', gl, 7)[0]
    bodies = []
    files = {}
    matches = 0
    prelude = []
    for events in split(ex, formats, prelude, high):
        record = records.pop(events[0][0], None)
        needed = {x[4][0] for x in events if x[3] == 2}
        files.update(file_map(paths, needed-files.keys(), profile))
        show = bool(record and query and (query == record['name'] if query.startswith('?') else query in record['name']))
        matches += int(show)
        body = inspect_body(events, record, files, show)
        handle = body['handle']
        check(0 < handle < high and handle not in seen, 'Invalid or duplicate EX definition')
        seen.add(handle)
        if not record and handle in owners:
            raise GLFailure(*owners[handle], f'EX owner {handle} already used outside its definition')
        if record:
            body['calls'] = assignment_order(events, calls(events, definitions, files), names)
        bodies.append(body)
    check(not records, 'GL record without aligned EX body')
    check(not query or matches == 1, f'Expected one recorded body, found {matches}')
    check(bodies[-1]['end'] == len(ex)-1, 'Wrong final span')
    check(bodies[0]['start'] == (prelude[-1][1] if prelude else struct.unpack_from('<I', ex, 2)[0]), 'Wrong first body offset')
    check(all(a['end'] == b['start'] for a, b in zip(bodies, bodies[1:])), 'Non-contiguous EX coverage')
    return dict(framing=framing, prelude=prelude, first=struct.unpack_from('<I', ex, 2)[0], bodies=bodies, files=files,
                total=len(bodies), recorded=len(observed), unrecorded=len(bodies)-len(observed),
                operations=sum(b['count'] for b in bodies), info=sum(b['info'] for b in bodies), bytes=len(ex),
                attribution='Logical line hints bounded by measured inputs. Macro expansion and generated operations can share a coordinate.')
